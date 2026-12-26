package doh

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	mediaType = "application/dns-message"
	maxPacket = 65535
)

func NewHandler(upstreamAddr, dohPath string, timeout time.Duration) http.Handler {
	if dohPath == "" {
		dohPath = "/dq"
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != dohPath {
			http.NotFound(w, r)
			return
		}

		var query []byte
		var err error
		switch r.Method {
		case http.MethodGet:
			if len(r.URL.RawQuery) > 64<<10 {
				http.Error(w, "DNS query too large", http.StatusRequestURITooLong)
				return
			}
			values := r.URL.Query()["dns"]
			if len(values) != 1 {
				http.Error(w, "expected one dns parameter", http.StatusBadRequest)
				return
			}
			if strings.ContainsAny(values[0], "\r\n") {
				http.Error(w, "invalid DNS query", http.StatusBadRequest)
				return
			}
			query, err = base64.RawURLEncoding.Strict().DecodeString(values[0])
		case http.MethodPost:
			kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if kind != mediaType {
				http.Error(w, "expected application/dns-message", http.StatusUnsupportedMediaType)
				return
			}
			query, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxPacket))
			var sizeErr *http.MaxBytesError
			if errors.As(err, &sizeErr) {
				http.Error(w, "DNS query too large", http.StatusRequestEntityTooLarge)
				return
			}
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err != nil || len(query) < 12 || len(query) > maxPacket || query[2]&0x80 != 0 {
			http.Error(w, "invalid DNS query", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		reply, err := exchange(ctx, "udp", upstreamAddr, query)
		if err == nil && reply[2]&0x02 != 0 {
			reply, err = exchange(ctx, "tcp", upstreamAddr, query)
		}
		if err != nil {
			status := http.StatusBadGateway
			var timeoutErr net.Error
			if errors.Is(ctx.Err(), context.DeadlineExceeded) || (errors.As(err, &timeoutErr) && timeoutErr.Timeout()) {
				status = http.StatusGatewayTimeout
			}
			http.Error(w, "DNS upstream unavailable", status)
			return
		}
		w.Header().Set("Content-Type", mediaType)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(len(reply)))
		_, _ = w.Write(reply)
	})
}

func exchange(ctx context.Context, network, addr string, query []byte) ([]byte, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	packet := query
	if network == "tcp" {
		packet = append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)
	}
	if n, err := conn.Write(packet); err != nil {
		return nil, err
	} else if n != len(packet) {
		return nil, io.ErrShortWrite
	}

	var response []byte
	if network == "tcp" {
		var header [2]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return nil, err
		}
		response = make([]byte, binary.BigEndian.Uint16(header[:]))
		if _, err := io.ReadFull(conn, response); err != nil {
			return nil, err
		}
	} else {
		response = make([]byte, maxPacket)
		n, err := conn.Read(response)
		if err != nil {
			return nil, err
		}
		response = response[:n]
	}
	if len(response) < 12 || response[0] != query[0] || response[1] != query[1] || response[2]&0x80 == 0 {
		return nil, errors.New("invalid DNS upstream response")
	}
	return response, nil
}

func Serve(ctx context.Context, listenAddr, upstreamAddr, dohPath string) error {
	server := &http.Server{
		Addr: listenAddr, Handler: NewHandler(upstreamAddr, dohPath, 0),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 128 << 10,
	}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			return errors.Join(err, server.Close())
		}
		if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}
