package doh

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var dnsQuery = []byte{0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1}

func TestWireExchange(t *testing.T) {
	for _, truncated := range []bool{false, true} {
		name := "udp"
		if truncated {
			name = "tcp-fallback"
		}
		t.Run(name, func(t *testing.T) {
			tcp, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer tcp.Close()
			address := tcp.Addr().(*net.TCPAddr)
			udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: address.IP, Port: address.Port})
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			response := bytes.Clone(dnsQuery)
			response[2] |= 0x80
			received := make(chan []byte, 2)
			go func() {
				for i := 0; i < 2; i++ {
					var query [512]byte
					n, from, err := udp.ReadFromUDP(query[:])
					if err != nil {
						return
					}
					received <- bytes.Clone(query[:n])
					reply := bytes.Clone(response)
					if truncated {
						reply[2] |= 0x02
					}
					_, _ = udp.WriteToUDP(reply, from)
				}
			}()
			if truncated {
				go func() {
					for i := 0; i < 2; i++ {
						conn, err := tcp.Accept()
						if err != nil {
							return
						}
						_ = conn.SetDeadline(time.Now().Add(time.Second))
						var size [2]byte
						if _, err := io.ReadFull(conn, size[:]); err == nil {
							body := make([]byte, binary.BigEndian.Uint16(size[:]))
							if _, err := io.ReadFull(conn, body); err == nil {
								received <- body
								_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(response))), response...))
							}
						}
						conn.Close()
					}
				}()
			}
			handler := NewHandler(tcp.Addr().String(), "/custom", time.Second)
			post := httptest.NewRequest(http.MethodPost, "/custom", bytes.NewReader(dnsQuery))
			post.Header.Set("Content-Type", mediaType)
			get := httptest.NewRequest(http.MethodGet, "/custom?dns="+base64.RawURLEncoding.EncodeToString(dnsQuery), nil)
			for _, request := range []*http.Request{post, get} {
				recorder := httptest.NewRecorder()
				handler.ServeHTTP(recorder, request)
				if recorder.Code != 200 || recorder.Header().Get("Content-Type") != mediaType ||
					!bytes.Equal(recorder.Body.Bytes(), response) {
					t.Fatalf("response status = %d, unexpected DNS response", recorder.Code)
				}
				count := 1
				if truncated {
					count++
				}
				for range count {
					if !bytes.Equal(<-received, dnsQuery) {
						t.Fatal("DNS packet changed during forwarding")
					}
				}
			}
		})
	}
}

func TestRequestValidation(t *testing.T) {
	handler := NewHandler("127.0.0.1:1", "/dq", time.Second)
	for _, test := range []struct {
		name, method, path, content string
		body                        []byte
		status                      int
	}{
		{"other route", "GET", "/other", "", nil, 404},
		{"unsupported method", "DELETE", "/dq", "", nil, 405},
		{"media type", "POST", "/dq", "text/plain", dnsQuery, 415},
		{"oversize post", "POST", "/dq", mediaType, make([]byte, 65536), 413},
		{"oversize get", "GET", "/dq?dns=" + strings.Repeat("a", 90000), "", nil, 414},
		{"padding", "GET", "/dq?dns=AAAA=", "", nil, 400},
		{"duplicate", "GET", "/dq?dns=AAAA&dns=AAAA", "", nil, 400},
		{"short DNS", "POST", "/dq", mediaType, []byte("short"), 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, bytes.NewReader(test.body))
			request.Header.Set("Content-Type", test.content)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != test.status {
				t.Fatalf("status = %d, want %d", recorder.Code, test.status)
			}
		})
	}
}
