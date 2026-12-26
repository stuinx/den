package render

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/stuinx/den/internal/state"
	"github.com/stuinx/den/internal/txn"
)

func RenderServer(st *state.State, opts Options) ([]txn.Target, error) {
	if err := st.Validate(); err != nil {
		return nil, err
	}
	if st.Role != "server" {
		return nil, errors.New("server renderer requires role server")
	}
	opts, err := opts.defaults()
	if err != nil {
		return nil, err
	}
	s := st.Server
	dohPath, upstream := "/dq", "127.0.0.1:5353"
	useUnbound := st.DNS == nil || st.DNS.Mode == "" || st.DNS.Mode == "unbound"
	if st.DNS != nil && st.DNS.DoHPath != "" {
		dohPath = st.DNS.DoHPath
	}
	if !safeRoute.MatchString(s.Path) || !safeRoute.MatchString(dohPath) ||
		s.Path == "/" || dohPath == "/" || s.Path == dohPath || strings.HasPrefix(s.Path, dohPath+"/") {
		return nil, errors.New("server tunnel and DoH require distinct safe absolute URL paths")
	}
	for _, forward := range s.Forwards {
		if forward.ListenPort == 1053 || (useUnbound && forward.ListenPort == 5353) {
			return nil, errors.New("server forward conflicts with local DNS service")
		}
	}
	if s.Port == 1053 || (useUnbound && s.Port == 5353) ||
		(st.UI != nil && st.UI.Enabled && (st.UI.Port == 1053 || (useUnbound && st.UI.Port == 5353))) {
		return nil, errors.New("server listener conflicts with local DNS service")
	}
	if !useUnbound {
		if len(st.DNS.Upstreams) == 0 {
			return nil, errors.New("dns.upstreams is required in upstream mode")
		}
		upstream, err = endpoint(st.DNS.Upstreams[0], 53)
		if err != nil {
			return nil, err
		}
	}
	cert, key, err := certificatePaths(opts.EtcDir, s.Cert)
	if err != nil {
		return nil, err
	}
	socket := opts.RunDir + "/xray-xhttp.sock"
	if len(socket) > 103 {
		return nil, errors.New("Xray Unix socket path is too long")
	}

	inbounds := []object{{
		"tag": "xhttp", "listen": socket + ",0666", "protocol": "vless",
		"settings":       object{"decryption": "none", "clients": vlessUsers(s.Users)},
		"streamSettings": object{"network": "xhttp", "xhttpSettings": object{"path": s.Path}},
	}}
	outbounds := []object{{"tag": "direct", "protocol": "freedom"}}
	var routing []object
	if warp := s.Warp; warp != nil && warp.Enabled {
		_, port, err := net.SplitHostPort(warp.Endpoint)
		n, portErr := strconv.Atoi(port)
		if err != nil || portErr != nil || n < 1 || n > 65535 || !wgKey(warp.PrivateKey) || !wgKey(warp.PublicKey) || len(warp.Address) == 0 {
			return nil, errors.New("WARP requires a valid endpoint, keys and tunnel addresses")
		}
		settings := object{"secretKey": warp.PrivateKey, "address": warp.Address,
			"peers": []object{{"endpoint": warp.Endpoint, "publicKey": warp.PublicKey, "allowedIPs": []string{"0.0.0.0/0", "::/0"}}}}
		if warp.MTU > 0 {
			settings["mtu"] = warp.MTU
		}
		if len(warp.Reserved) != 0 {
			if len(warp.Reserved) != 3 {
				return nil, errors.New("WARP reserved field requires three bytes")
			}
			for _, value := range warp.Reserved {
				if value < 0 || value > 255 {
					return nil, errors.New("WARP reserved field requires three bytes")
				}
			}
			settings["reserved"] = warp.Reserved
		}
		outbounds = append(outbounds, object{"tag": "warp", "protocol": "wireguard", "settings": settings})
		routing = append(routing, object{"type": "field", "inboundTag": []string{"xhttp"}, "outboundTag": "warp"})
	}
	for i, forward := range s.Forwards {
		inbounds = append(inbounds, object{
			"tag": fmt.Sprintf("forward-%d", i), "listen": listenAddress(st.IPv6), "port": forward.ListenPort,
			"protocol": "dokodemo-door", "settings": object{
				"address": forward.TargetHost, "port": forward.TargetPort, "network": network(forward.Proto),
			},
		})
	}
	config := object{"log": object{"loglevel": "none", "access": "none"}, "inbounds": inbounds, "outbounds": outbounds}
	if len(routing) != 0 {
		config["routing"] = object{"rules": routing}
	}
	xrayPath := opts.EtcDir + "/xray-server.json"
	xray, err := xrayFile(xrayPath, config)
	if err != nil {
		return nil, err
	}

	listen6 := ""
	if st.IPv6 {
		listen6 = fmt.Sprintf("    listen [::]:%d ssl;\n", s.Port)
	}
	nginx := fmt.Sprintf(`server {
    listen %d ssl;
%s    http2 on;
    server_name %s;
    ssl_certificate %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;

    location ^~ %s {
        client_max_body_size 0;
        grpc_socket_keepalive on;
        grpc_pass grpc://unix:%s;
        grpc_set_header Host $host;
        grpc_read_timeout 1h;
        grpc_send_timeout 1h;
    }
    location = %s {
        access_log off;
        client_max_body_size 64k;
        proxy_pass http://127.0.0.1:1053;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
    }
    location / {
        root %s;
        index index.html;
    }
}
`, s.Port, listen6, s.Domain, cert, key, s.Path, socket, dohPath, opts.NginxSiteDir)

	runtime := ""
	if name, ok := strings.CutPrefix(opts.RunDir, "/run/"); ok {
		runtime = "RuntimeDirectory=" + name + "\nRuntimeDirectoryMode=0755\n"
	}
	dnsDependency := ""
	targets := []txn.Target{xray, file(opts.NginxConfPath, nginx), file(opts.SysctlDir+"/99-den-bbr.conf", bbr),
		opts.service("xray", "", runtime+xrayQuiet+"ExecStart="+opts.XrayPath+" run -config "+xrayPath+"\nRestart=on-failure\n")}
	if useUnbound {
		dnsDependency = "Requires=unbound.service\nAfter=unbound.service\n"
		ipv6 := "no"
		if st.IPv6 {
			ipv6 = "yes"
		}
		targets = append(targets, file(opts.UnboundConfPath, fmt.Sprintf(`server:
    interface: 127.0.0.1
    port: 5353
    access-control: 0.0.0.0/0 refuse
    access-control: 127.0.0.1/32 allow
    do-ip6: %s
    qname-minimisation: yes
    prefetch: yes
    msg-cache-size: 16m
    rrset-cache-size: 32m
`, ipv6)))
	}
	targets = append(targets, opts.service("doh-bridge", dnsDependency,
		"ExecStart="+opts.DenPath+" doh-bridge --listen 127.0.0.1:1053 --upstream "+upstream+" --path "+dohPath+"\nRestart=on-failure\n"))
	scheduled, err := opts.scheduled(st)
	if err != nil {
		return nil, err
	}
	return append(targets, scheduled...), nil
}

func certificatePaths(etc string, cert state.CertConfig) (string, string, error) {
	chain, key := cert.CertFile, cert.KeyFile
	if chain == "" {
		chain = etc + "/ssl/fullchain.pem"
	}
	if key == "" {
		key = etc + "/ssl/privkey.pem"
	}
	if !validPath(chain) || !validPath(key) || chain == key {
		return "", "", errors.New("TLS certificate and key require distinct safe absolute paths")
	}
	return chain, key, nil
}
