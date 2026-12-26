package render

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/stuinx/den/internal/rules"
	"github.com/stuinx/den/internal/state"
	"github.com/stuinx/den/internal/txn"
)

const (
	tproxyPort = 12345
	socksPort  = 10808
)

func RenderClient(st *state.State, cnNFTCache []byte, opts Options) ([]txn.Target, error) {
	if err := st.Validate(); err != nil {
		return nil, err
	}
	if st.Role != "client" {
		return nil, errors.New("client renderer requires role client")
	}
	opts, err := opts.defaults()
	if err != nil {
		return nil, err
	}
	c := st.Client
	lan, _ := netip.ParsePrefix(c.LanCIDR)
	listen, err := dnsListen(st, opts, lan)
	if err != nil {
		return nil, err
	}
	wgFile, wgIf, wgNet, err := renderWG(c, opts)
	if err != nil {
		return nil, err
	}
	config, err := clientXray(st, opts, listen)
	if err != nil {
		return nil, err
	}
	xrayPath := opts.EtcDir + "/xray-client.json"
	xray, err := xrayFile(xrayPath, config)
	if err != nil {
		return nil, err
	}
	nft, err := clientNFT(st, cnNFTCache, lan.Masked(), listen, wgIf, wgNet)
	if err != nil {
		return nil, err
	}
	route, err := routeScript(st, opts)
	if err != nil {
		return nil, err
	}
	mosdns, lists, err := clientDNS(st, opts, listen)
	if err != nil {
		return nil, err
	}
	mosPath, nftPath, routePath := opts.EtcDir+"/mosdns-client.yaml", opts.EtcDir+"/nft-den.conf", opts.EtcDir+"/tproxy-route.sh"
	sysctl := bbr + "net.ipv4.ip_forward=1\nnet.ipv4.conf.all.send_redirects=0\nnet.ipv4.conf.default.send_redirects=0\n" +
		"net.ipv4.conf.all.rp_filter=0\nnet.ipv4.conf." + c.LanInterface + ".rp_filter=0\n"
	boot := "net.ipv6.conf.all.forwarding=0\n"
	if st.IPv6 {
		boot = "net.ipv6.conf.all.forwarding=1\n"
	}
	nftDep := "Requires=den-nft.service\nAfter=den-nft.service\n"
	targets := []txn.Target{
		xray, secret(mosPath, mosdns), secret(nftPath, nft),
		{Path: routePath, Content: []byte(route), Mode: 0755},
		file(opts.SysctlDir+"/99-den-client.conf", sysctl), file(opts.SysctlDir+"/99-zz-den-boot.conf", boot),
		opts.service("nft", "Before=den-xray.service den-mosdns.service den-tproxy.service\n",
			"Type=oneshot\nRemainAfterExit=yes\nExecStart="+opts.NFTPath+" -f "+nftPath+"\n"),
		opts.service("xray", nftDep,
			xrayQuiet+"Environment=XRAY_LOCATION_ASSET="+opts.RulesDir+"\nExecStart="+opts.XrayPath+" run -config "+xrayPath+"\nRestart=on-failure\n"),
		opts.service("mosdns", nftDep+"After=den-xray.service\n",
			"ExecStart="+opts.MosdnsPath+" start -c "+mosPath+"\nRestart=on-failure\nUMask=0077\n"),
		opts.service("tproxy", "Requires=den-nft.service den-xray.service den-mosdns.service\nAfter=den-nft.service den-xray.service den-mosdns.service\n",
			"Type=oneshot\nRemainAfterExit=yes\nExecStartPre="+opts.SysctlPath+" -p "+opts.SysctlDir+"/99-den-client.conf\n"+
				"ExecStartPre="+opts.SysctlPath+" -p "+opts.SysctlDir+"/99-zz-den-boot.conf\n"+
				"ExecStart="+routePath+" start\nExecStop="+routePath+" stop\n"),
	}
	targets = append(targets, lists...)
	if wgIf != "" {
		targets = append(targets, wgFile, opts.service("wg", nftDep+"After=den-tproxy.service\n",
			"Type=oneshot\nRemainAfterExit=yes\nExecStart="+opts.WGQuickPath+" up "+wgFile.Path+
				"\nExecStop="+opts.WGQuickPath+" down "+wgFile.Path+"\n"))
	}
	scheduled, err := opts.scheduled(st)
	if err != nil {
		return nil, err
	}
	return append(targets, scheduled...), nil
}

func clientXray(st *state.State, opts Options, dnsAddr netip.Addr) (object, error) {
	c := st.Client
	inbounds := []object{
		{"tag": "tproxy", "listen": listenAddress(st.IPv6), "port": tproxyPort, "protocol": "dokodemo-door",
			"settings":       object{"network": "tcp,udp", "followRedirect": true},
			"streamSettings": object{"sockopt": object{"tproxy": "tproxy"}},
			"sniffing":       object{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}},
		{"tag": "socks-dns", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": object{"udp": true}},
	}
	outbounds := []object{
		{"tag": "direct", "protocol": "freedom", "streamSettings": marked(nil)},
		{"tag": "block", "protocol": "blackhole"},
	}
	if !st.IPv6 {
		outbounds[0]["settings"] = object{"domainStrategy": "UseIPv4"}
	}
	tags := make(map[string]string)
	for _, node := range c.Nodes {
		// Xray balancer selectors use prefix matching. Indexed selectors include a delimiter.
		tags[node.Tag] = fmt.Sprintf("den-node-%d-%s", len(tags), node.Tag)
	}
	var selectors []string
	for _, node := range c.Nodes {
		outbound, err := nodeOutbound(node, tags[node.Tag])
		if err != nil {
			return nil, err
		}
		outbounds = append(outbounds, outbound)
		selectors = append(selectors, tags[node.Tag])
	}
	var balancers []object
	type destination struct{ field, tag string }
	proxy := destination{"outboundTag", "block"}
	if len(selectors) == 1 {
		proxy.tag = tags[c.PrimaryTag]
	} else if len(selectors) >= 2 {
		proxy = destination{"balancerTag", "den-proxy"}
		balancers = append(balancers, object{"tag": proxy.tag, "selector": selectors,
			"strategy": object{"type": "leastPing"}, "fallbackTag": tags[c.PrimaryTag]})
	}
	destinations := map[string]destination{
		"direct": {"outboundTag", "direct"}, "block": {"outboundTag", "block"}, "proxy": proxy,
	}
	for tag, actual := range tags {
		destinations[tag] = destination{"outboundTag", actual}
	}
	routingTarget := func(outbound, group string) destination {
		if outbound != "" {
			return destinations[outbound]
		}
		return destinations[group]
	}
	if c.Routing != nil {
		for i, group := range c.Routing.Groups {
			var selected []string
			for _, tag := range group.Nodes {
				selected = append(selected, tags[tag])
			}
			target := proxy
			switch len(selected) {
			case 0:
			case 1:
				target = destination{"outboundTag", selected[0]}
			default:
				strategy := group.Strategy
				if strategy == "" {
					strategy = "leastPing"
				}
				if strategy != "leastPing" && strategy != "random" && strategy != "roundRobin" {
					return nil, errors.New("unsupported client routing group strategy")
				}
				target = destination{"balancerTag", fmt.Sprintf("den-group-%d", i)}
				balancers = append(balancers, object{"tag": target.tag, "selector": selected,
					"strategy": object{"type": strategy}, "fallbackTag": selected[0]})
			}
			destinations[group.Tag] = target
		}
	}
	privateIPs := []string{"ext:geoip-lite.dat:private"}
	if opts.WithoutGeoAssets {
		privateIPs = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
			"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"}
	}
	routes := []object{{"type": "field", "inboundTag": []string{"socks-dns"}, proxy.field: proxy.tag}}
	config := object{"log": object{"loglevel": "none", "access": "none"}}
	if r := c.RproxyC; r != nil && r.Enabled {
		var routesAdded []object
		outbounds, routesAdded = addReverse(outbounds, r)
		routes = append(routesAdded, routes...)
	}
	for i, fwd := range []*state.FwdConfig{c.Fwd0, c.Fwd1} {
		if fwd == nil || !fwd.Enabled {
			continue
		}
		tag := fmt.Sprintf("fwd%d", i)
		in, err := fwdInbound(fwd, tag, fwd.EffectivePort(18443+i), opts)
		if err != nil {
			return nil, err
		}
		inbounds = append(inbounds, in)
		routes = append(routes, object{"type": "field", "inboundTag": []string{tag},
			"ip": []string{"127.0.0.0/8", "::1/128", dnsAddr.String()}, "outboundTag": "block"})
		if i == 1 {
			routes = append(routes, object{"type": "field", "inboundTag": []string{tag},
				"ip": privateIPs, "outboundTag": "direct"},
				object{"type": "field", "inboundTag": []string{tag}, proxy.field: proxy.tag})
		}
	}
	if c.Routing != nil {
		for _, rule := range c.Routing.Rules {
			target := routingTarget(rule.Outbound, rule.Group)
			entry := object{"type": "field", target.field: target.tag}
			if len(rule.Source) > 0 {
				entry["source"] = rule.Source
			}
			for _, match := range []struct {
				field  string
				values []string
				ip     bool
			}{{"domain", rule.Domain, false}, {"ip", rule.IP, true}} {
				if len(match.values) == 0 {
					continue
				}
				values := liteMatches(match.values, match.ip)
				if opts.WithoutGeoAssets {
					var expanded []string
					for _, value := range values {
						switch {
						case match.ip && value == "ext:geoip-lite.dat:private":
							expanded = append(expanded, privateIPs...)
						case strings.HasPrefix(value, "ext:geoip-lite.dat:") || strings.HasPrefix(value, "ext:geosite-lite.dat:"):
							return nil, errors.New("configured routing rule requires lite geo assets")
						default:
							expanded = append(expanded, value)
						}
					}
					values = expanded
				}
				entry[match.field] = values
			}
			if len(rule.Domain) == 0 && len(rule.IP) == 0 {
				entry["network"] = "tcp,udp"
			}
			routes = append(routes, entry)
		}
		for _, rule := range c.Routing.Presets {
			if opts.WithoutGeoAssets {
				return nil, errors.New("routing presets require lite geo assets")
			}
			preset, _ := rules.LookupPreset(rule.Name) // Validated by RenderClient.
			target := routingTarget(rule.Outbound, rule.Group)
			// Xray combines fields with AND, so match preset domains and IPs independently.
			if len(preset.Domain) > 0 {
				routes = append(routes, object{"type": "field", "domain": liteMatches(preset.Domain, false), target.field: target.tag})
			}
			if len(preset.IP) > 0 {
				routes = append(routes, object{"type": "field", "ip": liteMatches(preset.IP, true), target.field: target.tag})
			}
		}
		for _, rule := range c.Routing.Lan {
			target := routingTarget(rule.Outbound, rule.Group)
			if target.tag != "direct" {
				routes = append(routes, object{"type": "field", "source": rule.Source, "ip": privateIPs, "outboundTag": "direct"})
			}
			routes = append(routes, object{"type": "field", "source": rule.Source, "network": "tcp,udp", target.field: target.tag})
		}
	}
	routes = append(routes, object{"type": "field", "ip": privateIPs, "outboundTag": "direct"})
	if !opts.WithoutGeoAssets {
		routes = append(routes,
			object{"type": "field", "domain": []string{"ext:geosite-lite.dat:cn"}, "outboundTag": "direct"},
			object{"type": "field", "ip": []string{"ext:geoip-lite.dat:cn"}, "outboundTag": "direct"})
	}
	routes = append(routes, object{"type": "field", "network": "tcp,udp", proxy.field: proxy.tag})
	routing := object{"domainStrategy": "IPIfNonMatch", "rules": routes}
	if len(balancers) > 0 {
		routing["balancers"] = balancers
		config["observatory"] = object{"subjectSelector": selectors, "probeURL": "https://www.gstatic.com/generate_204",
			"probeInterval": "30s", "enableConcurrency": true}
	}
	config["inbounds"], config["outbounds"], config["routing"] = inbounds, outbounds, routing
	return config, nil
}

func marked(stream object) object {
	if stream == nil {
		stream = make(object)
	}
	stream["sockopt"] = object{"mark": 2}
	return stream
}

func nodeOutbound(n state.NodeConfig, tag string) (object, error) {
	proto, transport := n.Protocol, n.Transport
	if proto == "" {
		proto = "vless"
	}
	if transport == "" {
		if proto == "vmess" {
			transport = "ws"
		} else {
			transport = "xhttp"
		}
	}
	if (proto != "vless" || (transport != "xhttp" && transport != "tcp")) &&
		(proto != "vmess" || (transport != "ws" && transport != "tcp")) {
		return nil, errors.New("unsupported Xray node protocol or transport")
	}

	user := object{"id": n.UUID}
	if proto == "vless" {
		user["encryption"] = "none"
	} else {
		user["security"] = "auto"
		user["alterId"] = n.AlterID
	}
	stream := marked(object{"network": transport})
	if transport != "tcp" {
		settings := object{"path": n.Path}
		if transport == "ws" && n.WSHost != "" {
			settings["host"] = n.WSHost
		}
		stream[transport+"Settings"] = settings
	}
	if n.TLS {
		sni := n.SNI
		if sni == "" {
			sni = n.Domain
		}
		stream["security"], stream["tlsSettings"] = "tls", object{"serverName": sni}
	}
	return object{"tag": tag, "protocol": proto, "streamSettings": stream, "settings": object{
		"vnext": []object{{"address": n.Domain, "port": n.Port, "users": []object{user}}},
	}}, nil
}

func fwdInbound(fwd *state.FwdConfig, tag string, port int, opts Options) (object, error) {
	if len(fwd.Users) == 0 {
		return nil, errors.New("enabled FWD listener requires at least one user")
	}
	chain, key, err := certificatePaths(opts.EtcDir, fwd.Cert)
	if err != nil {
		return nil, err
	}
	transport := fwd.Transport
	if transport == "" {
		transport = "xhttp"
	}
	stream := object{"network": transport, "security": "tls",
		"tlsSettings": object{"alpn": []string{"h2", "http/1.1"},
			"certificates": []object{{"certificateFile": chain, "keyFile": key}}}}
	if transport == "xhttp" {
		path := fwd.Path
		if path == "" {
			path = "/" + tag
		}
		stream["xhttpSettings"] = object{"path": path}
	}
	return object{"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "vless",
		"settings": object{"decryption": "none", "clients": vlessUsers(fwd.Users)}, "streamSettings": stream}, nil
}

func addReverse(outbounds []object, r *state.RproxyConfig) ([]object, []object) {
	const bridge = "bridge"
	security := r.Security
	if security == "" {
		security = "tls"
	}
	stream := object{"network": "tcp", "security": security, "sockopt": object{
		"mark": 2, "tcpNoDelay": true, "tcpKeepAliveInterval": 15, "tcpKeepAliveIdle": 60,
	}}
	if security == "tls" {
		sni := r.SNI
		if sni == "" {
			sni = r.ServerHost
		}
		stream["tlsSettings"] = object{"serverName": sni, "fingerprint": "ios"}
	}
	outbounds = append(outbounds, object{"tag": "rproxy-bridge", "protocol": "vless", "streamSettings": stream,
		"settings": object{"address": r.ServerHost, "port": r.ServerPort, "id": r.UUID,
			"encryption": "none", "reverse": object{"tag": bridge}}})
	var routes []object
	for _, mapping := range r.Mappings {
		tag := "rproxy-map-" + mapping.Name
		outbounds = append(outbounds, object{"tag": tag, "protocol": "freedom", "streamSettings": marked(nil),
			"settings": object{"redirect": net.JoinHostPort(mapping.TargetHost, strconv.Itoa(mapping.TargetPort)),
				"finalRules": []object{{"action": "allow"}}}})
		routes = append(routes, object{"type": "field", "inboundTag": []string{bridge},
			"ip": []string{"127.0.0.1"}, "port": strconv.Itoa(mapping.ExtPort),
			"network": network(mapping.Proto), "outboundTag": tag})
	}
	return outbounds, append(routes, object{"type": "field", "inboundTag": []string{bridge}, "outboundTag": "block"})
}

func liteMatches(values []string, ip bool) []string {
	output := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		kind, tag, qualified := strings.Cut(value, ":")
		asset := "geosite-lite.dat"
		if ip {
			asset = "geoip-lite.dat"
		}
		switch strings.ToLower(kind) {
		case "geoip":
			asset = "geoip-lite.dat"
		case "geosite":
			asset = "geosite-lite.dat"
		default:
			if qualified || !safeTag.MatchString(value) {
				output = append(output, value)
				continue
			}
			tag = value
		}
		output = append(output, "ext:"+asset+":"+strings.ToLower(tag))
	}
	return output
}

// WithClientLANIP discovers a local IPv4 in the configured LAN for on-host rendering.
func (opts Options) WithClientLANIP(st *state.State) Options {
	if st.Client == nil || st.IPv6 || opts.LANAddress != "" || opts.LanIP != "" ||
		(st.DNS != nil && st.DNS.Listen != "") {
		return opts
	}
	lan, err := netip.ParsePrefix(st.Client.LanCIDR)
	if err != nil || !lan.Addr().Is4() {
		return opts
	}
	iface, err := net.InterfaceByName(st.Client.LanInterface)
	if err != nil {
		return opts
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return opts
	}
	for _, addr := range addrs {
		host, _, _ := strings.Cut(addr.String(), "/")
		ip, err := netip.ParseAddr(host)
		if err == nil && !ip.IsUnspecified() && lan.Contains(ip.Unmap()) {
			opts.LanIP = ip.Unmap().String()
			break
		}
	}
	return opts
}

func dnsListen(st *state.State, opts Options, lan netip.Prefix) (netip.Addr, error) {
	value := opts.LANAddress
	if value == "" && !st.IPv6 {
		value = opts.LanIP
	}
	if st.DNS != nil && st.DNS.Listen != "" {
		value = st.DNS.Listen
		if address, err := netip.ParseAddrPort(value); err == nil {
			if address.Port() != 53 {
				return netip.Addr{}, errors.New("client DNS must listen on port 53")
			}
			value = address.Addr().String()
		}
	}
	if value != "" {
		if ip, err := netip.ParseAddr(value); err != nil || ip.Zone() != "" ||
			(!ip.IsUnspecified() && !lan.Contains(ip)) || (!st.IPv6 && !ip.Is4()) {
			return netip.Addr{}, errors.New("client DNS address must belong to the LAN subnet")
		}
	}
	if st.IPv6 {
		return netip.IPv6Unspecified(), nil
	}
	if value != "" {
		return netip.ParseAddr(value)
	}
	if lan.Addr().Is4() && (lan.Bits() == 32 || lan.Masked().Addr() != lan.Addr()) {
		return lan.Addr(), nil
	}
	// A network prefix alone does not identify the gateway address.
	return netip.IPv4Unspecified(), nil
}

func clientDNS(st *state.State, opts Options, listener netip.Addr) (string, []txn.Target, error) {
	c := st.Client
	var config strings.Builder
	var lists []txn.Target
	queryLog := st.UI != nil && st.UI.Enabled
	if queryLog {
		fmt.Fprintf(&config, "log:\n  level: info\n  production: true\n  file: %q\n", opts.DNSLogPath)
	}
	config.WriteString("plugins:\n")
	adblock := c.Adblock != nil && c.Adblock.Enabled
	if adblock {
		for _, entry := range []struct {
			tag    string
			values []string
		}{{"adblock_allow", c.Adblock.Allow}, {"adblock_block", c.Adblock.Block}} {
			path := opts.EtcDir + "/" + entry.tag + ".txt"
			var content strings.Builder
			for _, domain := range entry.values {
				fmt.Fprintln(&content, "domain:"+domain)
			}
			lists = append(lists, secret(path, content.String()))
			fmt.Fprintf(&config, "  - tag: %s\n    type: domain_set\n    args:\n      files:\n        - %q\n", entry.tag, path)
			if entry.tag == "adblock_block" {
				fmt.Fprintf(&config, "        - %q\n", opts.RulesDir+"/adblock-list.txt")
			}
		}
		config.WriteString("  - tag: adblock_check\n    type: sequence\n    args:\n")
		if queryLog {
			config.WriteString("      - matches: 'qname $adblock_block'\n        exec: query_summary den-block\n")
		}
		config.WriteString("      - matches: 'qname $adblock_block'\n        exec: reject 3\n")
	}
	fmt.Fprintf(&config, `  - tag: dns_cache
    type: cache
    args:
      size: 4096
  - tag: direct_list
    type: domain_set
    args:
      files:
        - %q
  - tag: china_upstream
    type: forward
    args:
      upstreams:
`, opts.RulesDir+"/direct-list.txt")
	china := c.ChinaDNS
	if len(china) == 0 {
		china = []string{"223.5.5.5", "119.29.29.29"}
	}
	for _, dns := range china {
		address, err := endpoint(dns, 53)
		if err != nil {
			return "", nil, err
		}
		fmt.Fprintf(&config, "        - addr: %q\n", address)
	}
	node, useNode := chooseDoH(c)
	remote := c.FallbackDoH
	if remote == "" {
		remote = "https://1.1.1.1/dns-query"
	}
	if useNode {
		path := node.DoHPath
		if path == "" {
			path = "/dq"
		}
		remote = "https://" + net.JoinHostPort(node.Domain, strconv.Itoa(node.Port)) + path
	}
	// JSON string quoting is also valid YAML double-quoted scalar syntax.
	quoted, _ := json.Marshal(remote)
	fmt.Fprintf(&config, "  - tag: remote_upstream\n    type: forward\n    args:\n      upstreams:\n        - addr: %s\n", quoted)
	if useNode {
		bootstrap, err := endpoint(china[0], 53)
		if err != nil {
			return "", nil, err
		}
		fmt.Fprintf(&config, "          bootstrap: %q\n", bootstrap)
	} else {
		config.WriteString("          socks5: \"127.0.0.1:10808\"\n")
	}
	config.WriteString("  - tag: main\n    type: sequence\n    args:\n")
	if queryLog {
		config.WriteString("      - exec: query_summary den-query\n")
	}
	if adblock {
		config.WriteString("      - matches: '!qname $adblock_allow'\n        exec: jump adblock_check\n      - matches: has_resp\n        exec: accept\n")
	}
	if !st.IPv6 {
		config.WriteString("      - matches: qtype 28\n        exec: reject 0\n")
	}
	config.WriteString(`      - exec: $dns_cache
      - matches: has_resp
        exec: accept
      - matches: 'qname $direct_list'
        exec: $china_upstream
      - matches: '!qname $direct_list'
        exec: $remote_upstream
      - matches: has_resp
        exec: accept
      - exec: reject 2
`)
	for _, proto := range []string{"udp", "tcp"} {
		fmt.Fprintf(&config, "  - tag: %s_in\n    type: %s_server\n    args:\n      entry: main\n      listen: %q\n",
			proto, proto, net.JoinHostPort(listener.String(), "53"))
	}
	return config.String(), lists, nil
}

func chooseDoH(c *state.ClientConfig) (state.NodeConfig, bool) {
	var selected state.NodeConfig
	for _, node := range c.Nodes {
		if !node.HasDoH {
			continue
		}
		if selected.Tag == "" || node.Tag == c.PrimaryTag {
			selected = node
		}
	}
	return selected, selected.Tag != ""
}

func clientNFT(st *state.State, cache []byte, lan netip.Prefix, dns netip.Addr, wgIf string, wgNet netip.Prefix) (string, error) {
	cn4, cn6, err := parseCNSets(cache, st.IPv6)
	if err != nil {
		return "", err
	}
	c := st.Client
	perf := state.PerfConfig{}
	if c.Perf != nil {
		perf = *c.Perf
	}
	if perf.CNDirect && len(cache) == 0 {
		return "", errors.New("CN direct routing requires cn-nft.cache")
	}
	interfaces := strconv.Quote(c.LanInterface)
	if wgIf != "" {
		interfaces += ", " + strconv.Quote(wgIf)
	}
	const reserved4 = "{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }"
	const reserved6 = "{ ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8 }"
	var out strings.Builder
	out.WriteString("table inet den\ndelete table inet den\ntable inet den {\n")
	writeCNSet(&out, "cn4", "ipv4_addr", cn4)
	if st.IPv6 {
		writeCNSet(&out, "cn6", "ipv6_addr", cn6)
	}
	out.WriteString(`    set doh4 {
        type ipv4_addr
        elements = { 1.0.0.1, 1.1.1.1, 8.8.4.4, 8.8.8.8, 9.9.9.9, 149.112.112.112, 223.5.5.5, 223.6.6.6, 119.29.29.29 }
    }
    set doh6 {
        type ipv6_addr
        elements = { 2606:4700:4700::1001, 2606:4700:4700::1111, 2001:4860:4860::8844, 2001:4860:4860::8888, 2620:fe::fe, 2620:fe::9 }
    }
`)
	if perf.Flowtable {
		fmt.Fprintf(&out, "    flowtable den_ft { hook ingress priority filter; devices = { %s }; }\n", interfaces)
	}

	// Keep these guards ahead of both NAT redirection and TPROXY.
	fmt.Fprintf(&out, `    chain dns_policy {
        type filter hook prerouting priority mangle - 10; policy accept;
        iifname { %s } meta l4proto { tcp, udp } th dport 853 counter drop
        iifname { %s } ip daddr @doh4 meta l4proto { tcp, udp } th dport 443 counter drop
        iifname { %s } ip6 daddr @doh6 meta l4proto { tcp, udp } th dport 443 counter drop
    }
    chain dns_redirect {
        type nat hook prerouting priority dstnat; policy accept;
`, interfaces, interfaces, interfaces)

	gateway := "redirect to :53"
	if dns.Is4() && !dns.IsUnspecified() {
		gateway = "dnat ip to " + dns.String() + ":53"
	}
	writeLAN := func(protocol string, prefix netip.Prefix, iface, action string) {
		fmt.Fprintf(&out, "        iifname %q %s saddr %s %s\n", iface, protocol, prefix, action)
	}
	if lan.Addr().Is4() {
		writeLAN("ip", lan, c.LanInterface, "meta l4proto { tcp, udp } th dport 53 "+gateway)
	}
	if wgIf != "" && wgNet.Addr().Is4() {
		writeLAN("ip", wgNet, wgIf, "meta l4proto { tcp, udp } th dport 53 "+gateway)
	}
	if st.IPv6 {
		fmt.Fprintf(&out, "        iifname { %s } meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 redirect to :53\n", interfaces)
	}
	out.WriteString(`    }
    chain dns_input {
        type filter hook input priority filter; policy accept;
        iifname "lo" meta l4proto { tcp, udp } th dport 53 accept
`)
	if lan.Addr().Is4() {
		writeLAN("ip", lan, c.LanInterface, "meta l4proto { tcp, udp } th dport 53 accept")
	}
	if wgIf != "" && wgNet.Addr().Is4() {
		writeLAN("ip", wgNet, wgIf, "meta l4proto { tcp, udp } th dport 53 accept")
	}
	if st.IPv6 {
		fmt.Fprintf(&out, "        iifname { %s } meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 accept\n", interfaces)
	}
	out.WriteString(`        meta l4proto { tcp, udp } th dport 53 counter drop
    }
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        meta mark 0x2 return
        meta l4proto != { tcp, udp } return
        th dport 53 return
        fib daddr type { local, broadcast, multicast } return
`)
	if lan.Addr().Is4() {
		writeLAN("ip", lan, c.LanInterface, "jump tproxy4")
	}
	if wgIf != "" && wgNet.Addr().Is4() {
		writeLAN("ip", wgNet, wgIf, "jump tproxy4")
	}
	if st.IPv6 {
		fmt.Fprintf(&out, "        iifname { %s } meta nfproto ipv6 jump tproxy6\n", interfaces)
	}
	fmt.Fprintf(&out, "    }\n    chain tproxy4 {\n        ip daddr %s return\n", reserved4)
	if lan.Addr().Is4() {
		fmt.Fprintf(&out, "        ip daddr %s return\n", lan)
	}
	if wgIf != "" && wgNet.Addr().Is4() {
		fmt.Fprintf(&out, "        ip daddr %s return\n", wgNet)
	}
	var forced4, forced6 []string
	if perf.CNDirect && c.Routing != nil {
		forced4, forced6 = cnDirectExceptions(c.Routing)
	}
	if perf.CNDirect {
		for _, source := range forced4 {
			fmt.Fprintf(&out, "        ip saddr %s ip daddr @cn4 meta l4proto { tcp, udp } tproxy ip to :%d meta mark set 0x1 accept\n", source, tproxyPort)
		}
		out.WriteString("        ip daddr @cn4 return\n")
	}
	fmt.Fprintf(&out, "        meta l4proto { tcp, udp } tproxy ip to :%d meta mark set 0x1 accept\n    }\n", tproxyPort)
	if st.IPv6 {
		fmt.Fprintf(&out, "    chain tproxy6 {\n        ip6 daddr %s return\n", reserved6)
		if perf.CNDirect {
			for _, source := range forced6 {
				fmt.Fprintf(&out, "        ip6 saddr %s ip6 daddr @cn6 meta l4proto { tcp, udp } tproxy ip6 to [::1]:%d meta mark set 0x1 accept\n", source, tproxyPort)
			}
			out.WriteString("        ip6 daddr @cn6 return\n")
		}
		fmt.Fprintf(&out, "        meta l4proto { tcp, udp } tproxy ip6 to [::1]:%d meta mark set 0x1 accept\n    }\n", tproxyPort)
	}

	fmt.Fprintf(&out, `    chain forward_guard {
        type filter hook forward priority filter; policy accept;
        iifname != { %s } return
        meta l4proto { tcp, udp } th dport 53 counter drop
`, interfaces)
	if perf.Flowtable {
		fmt.Fprintf(&out, "        ip daddr %s meta l4proto { tcp, udp } ct state established flow add @den_ft\n", reserved4)
		if st.IPv6 {
			fmt.Fprintf(&out, "        ip6 daddr %s meta l4proto { tcp, udp } ct state established flow add @den_ft\n", reserved6)
		}
	}
	fmt.Fprintf(&out, "        ip daddr %s accept\n        ip6 daddr %s accept\n", reserved4, reserved6)
	if lan.Addr().Is4() {
		fmt.Fprintf(&out, "        ip daddr %s accept\n", lan)
	}
	if wgIf != "" && wgNet.Addr().Is4() {
		fmt.Fprintf(&out, "        ip daddr %s accept\n", wgNet)
	}
	if perf.CNDirect {
		if perf.Flowtable {
			out.WriteString("        ip daddr @cn4 meta l4proto { tcp, udp } ct state established flow add @den_ft\n")
			if st.IPv6 {
				out.WriteString("        ip6 daddr @cn6 meta l4proto { tcp, udp } ct state established flow add @den_ft\n")
			}
		}
		out.WriteString("        ip daddr @cn4 accept\n")
		if st.IPv6 {
			out.WriteString("        ip6 daddr @cn6 accept\n")
		}
	}
	out.WriteString("        counter drop\n    }\n")
	if !st.IPv6 {
		fmt.Fprintf(&out, "    chain output_guard {\n        type filter hook output priority filter; policy accept;\n        meta nfproto ipv6 ip6 daddr != %s counter drop\n    }\n", reserved6)
	}
	if wgIf != "" && wgNet.Addr().Is4() {
		fmt.Fprintf(&out, "    chain wg_postrouting {\n        type nat hook postrouting priority srcnat; policy accept;\n        ip saddr %s oifname %q masquerade\n    }\n", wgNet, c.LanInterface)
	}
	out.WriteString("}\n")
	return out.String(), nil
}

func cnDirectExceptions(cfg *state.RoutingConfig) (ipv4, ipv6 []string) {
	seen := make(map[netip.Prefix]bool)
	add := func(outbound, group string, sources []string) {
		if outbound == "direct" || group == "direct" {
			return
		}
		for _, source := range sources {
			prefix, err := netip.ParsePrefix(source)
			if err != nil {
				addr := netip.MustParseAddr(source) // State validation guarantees an IP or CIDR.
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			prefix = prefix.Masked()
			if seen[prefix] {
				continue
			}
			seen[prefix] = true
			value := prefix.String()
			if prefix.Bits() == prefix.Addr().BitLen() {
				value = prefix.Addr().String()
			}
			if prefix.Addr().Is4() {
				ipv4 = append(ipv4, value)
			} else {
				ipv6 = append(ipv6, value)
			}
		}
	}
	for _, rule := range cfg.Rules {
		add(rule.Outbound, rule.Group, rule.Source)
	}
	for _, rule := range cfg.Lan {
		add(rule.Outbound, rule.Group, rule.Source)
	}
	return ipv4, ipv6
}

func writeCNSet(out *strings.Builder, name, addrType, values string) {
	fmt.Fprintf(out, "    set %s { type %s; flags interval;", name, addrType)
	if values != "" {
		fmt.Fprintf(out, " elements = { %s };", values)
	}
	out.WriteString(" }\n")
}

var (
	cacheHeader = regexp.MustCompile(`^# sha256=[a-f0-9]{64} ipv6=(true|false)$`)
	cacheSet    = regexp.MustCompile(`^set (cn[46]) \{ type (ipv[46]_addr); flags interval; elements = \{(.*)\}; \}$`)
)

func parseCNSets(cache []byte, ipv6 bool) (string, string, error) {
	if len(cache) == 0 {
		return "", "", nil
	}
	lines := strings.Split(strings.TrimSpace(string(cache)), "\n")
	header := cacheHeader.FindStringSubmatch(lines[0])
	if header == nil || (header[1] == "true") != ipv6 {
		return "", "", errors.New("CN cache header does not match configured IPv6 mode")
	}
	sets := make(map[string]string)
	for _, line := range lines[1:] {
		entry := cacheSet.FindStringSubmatch(strings.TrimSpace(line))
		if entry == nil {
			return "", "", errors.New("invalid CN cache set declaration")
		}
		name := entry[1]
		is4 := name == "cn4"
		if (entry[2] == "ipv4_addr") != is4 || (!ipv6 && !is4) {
			return "", "", errors.New("invalid CN cache set address family")
		}
		if _, exists := sets[name]; exists {
			return "", "", errors.New("duplicate CN cache set")
		}
		var values []string
		if raw := strings.TrimSpace(entry[3]); raw != "" {
			for _, item := range strings.Split(raw, ",") {
				value := strings.TrimSpace(item)
				if prefix, err := netip.ParsePrefix(value); err == nil && prefix.Addr().Is4() == is4 {
					values = append(values, prefix.Masked().String())
					continue
				}
				first, last, span := strings.Cut(value, "-")
				start, err := netip.ParseAddr(first)
				if err != nil || start.Zone() != "" || start.Is4() != is4 {
					return "", "", errors.New("invalid CN cache address")
				}
				if !span {
					values = append(values, start.String())
					continue
				}
				stop, err := netip.ParseAddr(last)
				if err != nil || stop.Zone() != "" || stop.Is4() != is4 || stop.Compare(start) < 0 {
					return "", "", errors.New("invalid CN cache address range")
				}
				values = append(values, start.String()+"-"+stop.String())
			}
		}
		sets[name] = strings.Join(values, ", ")
	}
	_, has4 := sets["cn4"]
	_, has6 := sets["cn6"]
	if !has4 || ipv6 != has6 {
		return "", "", errors.New("CN cache is missing a required address family")
	}
	return sets["cn4"], sets["cn6"], nil
}

var bandwidthPattern = regexp.MustCompile(`^[1-9][0-9]*[kKmMgG]?bit$`)

func routeScript(st *state.State, opts Options) (string, error) {
	c := st.Client
	cake := c.Perf != nil && c.Perf.CAKE
	bandwidth := ""
	if cake && c.Perf.CAKEBandwidth != "" {
		if !bandwidthPattern.MatchString(c.Perf.CAKEBandwidth) {
			return "", errors.New("invalid CAKE bandwidth")
		}
		bandwidth = " bandwidth " + c.Perf.CAKEBandwidth
	}
	var script strings.Builder
	script.WriteString("#!/bin/sh\nset -eu\ncase \"${1:-}\" in\n  start)\n    trap '\"$0\" stop' EXIT\n")
	for _, family := range []struct {
		arg, prefix string
		on          bool
	}{{"-4", "0.0.0.0/0", true}, {"-6", "::/0", st.IPv6}} {
		if family.on {
			ip := opts.IPPath + " " + family.arg
			fmt.Fprintf(&script, "    %s route replace local %s dev lo table 100\n", ip, family.prefix)
			fmt.Fprintf(&script, "    [ -n \"$(%s rule show fwmark 0x1/0xffffffff table 100)\" ] || %s rule add priority 10000 fwmark 0x1/0xffffffff table 100\n", ip, ip)
		}
	}
	if cake {
		fmt.Fprintf(&script, "    %s qdisc replace dev %s root cake%s besteffort nat wash\n", opts.TCPath, c.LanInterface, bandwidth)
	}
	script.WriteString("    trap - EXIT\n    ;;\n  stop)\n")
	if cake {
		fmt.Fprintf(&script, "    %s qdisc del dev %s root 2>/dev/null || true\n", opts.TCPath, c.LanInterface)
	}
	for _, family := range []struct{ arg, prefix string }{{"-4", "0.0.0.0/0"}, {"-6", "::/0"}} {
		ip := opts.IPPath + " " + family.arg
		fmt.Fprintf(&script, "    %s rule del priority 10000 fwmark 0x1/0xffffffff table 100 2>/dev/null || true\n", ip)
		fmt.Fprintf(&script, "    %s route del local %s dev lo table 100 2>/dev/null || true\n", ip, family.prefix)
	}
	script.WriteString("    ;;\n  *) exit 2 ;;\nesac\n")
	return script.String(), nil
}

func wgKey(key string) bool {
	if len(key) != 44 || strings.ContainsAny(key, "\r\n") {
		return false
	}
	value, err := base64.StdEncoding.Strict().DecodeString(key)
	return err == nil && len(value) == 32
}

func renderWG(c *state.ClientConfig, opts Options) (txn.Target, string, netip.Prefix, error) {
	var none txn.Target
	var noNetwork netip.Prefix
	wg := c.WireGuard
	if wg == nil || !wg.Enabled {
		return none, "", noNetwork, nil
	}
	iface := wg.Interface
	if iface == "" {
		iface = "wg0"
	}
	if !safeTag.MatchString(iface) || len(iface) > 15 || iface == c.LanInterface {
		return none, "", noNetwork, errors.New("invalid WireGuard interface")
	}
	prefix, err := netip.ParsePrefix(wg.SubnetCIDR)
	if err != nil {
		return none, "", noNetwork, errors.New("WireGuard subnet is required")
	}
	key := wg.PrivateKey
	if key == "" && wg.PrivateKeyFile != "" {
		f, err := os.OpenFile(wg.PrivateKeyFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return none, "", noNetwork, errors.New("cannot open WireGuard private key")
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return none, "", noNetwork, errors.New("WireGuard private key file must be a 0600 regular file")
		}
		data, err := io.ReadAll(io.LimitReader(f, 512))
		if err != nil || len(data) == 512 {
			return none, "", noNetwork, errors.New("cannot read WireGuard private key")
		}
		key = strings.TrimSpace(string(data))
	}
	if !wgKey(key) {
		return none, "", noNetwork, errors.New("invalid WireGuard private key")
	}

	var output strings.Builder
	fmt.Fprintf(&output, "[Interface]\nAddress = %s\nListenPort = %d\nPrivateKey = %s\n", prefix, wg.ListenPort, key)
	if wg.MTU != 0 {
		if wg.MTU < 1280 || wg.MTU > 9000 {
			return none, "", noNetwork, errors.New("invalid WireGuard MTU")
		}
		fmt.Fprintf(&output, "MTU = %d\n", wg.MTU)
	}
	for _, peer := range wg.Peers {
		if !wgKey(peer.PublicKey) || (peer.PresharedKey != "" && !wgKey(peer.PresharedKey)) {
			return none, "", noNetwork, errors.New("invalid WireGuard peer key")
		}
		allowed := peer.AllowedIPs
		if len(allowed) == 0 && peer.Address != "" {
			allowed = []string{peer.Address}
		}
		if len(allowed) == 0 {
			return none, "", noNetwork, errors.New("WireGuard peer requires allowed IPs")
		}
		fmt.Fprintf(&output, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", peer.PublicKey, strings.Join(allowed, ", "))
		if peer.PresharedKey != "" {
			fmt.Fprintf(&output, "PresharedKey = %s\n", peer.PresharedKey)
		}
	}
	return secret(opts.EtcDir+"/"+iface+".conf", output.String()), iface, prefix.Masked(), nil
}
