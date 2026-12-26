package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/stuinx/den/internal/acme"
	"github.com/stuinx/den/internal/app"
	"github.com/stuinx/den/internal/cert"
	"github.com/stuinx/den/internal/ddns"
	"github.com/stuinx/den/internal/doh"
	"github.com/stuinx/den/internal/menu"
	"github.com/stuinx/den/internal/render"
	"github.com/stuinx/den/internal/rules"
	"github.com/stuinx/den/internal/state"
	"github.com/stuinx/den/internal/txn"
	"github.com/stuinx/den/internal/updater"
	"github.com/stuinx/den/internal/webui"
)

var version = "2.0.0-dev"

const help = `Usage: den <command>

General
  version                              Print the den version
  help, -h, --help                      Show this help

State
  state validate <file>                Validate a Schema v2 state file
  status [--json]                      Show deployment status
  apply                                Render and activate current state
  menu                                 Open the terminal dashboard

Management
  user list|add|del|show
  node list|add|import|use|del|ping|speedtest
  routing list|group add|group del <tag>|rule del
  routing preset list|set <name> (-outbound <tag> | -group <tag>)|del <name>
  routing lan list|add <name> -source <ip_or_cidr,...> (-outbound <tag> | -group <tag>)|del <name>
  routing rule add [-source <ip_or_cidr,...>] [-domain <...>] [-ip <...>] (-outbound <tag> | -group <tag>)
  forward list|add|del
  rproxy enable --server <host:port> --uuid <uuid> [--security tls|none] [--sni <domain>]
  rproxy disable|list|del <name>
  rproxy add <name> <ext_port> <target_host> <target_port> [--proto tcp|udp|tcp,udp] [--tag <tag>]
  fwd0 enable --domain <domain> --public-host <host> --public-port <port>
              [--listen-port 18443] [--transport xhttp|tcp] [--path <path>] [--user <id>] [--uuid <uuid>]
              [--cert <file> --key <file> | --cert-zip <file.zip>]
  fwd1 enable <same options as fwd0, default listen port 18444>
  fwd0|fwd1 disable|transport xhttp|tcp|user list|user add <id> [uuid]|user del <id>|show [id]
  warp enable|disable|status
  adblock enable|disable|allow|unallow|block|unblock|status
  perf status|cn-direct|flowtable|cake
  ipv6 status|enable|disable
  ddns status|enable|disable|run
  autoupdate status|enable|disable
  ui status|enable|disable
  ui serve [--listen 127.0.0.1:8080] [--state <file>] [--demo]
  ui passwd [password]

Rules
  rules compile --geoip <path> --geosite <path> --manifest <path>
                --out-dir <dir> [--state <file>] [--ipv6]
                                       Compile CN nftables sets and lite rules
  rules update [--offline-dir <dir>] [--mirror <url>] [--no-apply]

Deployment
  install server|client [flags]        Initialize and activate a deployment
  update [--file <path>] [--url <url>] [--sha256 <hex>]
  render --state <file> --out-dir <dir> [--cn-cache <file>]
                                       Render deployment files to a directory
  doh-bridge [--listen <addr>] [--upstream <addr>] [--path /dq]
                                       Run the DNS-over-HTTPS bridge
  ddns run --state <file> [--force]      Update Cloudflare DNS records

Certificates
  cert inspect --cert <file> --key <file>
  cert export --cert <file> --key <file> --out <file.zip>
  cert extract --zip <file.zip> --out-dir <dir>
  cert import --zip <file.zip> | --cert <file> --key <file>
  cert sync list|add|del|run
  cert issue --domain <domain> --cf-token <token> [--staging] [--email <email>] [--token-file <path>]
  cert renew [--days 30] [--force] [--staging]
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "den:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runCLI(ctx, app.NewDefault(version), os.Stdin, os.Stdout, terminal(os.Stdin) && terminal(os.Stdout), args)
}

func terminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "dumb"
}

func runCLI(ctx context.Context, a *app.App, in io.Reader, out io.Writer, isTTY bool, args []string) error {
	if len(args) == 0 {
		_, err := fmt.Fprint(out, help)
		return err
	}
	switch args[0] {
	case "help", "-h", "--help":
		if err := count(args[1:], 0, 0); err != nil {
			return err
		}
		_, err := fmt.Fprint(out, help)
		return err
	case "version":
		if err := count(args[1:], 0, 0); err != nil {
			return err
		}
		_, err := fmt.Fprintln(out, version)
		return err
	case "state":
		if len(args) != 3 || args[1] != "validate" {
			return errors.New("usage: den state validate <file>")
		}
		if _, err := state.Load(args[2]); err != nil {
			return err
		}
		_, err := fmt.Fprintln(out, "Schema v2 state is valid")
		return err
	case "render":
		return renderConfig(out, args[1:])
	case "doh-bridge":
		return startBridge(ctx, out, args[1:])
	case "rules":
		if len(args) < 2 {
			return errors.New("usage: den rules compile|update")
		}
		switch args[1] {
		case "compile":
			return compileRules(out, args[2:])
		case "update":
			return rulesUpdateCommand(ctx, a, out, args[2:])
		default:
			return errors.New("usage: den rules compile|update")
		}
	case "update":
		return binaryUpdateCommand(ctx, a, out, args[1:])
	case "apply":
		if err := count(args[1:], 0, 0); err != nil {
			return err
		}
		return a.Apply(ctx)
	case "status":
		switch {
		case len(args) == 1:
			report, err := a.Status(ctx)
			if err == nil {
				menu.Dashboard(out, report, false)
			}
			return err
		case len(args) == 2 && args[1] == "--json":
			return printResult(out, a.Status, ctx)
		default:
			return errors.New("usage: den status [--json]")
		}
	case "menu":
		if err := count(args[1:], 0, 0); err != nil {
			return err
		}
		return menu.Run(ctx, a, in, out, isTTY)
	case "install":
		return install(ctx, a, out, args[1:])
	case "user":
		return userCommand(ctx, a, out, args[1:])
	case "node":
		return nodeCommand(ctx, a, out, args[1:])
	case "routing":
		return routingCommand(ctx, a, out, args[1:])
	case "forward":
		return forwardCommand(ctx, a, out, args[1:])
	case "rproxy":
		return rproxyCommand(ctx, a, out, args[1:])
	case "fwd0", "fwd1":
		return fwdCommand(ctx, a, out, args[0], args[1:])
	case "ui":
		return webCommand(ctx, a, in, out, isTTY, args[1:])
	case "warp", "adblock", "perf", "ipv6", "ddns", "autoupdate":
		return featureCommand(ctx, a, out, args[0], args[1:])
	case "cert":
		return certCommand(ctx, a, out, args[1:])
	default:
		return errors.New("unknown command (see den help)")
	}
}

func compileRules(out io.Writer, args []string) error {
	flags := commandFlags(out, "den rules compile")
	geoip := flags.String("geoip", "", "input geoip.dat")
	geosite := flags.String("geosite", "", "input geosite.dat")
	manifest := flags.String("manifest", "", "input rules manifest")
	outDir := flags.String("out-dir", "", "compiled output directory")
	statePath := flags.String("state", "", "optional Schema v2 state file")
	ipv6 := flags.Bool("ipv6", false, "compile IPv6 in addition to IPv4 (defaults to the state setting, if supplied)")
	if run, err := parseCommand(flags, args); !run {
		return err
	}
	if flags.NArg() != 0 || *geoip == "" || *geosite == "" || *manifest == "" || *outDir == "" {
		return errors.New("rules compile requires --geoip, --geosite, --manifest, and --out-dir")
	}

	var st *state.State
	if *statePath != "" {
		var err error
		st, err = state.Load(*statePath)
		if err != nil {
			return err
		}
	}
	includeIPv6 := st != nil && st.IPv6
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "ipv6" {
			includeIPv6 = *ipv6
		}
	})
	if _, err := rules.CompileCNSet(*geoip, *manifest, includeIPv6, *outDir+"/cn-nft.cache"); err != nil {
		return err
	}
	ipTags, siteTags := rules.ExtractRequiredTags(st)
	lite, err := rules.CompileLiteGeo(*geoip, *geosite, ipTags, siteTags, *outDir)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(lite)
}

func commandFlags(out io.Writer, name string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	// Flag input can contain credentials. Keep parser diagnostics value-free.
	flags.SetOutput(out)
	return flags
}

func parseCommand(flags *flag.FlagSet, args []string) (bool, error) {
	for _, arg := range args {
		if arg == "--help" || arg == "-h" {
			flags.PrintDefaults()
			return false, nil
		}
	}
	flags.SetOutput(io.Discard)
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return false, errors.New("invalid arguments for " + flags.Name() + " (see --help)")
	}
	return true, nil
}

func renderConfig(out io.Writer, args []string) error {
	flags := commandFlags(out, "den render")
	path := flags.String("state", "", "Schema v2 state file")
	outDir := flags.String("out-dir", "", "directory for rendered files")
	cnPath := flags.String("cn-cache", "", "optional input cn-nft.cache")
	if run, err := parseCommand(flags, args); !run {
		return err
	}
	if *path == "" || *outDir == "" {
		return errors.New("render requires --state and --out-dir")
	}
	st, err := state.Load(*path)
	if err != nil {
		return err
	}
	opts := render.Options{}
	var targets []txn.Target
	switch st.Role {
	case "server":
		targets, err = render.RenderServer(st, opts)
	case "client":
		cachePath := *cnPath
		if cachePath == "" {
			cachePath = filepath.Join(filepath.Dir(*path), "rules", "cn-nft.cache")
		}
		cache, readErr := os.ReadFile(cachePath)
		if readErr != nil && (*cnPath != "" || !errors.Is(readErr, os.ErrNotExist)) {
			return errors.New("cannot read CN cache")
		}
		targets, err = render.RenderClient(st, cache, opts.WithClientLANIP(st))
	default:
		return errors.New("render supports server and client roles")
	}
	if err != nil {
		return err
	}
	names := make(map[string]bool)
	for _, target := range targets {
		name := filepath.Base(target.Path)
		if names[name] {
			return errors.New("rendered file names collide in the output directory")
		}
		names[name] = true
	}
	for _, target := range targets {
		if err := state.WriteAtomic(*outDir+"/"+filepath.Base(target.Path), target.Content, target.Mode); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "Rendered %d files\n", len(targets))
	return nil
}

func startBridge(ctx context.Context, out io.Writer, args []string) error {
	flags := commandFlags(out, "den doh-bridge")
	listen := flags.String("listen", "127.0.0.1:1053", "HTTP listen address")
	upstream := flags.String("upstream", "127.0.0.1:5353", "UDP/TCP DNS upstream")
	path := flags.String("path", "/dq", "DoH URL path")
	if run, err := parseCommand(flags, args); !run {
		return err
	}
	if !strings.HasPrefix(*path, "/") || strings.ContainsAny(*path, "?#\r\n ") {
		return errors.New("DoH path must be an absolute URL path")
	}
	if _, _, err := net.SplitHostPort(*listen); err != nil {
		return errors.New("invalid DoH listen address")
	}
	if _, _, err := net.SplitHostPort(*upstream); err != nil {
		return errors.New("invalid DNS upstream address")
	}
	return doh.Serve(ctx, *listen, *upstream, *path)
}

func certificate(out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: den cert inspect|export|extract (see den help)")
	}
	switch args[0] {
	case "inspect":
		flags := commandFlags(out, "den cert inspect")
		path := flags.String("cert", "", "certificate chain PEM")
		key := flags.String("key", "", "private key PEM")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		if *path == "" || *key == "" {
			return errors.New("certificate command requires --cert and --key")
		}
		info, err := cert.Inspect(*path, *key)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(info)
	case "extract":
		flags := commandFlags(out, "den cert extract")
		path := flags.String("zip", "", "certificate ZIP")
		outDir := flags.String("out-dir", "", "certificate output directory")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		if *path == "" || *outDir == "" {
			return errors.New("certificate extract requires --zip and --out-dir")
		}
		_, _, err := cert.ExtractZip(*path, *outDir)
		return err
	default:
		return errors.New("unknown certificate command (see den help)")
	}
}

func updateDNS(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	flags := commandFlags(out, "den ddns run")
	path := flags.String("state", "", "Schema v2 state file")
	force := flags.Bool("force", false, "update records even when the cache matches")
	if run, err := parseCommand(flags, args); !run {
		return err
	}
	var changed bool
	var err error
	if *path == "" {
		changed, err = a.DDNSRun(ctx, *force)
	} else {
		st, loadErr := state.Load(*path)
		if loadErr != nil {
			return loadErr
		}
		changed, err = a.DDNS.Run(ctx, st.DDNS, ddns.CachePath(*path), *force)
	}
	if err != nil {
		return err
	}
	if changed {
		fmt.Fprintln(out, "Cloudflare DNS records updated")
	} else {
		fmt.Fprintln(out, "DNS addresses unchanged")
	}
	return nil
}

func count(args []string, least, most int) error {
	if len(args) < least || len(args) > most {
		return errors.New("unexpected number of arguments (see den help)")
	}
	return nil
}

func printResult[T any](out io.Writer, get func(context.Context) (T, error), ctx context.Context) error {
	value, err := get(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(value)
}

func csv(values string) []string {
	if values == "" {
		return nil
	}
	result := strings.Split(values, ",")
	for i := range result {
		result[i] = strings.TrimSpace(result[i])
	}
	return result
}

// splitFlags permits flags after positional arguments without echoing rejected values.
func splitFlags(flags *flag.FlagSet, args []string) ([]string, bool, error) {
	var options, values []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			values = append(values, args[i+1:]...)
			break
		}
		if arg == "-h" || arg == "--help" {
			flags.PrintDefaults()
			return nil, false, nil
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			values = append(values, arg)
			continue
		}
		name, _, supplied := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		f := flags.Lookup(name)
		if f == nil {
			return nil, false, errors.New("invalid option for " + flags.Name() + " (see --help)")
		}
		options = append(options, arg)
		boolean, ok := f.Value.(interface{ IsBoolFlag() bool })
		if !supplied && !(ok && boolean.IsBoolFlag()) {
			i++
			if i == len(args) {
				return nil, false, errors.New("option requires a value")
			}
			options = append(options, args[i])
		}
	}
	run, err := parseCommand(flags, options)
	return values, run, err
}

func install(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: den install server|client --help")
	}
	flags := commandFlags(out, "den install "+args[0])
	ipv6 := flags.Bool("ipv6", false, "enable IPv6")
	switch args[0] {
	case "server":
		var req app.InstallServerRequest
		s := &req.Config
		flags.StringVar(&s.Domain, "domain", "", "server domain")
		endpoint := flags.String("endpoint", "", "server domain or domain:port")
		flags.IntVar(&s.Port, "port", 443, "TLS listener port")
		flags.StringVar(&s.Path, "path", "/xhttp", "XHTTP URL path")
		flags.StringVar(&s.Cert.CertFile, "cert", "", "certificate chain path")
		flags.StringVar(&s.Cert.KeyFile, "key", "", "private key path")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		if *endpoint != "" && s.Domain == "" {
			host, port, err := net.SplitHostPort(*endpoint)
			if err == nil {
				s.Domain = host
				s.Port, err = strconv.Atoi(port)
				if err != nil {
					return errors.New("invalid endpoint port")
				}
			} else {
				s.Domain = *endpoint
			}
		}
		if (s.Cert.CertFile == "") != (s.Cert.KeyFile == "") {
			return errors.New("server installation requires both --cert and --key when specifying a pair")
		}
		req.IPv6 = *ipv6
		return a.InstallServer(ctx, req)
	case "client":
		var req app.InstallClientRequest
		c := &req.Config
		flags.StringVar(&c.LanInterface, "lan-interface", "", "LAN interface")
		flags.StringVar(&c.LanInterface, "lan-iface", "", "LAN interface")
		flags.StringVar(&c.LanCIDR, "lan-cidr", "", "LAN address or network in CIDR format")
		dns := flags.String("china-dns", "", "comma-separated domestic DNS servers")
		flags.StringVar(&c.FallbackDoH, "fallback-doh", "", "fallback DoH through the selected proxy")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		c.ChinaDNS, req.IPv6 = csv(*dns), *ipv6
		return a.InstallClient(ctx, req)
	default:
		return errors.New("install supports server or client")
	}
}

func userCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: den user list|add <id> [uuid]|del <id>|show [id]")
	}
	switch args[0] {
	case "list":
		if err := count(args[1:], 0, 0); err != nil {
			return err
		}
		return printResult(out, a.UserList, ctx)
	case "add":
		if err := count(args[1:], 1, 2); err != nil {
			return err
		}
		uuid := ""
		if len(args) == 3 {
			uuid = args[2]
		}
		return a.UserAdd(ctx, args[1], uuid)
	case "del":
		if err := count(args[1:], 1, 1); err != nil {
			return err
		}
		return a.UserDel(ctx, args[1])
	case "show":
		if err := count(args[1:], 0, 1); err != nil {
			return err
		}
		id := ""
		if len(args) == 2 {
			id = args[1]
		}
		link, err := a.UserShow(ctx, id)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, link)
		return err
	default:
		return errors.New("unknown user operation")
	}
}

func nodeCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: den node list|add|import|use|del|ping|speedtest")
	}
	switch args[0] {
	case "list":
		if err := count(args[1:], 0, 0); err != nil {
			return err
		}
		return printResult(out, a.NodeList, ctx)
	case "ping", "speedtest":
		if err := count(args[1:], 0, 1); err != nil {
			return err
		}
		tag := ""
		if len(args) == 2 {
			tag = args[1]
		}
		results, err := a.NodeSpeedtest(ctx, tag)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(results)
	case "use":
		if err := count(args[1:], 1, 1); err != nil {
			return err
		}
		return a.NodeUse(ctx, args[1])
	case "del":
		flags := commandFlags(out, "den node del <tag> [replacement]")
		replacement := flags.String("replacement", "", "replacement primary node")
		values, run, err := splitFlags(flags, args[1:])
		if !run {
			return err
		}
		if err := count(values, 1, 2); err != nil {
			return err
		}
		if len(values) == 2 {
			*replacement = values[1]
		}
		return a.NodeDel(ctx, values[0], *replacement)
	case "import":
		flags := commandFlags(out, "den node import <tag> <link>")
		primary := flags.Bool("primary", false, "make this node primary")
		noDoH := flags.Bool("no-doh", false, "use fallback DoH")
		sni := flags.String("sni", "", "override TLS server name")
		values, run, err := splitFlags(flags, args[1:])
		if !run {
			return err
		}
		if err := count(values, 2, 2); err != nil {
			return err
		}
		return a.NodeImport(ctx, values[0], values[1], *primary, *noDoH, *sni)
	case "add":
		flags := commandFlags(out, "den node add <tag> <host> <uuid> [path]")
		n := state.NodeConfig{}
		flags.IntVar(&n.Port, "port", 443, "remote port")
		flags.StringVar(&n.Path, "path", "/xhttp", "transport path")
		flags.StringVar(&n.Protocol, "protocol", "vless", "node protocol")
		flags.StringVar(&n.Transport, "transport", "", "xhttp, ws or tcp")
		flags.StringVar(&n.SNI, "sni", "", "TLS server name")
		flags.BoolVar(&n.TLS, "tls", true, "use TLS")
		primary := flags.Bool("primary", false, "make this node primary")
		noDoH := flags.Bool("no-doh", false, "node does not offer DoH")
		values, run, err := splitFlags(flags, args[1:])
		if !run {
			return err
		}
		if err := count(values, 3, 4); err != nil {
			return err
		}
		n.Tag, n.Domain, n.UUID = values[0], values[1], values[2]
		if host, port, err := net.SplitHostPort(n.Domain); err == nil {
			n.Domain = host
			n.Port, err = strconv.Atoi(port)
			if err != nil {
				return errors.New("invalid node port")
			}
		}
		if len(values) == 4 {
			n.Path = values[3]
		}
		n.HasDoH = !*noDoH && n.TLS && n.Protocol == "vless" && (n.Transport == "" || n.Transport == "xhttp")
		return a.NodeAdd(ctx, n, *primary)
	default:
		return errors.New("unknown node operation")
	}
}

func routingCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	if len(args) == 1 && args[0] == "list" {
		return printResult(out, a.RoutingList, ctx)
	}
	if len(args) < 2 {
		return errors.New("usage: den routing list|group|preset|lan|rule")
	}
	switch args[0] + " " + args[1] {
	case "group add":
		flags := commandFlags(out, "den routing group add <tag> [node ...]")
		strategy := flags.String("strategy", "leastPing", "balancer strategy")
		nodes := flags.String("nodes", "", "comma-separated node tags")
		values, run, err := splitFlags(flags, args[2:])
		if !run {
			return err
		}
		if len(values) == 0 {
			return errors.New("routing group requires a tag")
		}
		group := state.PolicyGroup{Tag: values[0], Strategy: *strategy, Nodes: append(csv(*nodes), values[1:]...)}
		return a.RoutingGroupAdd(ctx, group)
	case "group del":
		if err := count(args[2:], 1, 1); err != nil {
			return err
		}
		return a.RoutingGroupDel(ctx, args[2])
	case "preset list", "lan list":
		if err := count(args[2:], 0, 0); err != nil {
			return err
		}
		if args[0] == "preset" {
			return printResult(out, a.RoutingPresetList, ctx)
		}
		return printResult(out, a.RoutingLanList, ctx)
	case "preset del", "lan del":
		if err := count(args[2:], 1, 1); err != nil {
			return err
		}
		if args[0] == "preset" {
			return a.RoutingPresetDel(ctx, args[2])
		}
		return a.RoutingLanDel(ctx, args[2])
	case "preset set", "lan add":
		flags := commandFlags(out, "den routing "+args[0]+" "+args[1]+" <name>")
		outbound := flags.String("outbound", "", "outbound tag")
		group := flags.String("group", "", "policy group tag")
		var source string
		if args[0] == "lan" {
			flags.StringVar(&source, "source", "", "comma-separated source IPs or CIDRs")
		}
		values, run, err := splitFlags(flags, args[2:])
		if !run {
			return err
		}
		if err := count(values, 1, 1); err != nil {
			return err
		}
		if args[0] == "preset" {
			return a.RoutingPresetSet(ctx, values[0], *outbound, *group)
		}
		return a.RoutingLanAdd(ctx, values[0], csv(source), *outbound, *group)
	case "rule add":
		flags := commandFlags(out, "den routing rule add")
		source := flags.String("source", "", "comma-separated source IPs or CIDRs")
		domain := flags.String("domain", "", "comma-separated domain matchers")
		ip := flags.String("ip", "", "comma-separated IP matchers")
		outbound := flags.String("outbound", "", "outbound tag")
		group := flags.String("group", "", "policy group tag")
		if run, err := parseCommand(flags, args[2:]); !run {
			return err
		}
		return a.RoutingRuleAdd(ctx, state.RoutingRule{Source: csv(*source), Domain: csv(*domain), IP: csv(*ip), Outbound: *outbound, Group: *group})
	case "rule del":
		if err := count(args[2:], 1, 1); err != nil {
			return err
		}
		index, err := strconv.Atoi(args[2])
		if err != nil {
			return errors.New("invalid routing rule number")
		}
		return a.RoutingRuleDel(ctx, index)
	default:
		return errors.New("unknown routing operation")
	}
}

func forwardCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: den forward list|add <name> <listen-port> <target-host> <target-port>|del <name>")
	}
	switch args[0] {
	case "list":
		if err := count(args[1:], 0, 0); err != nil {
			return err
		}
		return printResult(out, a.ForwardList, ctx)
	case "add":
		flags := commandFlags(out, "den forward add <name> <listen-port> <target-host> <target-port>")
		proto := flags.String("proto", "tcp", "forwarding protocol")
		public := flags.Int("public-port", 0, "public port")
		values, run, err := splitFlags(flags, args[1:])
		if !run {
			return err
		}
		if err := count(values, 4, 4); err != nil {
			return err
		}
		listen, err := strconv.Atoi(values[1])
		target, targetErr := strconv.Atoi(values[3])
		if err != nil || targetErr != nil {
			return errors.New("invalid forwarding port")
		}
		return a.ForwardAdd(ctx, state.ForwardRule{Name: values[0], ListenPort: listen, TargetHost: values[2],
			TargetPort: target, Proto: *proto, PublicPort: *public})
	case "del":
		if err := count(args[1:], 1, 1); err != nil {
			return err
		}
		return a.ForwardDel(ctx, args[1])
	default:
		return errors.New("unknown forward operation")
	}
}

func rproxyCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: den rproxy enable|disable|list|add|del")
	}
	switch args[0] {
	case "enable":
		flags := commandFlags(out, "den rproxy enable")
		server := flags.String("server", "", "server host:port")
		var req app.RproxyEnableRequest
		flags.StringVar(&req.UUID, "uuid", "", "pairing UUID")
		flags.StringVar(&req.Security, "security", "tls", "tls or none")
		flags.StringVar(&req.SNI, "sni", "", "TLS server name (defaults to server host)")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		host, portText, err := net.SplitHostPort(*server)
		port, portErr := strconv.Atoi(portText)
		if err != nil || portErr != nil || host == "" || port < 1 || port > 65535 {
			return errors.New("--server requires a host and a valid port")
		}
		req.ServerHost, req.ServerPort = host, port
		return a.RproxyEnable(ctx, req)
	case "disable", "list":
		if err := count(args[1:], 0, 0); err != nil {
			return err
		}
		if args[0] == "disable" {
			return a.RproxyDisable(ctx)
		}
		return printResult(out, a.RproxyList, ctx)
	case "add":
		flags := commandFlags(out, "den rproxy add <name> <ext_port> <target_host> <target_port>")
		proto := flags.String("proto", "tcp", "tcp, udp, or tcp,udp")
		tag := flags.String("tag", "", "mapping tag (defaults to name)")
		values, run, err := splitFlags(flags, args[1:])
		if !run {
			return err
		}
		if err := count(values, 4, 4); err != nil {
			return err
		}
		extPort, err := strconv.Atoi(values[1])
		targetPort, targetErr := strconv.Atoi(values[3])
		if err != nil || targetErr != nil {
			return errors.New("invalid rproxy mapping port")
		}
		return a.RproxyAdd(ctx, values[0], extPort, values[2], targetPort, *proto, *tag)
	case "del":
		if err := count(args[1:], 1, 1); err != nil {
			return err
		}
		return a.RproxyDel(ctx, args[1])
	default:
		return errors.New("unknown rproxy operation")
	}
}

func fwdCommand(ctx context.Context, a *app.App, out io.Writer, which string, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: den " + which + " enable|disable|transport|user|show")
	}
	switch args[0] {
	case "enable":
		flags := commandFlags(out, "den "+which+" enable")
		var req app.FwdEnableRequest
		flags.StringVar(&req.Domain, "domain", "", "TLS domain")
		flags.StringVar(&req.PublicHost, "public-host", "", "public host for pairing")
		flags.IntVar(&req.PublicPort, "public-port", 0, "public port for pairing")
		port := 18443
		if which == "fwd1" {
			port = 18444
		}
		flags.IntVar(&req.ListenPort, "listen-port", port, "local listener port")
		flags.StringVar(&req.Transport, "transport", "xhttp", "xhttp or tcp")
		flags.StringVar(&req.Path, "path", "", "XHTTP path")
		flags.StringVar(&req.User, "user", "main", "initial user ID")
		flags.StringVar(&req.UUID, "uuid", "", "initial pairing UUID (generated if omitted)")
		flags.StringVar(&req.CertPath, "cert", "", "certificate PEM")
		flags.StringVar(&req.KeyPath, "key", "", "private key PEM")
		flags.StringVar(&req.ZipPath, "cert-zip", "", "certificate ZIP")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		return a.FwdEnable(ctx, which, req)
	case "disable":
		if err := count(args[1:], 0, 0); err != nil {
			return err
		}
		return a.FwdDisable(ctx, which)
	case "transport":
		if err := count(args[1:], 1, 1); err != nil {
			return err
		}
		return a.FwdSetTransport(ctx, which, args[1])
	case "user":
		return fwdUserCommand(ctx, a, out, which, args[1:])
	case "show":
		if err := count(args[1:], 0, 1); err != nil {
			return err
		}
		id := ""
		if len(args) == 2 {
			id = args[1]
		}
		share, err := a.FwdShow(ctx, which, id)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "%s\nTransport: %s\n", share.Link, share.Transport)
		return err
	default:
		return errors.New("unknown forwarding entry operation")
	}
}

func fwdUserCommand(ctx context.Context, a *app.App, out io.Writer, which string, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: den " + which + " user list|add <id> [uuid]|del <id>")
	}
	switch args[0] {
	case "list":
		if err := count(args[1:], 0, 0); err != nil {
			return err
		}
		ids, err := a.FwdUserList(ctx, which)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(ids)
	case "add":
		if err := count(args[1:], 1, 2); err != nil {
			return err
		}
		uuid := ""
		if len(args) == 3 {
			uuid = args[2]
		}
		return a.FwdUserAdd(ctx, which, args[1], uuid)
	case "del":
		if err := count(args[1:], 1, 1); err != nil {
			return err
		}
		return a.FwdUserDel(ctx, which, args[1])
	default:
		return errors.New("unknown forwarding user operation")
	}
}

func featureCommand(ctx context.Context, a *app.App, out io.Writer, feature string, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: den " + feature + " status|enable|disable (see den help)")
	}
	action := args[0]
	if action == "status" {
		if err := count(args[1:], 0, 0); err != nil {
			return err
		}
		status, err := a.Status(ctx)
		if err != nil {
			return err
		}
		var value any
		switch feature {
		case "warp":
			value = status.Server != nil && status.Server.WARP
		case "adblock":
			value = status.Client != nil && status.Client.Adblock
		case "perf":
			if status.Client == nil {
				return errors.New("perf requires the client role")
			}
			value = status.Client.Perf
		case "ipv6":
			value = status.IPv6
		case "ddns":
			value = status.DDNS
		case "autoupdate":
			value = status.AutoUpdate
		case "ui":
			value = status.UI
		}
		return json.NewEncoder(out).Encode(value)
	}
	if feature == "ddns" && action == "run" {
		return updateDNS(ctx, a, out, args[1:])
	}
	if feature == "adblock" {
		switch action {
		case "allow", "unallow", "block", "unblock":
			if err := count(args[1:], 1, 1); err != nil {
				return err
			}
			if action == "allow" || action == "unallow" {
				return a.AdblockAllow(ctx, args[1], action == "allow")
			}
			return a.AdblockBlock(ctx, args[1], action == "block")
		}
	}
	if feature == "perf" {
		return perfCommand(ctx, a, out, args)
	}
	if action != "enable" && action != "disable" {
		return errors.New("unknown feature operation")
	}
	enabled := action == "enable"
	flags := commandFlags(out, "den "+feature+" "+action)
	switch feature {
	case "ipv6", "adblock":
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		if feature == "ipv6" {
			return a.IPv6Set(ctx, enabled)
		}
		return a.AdblockSet(ctx, enabled)
	case "warp":
		key := flags.String("private-key", "", "WireGuard private key")
		public := flags.String("public-key", "", "WireGuard peer public key")
		address := flags.String("address", "", "comma-separated tunnel addresses")
		endpoint := flags.String("endpoint", "", "WireGuard peer endpoint")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		return a.WarpSet(ctx, func(cfg *state.WarpConfig) {
			cfg.Enabled = enabled
			flags.Visit(func(f *flag.Flag) {
				switch f.Name {
				case "private-key":
					cfg.PrivateKey = *key
				case "public-key":
					cfg.PublicKey = *public
				case "address":
					cfg.Address = csv(*address)
				case "endpoint":
					cfg.Endpoint = *endpoint
				}
			})
		})
	case "ddns":
		domain := flags.String("domain", "", "Cloudflare record name")
		token := flags.String("token-file", "", "0600 Cloudflare token file")
		ipv4 := flags.Bool("ipv4", true, "update A record")
		ipv6 := flags.Bool("ipv6", false, "update AAAA record")
		proxied := flags.Bool("proxied", false, "enable Cloudflare proxy")
		interval := flags.Int("interval", 5, "update interval in minutes")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		return a.DDNSSet(ctx, func(cfg *state.DDNSConfig) {
			if cfg.Provider == "" {
				cfg.Provider, cfg.IPv4 = "cloudflare", true
			}
			cfg.Enabled = enabled
			flags.Visit(func(f *flag.Flag) {
				switch f.Name {
				case "domain":
					cfg.Domain = *domain
				case "token-file":
					cfg.TokenFile = *token
				case "ipv4":
					cfg.IPv4 = *ipv4
				case "ipv6":
					cfg.IPv6 = *ipv6
				case "proxied":
					cfg.Proxied = *proxied
				case "interval":
					cfg.IntervalMin = *interval
				}
			})
		})
	case "autoupdate":
		rulesCron := flags.String("rules-cron", "", "five-field rules update schedule")
		binaryCron := flags.String("binary-cron", "", "five-field binary update schedule")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		return a.AutoUpdateSet(ctx, func(cfg *state.AutoUpdateConfig) {
			cfg.Enabled = enabled
			flags.Visit(func(f *flag.Flag) {
				switch f.Name {
				case "rules-cron":
					cfg.RulesCron = *rulesCron
				case "binary-cron":
					cfg.BinaryCron = *binaryCron
				}
			})
		})
	case "ui":
		listen := flags.String("listen", "127.0.0.1", "UI listen address")
		port := flags.Int("port", 8080, "UI listen port")
		user := flags.String("auth-user", "", "UI user")
		hash := flags.String("password-hash", "", "precomputed password hash")
		tls := flags.Bool("tls", false, "enable UI TLS")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		return a.UISet(ctx, func(cfg *state.UIConfig) {
			cfg.Enabled = enabled
			if cfg.Listen == "" {
				cfg.Listen = *listen
			}
			flags.Visit(func(f *flag.Flag) {
				switch f.Name {
				case "listen":
					cfg.Listen = *listen
				case "port":
					cfg.Port = *port
				case "auth-user":
					cfg.AuthUser = *user
				case "password-hash":
					cfg.PasswordHash = *hash
				case "tls":
					cfg.TLS = *tls
				}
			})
		})
	}
	return errors.New("unknown feature")
}

func perfCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	flags := commandFlags(out, "den perf cn-direct|flowtable|cake on|off")
	bandwidth := flags.String("bandwidth", "", "CAKE bandwidth")
	values, run, err := splitFlags(flags, args)
	if !run {
		return err
	}
	if len(values) != 2 || (values[1] != "on" && values[1] != "off") {
		return errors.New("usage: den perf cn-direct|flowtable|cake on|off")
	}
	switch values[0] {
	case "cn-direct", "flowtable", "cake":
	default:
		return errors.New("unknown performance feature")
	}
	enabled := values[1] == "on"
	return a.PerfSet(ctx, func(cfg *state.PerfConfig) {
		switch values[0] {
		case "cn-direct":
			cfg.CNDirect = enabled
		case "flowtable":
			cfg.Flowtable = enabled
		case "cake":
			cfg.CAKE = enabled
			flags.Visit(func(f *flag.Flag) {
				if f.Name == "bandwidth" {
					cfg.CAKEBandwidth = *bandwidth
				}
			})
		}
	})
}

func certCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: den cert inspect|import|export|extract|sync|issue|renew")
	}
	switch args[0] {
	case "issue", "renew":
		return acmeCommand(ctx, a, out, args)
	case "inspect", "extract":
		return certificate(out, args)
	case "export", "import":
		flags := commandFlags(out, "den cert "+args[0])
		chain := flags.String("cert", "", "certificate chain PEM")
		key := flags.String("key", "", "private key PEM")
		if args[0] == "import" {
			archive := flags.String("zip", "", "certificate ZIP")
			if run, err := parseCommand(flags, args[1:]); !run {
				return err
			}
			return a.CertImport(ctx, app.CertImportRequest{CertPath: *chain, KeyPath: *key, ZipPath: *archive})
		}
		archive := flags.String("out", "", "output ZIP file")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		if *archive == "" {
			return errors.New("certificate export requires --out")
		}
		if *chain == "" && *key == "" {
			return a.CertExport(ctx, *archive)
		}
		if *chain == "" || *key == "" {
			return errors.New("provide both --cert and --key")
		}
		return cert.ExportZip(*chain, *key, *archive)
	case "sync":
		if len(args) < 2 {
			return errors.New("usage: den cert sync list|add|del|run")
		}
		values := args[2:]
		switch args[1] {
		case "list":
			if err := count(values, 0, 0); err != nil {
				return err
			}
			return printResult(out, a.CertSyncList, ctx)
		case "add":
			if err := count(values, 2, 3); err != nil {
				return err
			}
			port := 22
			if len(values) == 3 {
				var err error
				port, err = strconv.Atoi(values[2])
				if err != nil {
					return errors.New("invalid SSH port")
				}
			}
			return a.CertSyncAdd(ctx, cert.SyncTarget{Name: values[0], Target: values[1], Port: port})
		case "del":
			if err := count(values, 1, 1); err != nil {
				return err
			}
			return a.CertSyncDel(ctx, values[0])
		case "run":
			if err := count(values, 0, 1); err != nil {
				return err
			}
			name := ""
			if len(values) == 1 {
				name = values[0]
			}
			result, err := a.CertSyncRun(ctx, name)
			if result != nil {
				return errors.Join(json.NewEncoder(out).Encode(result), err)
			}
			return err
		}
	}
	return errors.New("unknown certificate operation")
}

func webCommand(ctx context.Context, a *app.App, in io.Reader, out io.Writer, isTTY bool, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: den ui serve|passwd|status|enable|disable")
	}
	switch args[0] {
	case "passwd":
		if err := count(args[1:], 0, 1); err != nil {
			return err
		}
		var password string
		if len(args) == 2 {
			password = args[1]
		} else {
			var err error
			inputTTY := isTTY
			if f, ok := in.(*os.File); ok {
				inputTTY = terminal(f)
			}
			password, err = menu.ReadSecret(in, inputTTY)
			if err != nil {
				return err
			}
		}
		encoded, err := webui.HashPassword(password)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, encoded)
		return err
	case "serve":
		flags := commandFlags(out, "den ui serve")
		addr := flags.String("listen", "", "HTTP listen address (default 127.0.0.1:8080 or UI state)")
		path := flags.String("state", "", "Schema v2 state file")
		demo := flags.Bool("demo", false, "serve an in-memory UI preview")
		logPath := flags.String("dns-log", "", "mosdns query log file")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		return serveWeb(ctx, a, *addr, *path, *logPath, *demo)
	default:
		return featureCommand(ctx, a, out, "ui", args)
	}
}

func serveWeb(ctx context.Context, a *app.App, addr, path, logPath string, demo bool) error {
	var handler http.Handler
	var chain, key string
	if demo {
		if addr == "" {
			addr = "127.0.0.1:8080"
		}
		handler = webui.NewDemoHandler()
	} else {
		copy := *a
		if path != "" {
			absolute, err := filepath.Abs(path)
			if err != nil {
				return errors.New("cannot resolve Web UI state path")
			}
			if absolute != a.Txn.StatePath {
				dir := filepath.Dir(absolute)
				copy.Txn = txn.Manager{StatePath: absolute, StatePrevPath: filepath.Join(dir, "state.prev.json"),
					TxnDir: filepath.Join(dir, ".txn"), LockPath: filepath.Join(dir, ".txn", "lock")}
				copy.Opts.EtcDir, copy.Opts.RulesDir = dir, filepath.Join(dir, "rules")
			}
		}
		st, err := state.Load(copy.Txn.StatePath)
		if err != nil {
			return errors.New("cannot load Web UI state")
		}
		if addr == "" {
			addr = st.UI.Address()
		}
		if st.UI != nil && st.UI.TLS {
			chain, key, err = copy.UITLSPaths()
			if err != nil {
				return err
			}
		}
		handler, err = webui.NewHandler(&copy, webui.Options{ListenAddr: addr, DNSLogPath: logPath})
		if err != nil {
			return err
		}
	}
	server := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return errors.New("cannot bind Web UI listener")
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		if chain != "" {
			done <- server.ServeTLS(listener, chain, key)
		} else {
			done <- server.Serve(listener)
		}
	}()
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			return errors.New("Web UI server stopped unexpectedly")
		}
		return nil
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			return errors.Join(err, server.Close())
		}
		return nil
	}
}

func maintenanceApp(a *app.App, statePath string) (*app.App, error) {
	if statePath == "" || statePath == a.Txn.StatePath {
		return a, nil
	}
	absolute, err := filepath.Abs(statePath)
	if err != nil {
		return nil, errors.New("invalid maintenance state path")
	}
	copy := *a
	dir := filepath.Dir(absolute)
	copy.Txn = txn.Manager{StatePath: absolute, StatePrevPath: filepath.Join(dir, "state.prev.json"),
		TxnDir: filepath.Join(dir, ".txn"), LockPath: filepath.Join(dir, ".txn", "lock")}
	copy.Opts.EtcDir, copy.Opts.RulesDir = dir, filepath.Join(dir, "rules")
	return &copy, nil
}

func acmeCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	flags := commandFlags(out, "den cert "+args[0])
	path := flags.String("state", "", "Schema v2 state file")
	var req acme.IssueRequest
	flags.BoolVar(&req.Staging, "staging", false, "use the ACME staging CA")
	if args[0] == "issue" {
		flags.StringVar(&req.Domain, "domain", "", "base domain for certificate wildcard SANs")
		flags.StringVar(&req.CFToken, "cf-token", "", "Cloudflare DNS token")
		flags.StringVar(&req.TokenFile, "token-file", "", "0600 token input or persistence file")
		flags.StringVar(&req.Email, "email", "", "ACME contact email")
		if run, err := parseCommand(flags, args[1:]); !run {
			return err
		}
		selected, err := maintenanceApp(a, *path)
		if err != nil {
			return err
		}
		result, err := selected.CertIssue(ctx, req)
		if result != nil {
			_, writeErr := fmt.Fprintf(out, "Certificate issued. Expires %s\n", result.Info.NotAfter.Format(time.RFC3339))
			return errors.Join(writeErr, err)
		}
		return err
	}
	days := flags.Int("days", 30, "renew when this many days remain")
	force := flags.Bool("force", false, "renew regardless of remaining validity")
	if run, err := parseCommand(flags, args[1:]); !run {
		return err
	}
	selected, err := maintenanceApp(a, *path)
	if err != nil {
		return err
	}
	renewed, err := selected.CertRenew(ctx, acme.RenewRequest{IssueRequest: req, Days: *days, Force: *force})
	if renewed {
		_, writeErr := fmt.Fprintln(out, "Certificate renewed")
		return errors.Join(writeErr, err)
	}
	if err == nil {
		_, err = fmt.Fprintln(out, "Certificate renewal is not due")
	}
	return err
}

type mirrorFlags []string

func (flags *mirrorFlags) String() string { return strings.Join(*flags, ",") }
func (flags *mirrorFlags) Set(value string) error {
	*flags = append(*flags, value)
	return nil
}

func rulesUpdateCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	flags := commandFlags(out, "den rules update")
	var opts updater.RulesOptions
	var mirrors mirrorFlags
	flags.StringVar(&opts.OfflineDir, "offline-dir", "", "directory with rule files and SHA256 checksums")
	flags.StringVar(&opts.RulesDir, "rules-dir", "", "rules installation directory")
	flags.StringVar(&opts.BaseURL, "base-url", os.Getenv("DEN_RULES_BASE_URL"), "alternate source carrying all rule files and checksums")
	flags.Var(&mirrors, "mirror", "fallback prefix for upstream URLs; repeatable")
	noApply := flags.Bool("no-apply", false, "publish verified rule sources without activating services")
	path := flags.String("state", "", "Schema v2 state file")
	if run, err := parseCommand(flags, args); !run {
		return err
	}
	opts.Mirrors = mirrors
	selected, err := maintenanceApp(a, *path)
	if err != nil {
		return err
	}
	result, err := selected.RulesUpdate(ctx, opts, *noApply)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func binaryUpdateCommand(ctx context.Context, a *app.App, out io.Writer, args []string) error {
	flags := commandFlags(out, "den update")
	var opts updater.BinaryOptions
	flags.StringVar(&opts.FilePath, "file", "", "local executable update")
	flags.StringVar(&opts.URL, "url", "", "executable download URL")
	flags.StringVar(&opts.SHA256, "sha256", "", "expected SHA256 or use the source checksum sidecar")
	flags.StringVar(&opts.TargetPath, "target", "", "installed binary path")
	if run, err := parseCommand(flags, args); !run {
		return err
	}
	result, err := a.BinaryUpdate(ctx, opts)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}
