package render

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/stuinx/den/internal/state"
	"github.com/stuinx/den/internal/txn"
)

type Options struct {
	EtcDir           string
	RunDir           string
	RulesDir         string
	NginxConfPath    string
	NginxSiteDir     string
	SystemdDir       string
	SysctlDir        string
	UnboundConfPath  string
	StatePath        string
	DenPath          string
	XrayPath         string
	MosdnsPath       string
	NFTPath          string
	IPPath           string
	TCPath           string
	WGQuickPath      string
	LANAddress       string
	LanIP            string
	WithoutGeoAssets bool
	SysctlPath       string
	DNSLogPath       string
}

func DefaultOptions() Options {
	opts, _ := (Options{}).defaults()
	return opts
}

var (
	safePath  = regexp.MustCompile(`^/[A-Za-z0-9_/+.@-]+$`)
	safeRoute = regexp.MustCompile(`^/[A-Za-z0-9_/+.~-]*$`)
	safeTag   = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
)

func (o Options) defaults() (Options, error) {
	if o.EtcDir == "" {
		o.EtcDir = "/etc/den"
	}
	for _, entry := range []struct {
		ptr  *string
		path string
	}{
		{&o.RunDir, "/run/den"}, {&o.RulesDir, o.EtcDir + "/rules"},
		{&o.NginxConfPath, "/etc/nginx/conf.d/nginx-den.conf"}, {&o.NginxSiteDir, "/var/www/den"},
		{&o.SystemdDir, "/etc/systemd/system"}, {&o.SysctlDir, "/etc/sysctl.d"},
		{&o.UnboundConfPath, "/etc/unbound/unbound.conf.d/unbound-den.conf"},
		{&o.DNSLogPath, o.EtcDir + "/mosdns.log"}, {&o.StatePath, o.EtcDir + "/state.json"}, {&o.DenPath, "/usr/local/bin/den"},
		{&o.XrayPath, "/usr/local/bin/xray"}, {&o.MosdnsPath, "/usr/local/bin/mosdns"},
		{&o.NFTPath, "/usr/sbin/nft"}, {&o.IPPath, "/usr/sbin/ip"}, {&o.TCPath, "/usr/sbin/tc"},
		{&o.WGQuickPath, "/usr/bin/wg-quick"}, {&o.EtcDir, "/etc/den"},
		{&o.SysctlPath, "/usr/sbin/sysctl"},
	} {
		if *entry.ptr == "" {
			*entry.ptr = entry.path
		}
		if !validPath(*entry.ptr) {
			return Options{}, errors.New("render options must use clean absolute paths with safe configuration characters")
		}
	}
	return o, nil
}

func validPath(path string) bool {
	return safePath.MatchString(path) && filepath.Clean(path) == path
}

func file(path, content string) txn.Target {
	return txn.Target{Path: path, Content: []byte(content), Mode: 0644}
}

func secret(path, content string) txn.Target {
	return txn.Target{Path: path, Content: []byte(content), Mode: 0600}
}

type object map[string]any

func xrayFile(path string, config object) (txn.Target, error) {
	content, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return txn.Target{}, errors.New("cannot encode Xray configuration")
	}
	return txn.Target{Path: path, Content: append(content, '\n'), Mode: 0600}, nil
}

func vlessUsers(users []state.User) []object {
	clients := make([]object, 0, len(users))
	for _, user := range users {
		clients = append(clients, object{"id": user.UUID})
	}
	return clients
}

func listenAddress(ipv6 bool) string {
	if ipv6 {
		return "::"
	}
	return "0.0.0.0"
}

func network(protocol string) string {
	if protocol == "" {
		return "tcp"
	}
	return protocol
}

func endpoint(addr string, defaultPort int) (string, error) {
	if parsed, err := netip.ParseAddr(addr); err == nil && parsed.Zone() == "" {
		return net.JoinHostPort(addr, strconv.Itoa(defaultPort)), nil
	}
	if parsed, err := netip.ParseAddrPort(addr); err == nil && parsed.Addr().Zone() == "" && parsed.Port() > 0 {
		return parsed.String(), nil
	}
	// The state schema already validates DNS hostnames.
	if host, port, err := net.SplitHostPort(addr); err == nil && safePath.MatchString("/"+host) {
		if value, err := strconv.Atoi(port); err == nil && value >= 1 && value <= 65535 {
			return net.JoinHostPort(host, strconv.Itoa(value)), nil
		}
	}
	if !strings.ContainsAny(addr, ":/?@[]") && addr != "" && safePath.MatchString("/"+addr) {
		return net.JoinHostPort(addr, strconv.Itoa(defaultPort)), nil
	}
	return "", errors.New("DNS bridge upstream must be a DNS host or IP endpoint")
}

const bbr = "net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n"

func (o Options) service(name, dependencies, body string) txn.Target {
	content := "[Unit]\nDescription=den " + name + "\nAfter=network-online.target\nWants=network-online.target\n" +
		dependencies + "\n[Service]\n" + body + "\n[Install]\nWantedBy=multi-user.target\n"
	return file(o.SystemdDir+"/den-"+name+".service", content)
}

func (o Options) timer(name, schedule string) txn.Target {
	return file(o.SystemdDir+"/den-"+name+".timer",
		"[Unit]\nDescription=den "+name+" schedule\n\n[Timer]\n"+schedule+
			"Unit=den-"+name+".service\n\n[Install]\nWantedBy=timers.target\n")
}

func (o Options) scheduled(st *state.State) ([]txn.Target, error) {
	var targets []txn.Target
	if cfg := st.UI; cfg != nil && cfg.Enabled {
		logArgs := ""
		if st.Role == "client" {
			logArgs = " --dns-log " + o.DNSLogPath
		}
		targets = append(targets, o.service("ui", "",
			"ExecStart="+o.DenPath+" ui serve --listen "+cfg.Address()+" --state "+o.StatePath+logArgs+
				"\nRestart=on-failure\nUMask=0077\n"))
	}
	if cfg := st.DDNS; cfg != nil && cfg.Enabled {
		interval := cfg.IntervalMin
		if interval == 0 {
			interval = 5
		}
		if interval < 1 || interval > 1440 {
			return nil, errors.New("ddns.intervalMin must be between 1 and 1440")
		}
		targets = append(targets,
			o.service("ddns", "", "Type=oneshot\nExecStart="+o.DenPath+" ddns run --state "+o.StatePath+"\n"),
			o.timer("ddns", fmt.Sprintf("OnBootSec=1min\nOnUnitActiveSec=%dmin\n", interval)))
	}
	if HasCertificateRenewal(st) {
		targets = append(targets, o.service("cert-renew", "",
			"Type=oneshot\nTimeoutStartSec=12min\nExecStart="+o.DenPath+" cert renew --state "+o.StatePath+"\n"),
			o.timer("cert-renew", "OnCalendar=daily\nPersistent=true\n"))
	}
	if cfg := st.AutoUpdate; cfg != nil && cfg.Enabled {
		if st.Role == "server" || cfg.BinaryCron != "" {
			calendar, err := timerSchedule(cfg.BinaryCron)
			if err != nil {
				return nil, fmt.Errorf("autoUpdate.binaryCron: %w", err)
			}
			targets = append(targets,
				o.service("autoupdate-binary", "", "Type=oneshot\nExecStart="+o.DenPath+" update --target "+o.DenPath+"\n"),
				o.timer("autoupdate-binary", "OnCalendar="+calendar+"\nPersistent=true\n"))
		}
		if st.Role == "client" {
			calendar, err := timerSchedule(cfg.RulesCron)
			if err != nil {
				return nil, fmt.Errorf("autoUpdate.rulesCron: %w", err)
			}
			command := o.DenPath + " rules update --state " + o.StatePath + " --rules-dir " + o.RulesDir
			targets = append(targets,
				o.service("autoupdate", "", "Type=oneshot\nExecStart="+command+"\n"),
				o.timer("autoupdate", "OnCalendar="+calendar+"\nPersistent=true\n"))
		}
	}
	return targets, nil
}

// HasCertificateRenewal matches the certificate selected by the management commands.
func HasCertificateRenewal(st *state.State) bool {
	if st == nil {
		return false
	}
	enabled := func(cfg state.CertConfig) bool {
		return cfg.CertFile != "" && cfg.KeyFile != "" && (cfg.TokenFile != "" || cfg.Token != "")
	}
	if st.Role == "server" && st.Server != nil {
		return enabled(st.Server.Cert)
	}
	if st.Role == "client" && st.Client != nil {
		for _, fwd := range []*state.FwdConfig{st.Client.Fwd0, st.Client.Fwd1} {
			if fwd != nil && fwd.Enabled {
				return enabled(fwd.Cert)
			}
		}
	}
	return false
}

func timerSchedule(value string) (string, error) {
	if value == "" || value == "@daily" {
		return "daily", nil
	}
	parts := strings.Fields(value)
	if len(parts) != 5 || strings.ContainsAny(value, "\r\n") {
		return "", errors.New("expected a five-field cron expression")
	}
	// systemd calendar lists and repetitions cover minute/hour/date cron schedules.
	limits := [][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	for i, part := range parts {
		var err error
		parts[i], err = calendarField(part, limits[i][0], limits[i][1])
		if err != nil {
			return "", err
		}
	}
	day := ""
	if parts[4] != "*" {
		if parts[2] != "*" {
			return "", errors.New("schedule must use either day-of-month or day-of-week")
		}
		var weekdays []string
		for _, item := range strings.Split(parts[4], ",") {
			value, err := strconv.Atoi(item)
			if err != nil {
				return "", errors.New("schedule weekdays must be numeric values")
			}
			weekdays = append(weekdays, []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}[value%7])
		}
		day = strings.Join(weekdays, ",") + " "
	}
	return day + "*-" + parts[3] + "-" + parts[2] + " " + parts[1] + ":" + parts[0] + ":00", nil
}

func calendarField(value string, low, high int) (string, error) {
	if value == "*" {
		return value, nil
	}
	items := strings.Split(value, ",")
	for i, item := range items {
		base, step, stepped := strings.Cut(item, "/")
		if stepped {
			n, err := strconv.Atoi(step)
			if err != nil || n <= 0 || n > high-low+1 || strconv.Itoa(n) != step {
				return "", errors.New("invalid step in schedule")
			}
		}
		start, end, ranged := strings.Cut(base, "-")
		if stepped && base == "*" {
			start, end, ranged = strconv.Itoa(low), strconv.Itoa(high), true
		}
		a, err := strconv.Atoi(start)
		if err != nil || a < low || a > high || !numeric.MatchString(start) {
			return "", errors.New("invalid value in schedule")
		}
		items[i] = strconv.Itoa(a)
		if ranged {
			b, err := strconv.Atoi(end)
			if err != nil || b < a || b > high || !numeric.MatchString(end) {
				return "", errors.New("invalid range in schedule")
			}
			items[i] += ".." + strconv.Itoa(b)
		}
		if stepped {
			items[i] += "/" + step
		}
	}
	return strings.Join(items, ","), nil
}

var numeric = regexp.MustCompile(`^[0-9]+$`)

const xrayQuiet = "StandardOutput=null\nStandardError=null\n"
