package menu

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unsafe"

	"github.com/stuinx/den/internal/acme"
	"github.com/stuinx/den/internal/app"
	"github.com/stuinx/den/internal/cert"
	"github.com/stuinx/den/internal/state"
	"github.com/stuinx/den/internal/updater"
)

func Dashboard(out io.Writer, report *app.StatusReport, color bool) {
	fmt.Fprintf(out, "============ DEN %s ============\n", strings.ToUpper(report.Role))
	fmt.Fprintf(out, "版本 %s   OS/Kernel/Arch %s / %s / %s\n", report.Version, report.OS, report.Kernel, report.Arch)
	for _, service := range report.Services {
		fmt.Fprintf(out, "%s %s\n", pad(service.Name, 16), badge(service.Badge, color))
	}
	expiry := report.SSLStatus
	if report.SSLExpiry != nil {
		expiry += " " + report.SSLExpiry.UTC().Format("2006-01-02")
	}
	fmt.Fprintf(out, "%s %s\n", pad("SSL 到期", 16), expiry)
	fmt.Fprintf(out, "%s %s\n", pad("IPv6", 16), badge(enabled(report.IPv6), color))
	if s := report.Server; s != nil {
		fmt.Fprintf(out, "监听 %s:%d   用户 %d   转发 %d   DNS %s\n", s.Domain, s.Port, s.Users, s.Forwards, s.DoHMode)
	}
	if c := report.Client; c != nil {
		fmt.Fprintf(out, "主节点 %s   节点 %d   策略组 %d\n", c.PrimaryTag, c.Nodes, c.Groups)
		fmt.Fprintln(out, "规则文件")
		names := make([]string, 0, len(c.Rules))
		for name := range c.Rules {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			status := app.Inactive
			if c.Rules[name] {
				status = app.Active
			}
			fmt.Fprintf(out, "%s %s\n", pad(name, 20), badge(status, color))
		}
	}
}

func enabled(on bool) string {
	if on {
		return app.Active
	}
	return app.Disabled
}

func badge(value string, color bool) string {
	if !color {
		return value
	}
	code := map[string]string{app.Active: "32", app.Inactive: "31", app.Disabled: "90", app.Unknown: "33"}[value]
	if code == "" {
		return value
	}
	return "\x1b[" + code + "m" + value + "\x1b[0m"
}

func pad(value string, width int) string {
	size := 0
	for _, r := range value {
		switch {
		case unicode.Is(unicode.Mn, r), unicode.Is(unicode.Me, r), unicode.Is(unicode.Cf, r):
		case unicode.In(r, unicode.Han, unicode.Hangul, unicode.Hiragana, unicode.Katakana),
			r >= 0x3000 && r <= 0x303f, r >= 0xff01 && r <= 0xff60, r >= 0xffe0 && r <= 0xffe6:
			size += 2
		default:
			size++
		}
	}
	return value + strings.Repeat(" ", max(0, width-size))
}

type session struct {
	ctx   context.Context
	app   *app.App
	in    *bufio.Scanner
	input io.Reader
	out   io.Writer
	tty   bool
	color bool
}

var errBack = errors.New("return to menu")

func Run(ctx context.Context, a *app.App, in io.Reader, out io.Writer, isTTY bool) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 1024), 128<<10)
	s := &session{ctx: ctx, app: a, in: scanner, input: in, out: out, tty: isTTY,
		color: isTTY && os.Getenv("NO_COLOR") == "" || os.Getenv("DEN_FORCE_COLOR") == "1"}
	err := s.main()
	if errors.Is(err, io.EOF) || errors.Is(err, errBack) {
		return nil
	}
	return err
}

func (s *session) main() error {
	for {
		report, err := s.app.Status(s.ctx)
		if err != nil {
			return err
		}
		Dashboard(s.out, report, s.color)
		fmt.Fprintln(s.out, "1) 刷新状态  2) 应用配置")
		if report.Role == "server" {
			fmt.Fprintln(s.out, "3) 用户管理  4) 转发与 WARP")
		} else if report.Role == "client" {
			fmt.Fprintln(s.out, "3) 节点管理  4) 分流与性能")
		}
		fmt.Fprintln(s.out, "5) 证书管理  6) 系统功能  0) 退出")
		choice, err := s.ask("请选择", false)
		if err != nil {
			return err
		}
		var action error
		switch choice {
		case "1":
		case "2":
			action = s.app.Apply(s.ctx)
		case "3":
			if report.Role == "server" {
				action = s.users()
			} else if report.Role == "client" {
				action = s.nodes()
			}
		case "4":
			if report.Role == "server" {
				action = s.forwards()
			} else if report.Role == "client" {
				action = s.routing()
			}
		case "5":
			action = s.certificates()
		case "6":
			action = s.features()
		default:
			fmt.Fprintln(s.out, "无效选项")
		}
		if errors.Is(action, io.EOF) {
			return action
		}
		s.showError(action)
	}
}

func (s *session) ask(label string, secret bool) (string, error) {
	if err := s.ctx.Err(); err != nil {
		return "", err
	}
	fmt.Fprint(s.out, label, " > ")
	var restore func()
	if secret && s.tty {
		if f, ok := s.input.(*os.File); ok {
			restore = disableEcho(f)
		}
	}
	ok := s.in.Scan()
	if restore != nil {
		restore()
		fmt.Fprintln(s.out)
	}
	if !ok {
		if err := s.in.Err(); err != nil {
			return "", errors.New("无法读取菜单输入")
		}
		return "", io.EOF
	}
	value := strings.TrimSpace(s.in.Text())
	if value == "0" || strings.EqualFold(value, "q") {
		return "", errBack
	}
	return value, nil
}

// ReadSecret reads one password line, suppressing terminal echo when available.
func ReadSecret(in io.Reader, tty bool) (string, error) {
	if f, ok := in.(*os.File); ok && tty {
		if restore := disableEcho(f); restore != nil {
			defer restore()
		}
	}
	line, err := bufio.NewReader(io.LimitReader(in, 4098)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", errors.New("cannot read password")
	}
	return strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"), nil
}

func disableEcho(f *os.File) func() {
	// Linux TCGETS/TCSETS and Darwin TIOCGETA/TIOCSETA.
	get, set := uintptr(0x5401), uintptr(0x5402)
	if runtime.GOOS == "darwin" {
		get, set = 0x40487413, 0x80487414
	}
	var original syscall.Termios
	if _, _, err := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), get, uintptr(unsafe.Pointer(&original))); err != 0 {
		return nil
	}
	hidden := original
	hidden.Lflag &^= syscall.ECHO
	if _, _, err := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), set, uintptr(unsafe.Pointer(&hidden))); err != 0 {
		return nil
	}
	return func() { _, _, _ = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), set, uintptr(unsafe.Pointer(&original))) }
}

func (s *session) form(labels ...string) ([]string, error) {
	values := make([]string, 0, len(labels))
	for _, label := range labels {
		name, secret := strings.CutPrefix(label, "*")
		value, err := s.ask(name, secret)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, nil
}

func (s *session) showError(err error) {
	if err != nil && !errors.Is(err, errBack) {
		fmt.Fprintln(s.out, "操作失败：", err)
	}
}

type item struct {
	label string
	run   func() error
}

func (s *session) submenu(title string, items ...item) error {
	for {
		fmt.Fprintln(s.out, title)
		for i, item := range items {
			fmt.Fprintf(s.out, "%d) %s\n", i+1, item.label)
		}
		fmt.Fprintln(s.out, "0) 返回")
		value, err := s.ask("请选择", false)
		if errors.Is(err, errBack) {
			return nil
		}
		if err != nil {
			return err
		}
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > len(items) {
			fmt.Fprintln(s.out, "无效选项")
			continue
		}
		err = items[n-1].run()
		if errors.Is(err, io.EOF) {
			return err
		}
		s.showError(err)
	}
}

func output[T any](s *session, read func(context.Context) (T, error)) error {
	result, err := read(s.ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(s.out).Encode(result)
}

func (s *session) users() error {
	return s.submenu("用户管理",
		item{"列出用户", func() error { return output(s, s.app.UserList) }},
		item{"新增用户（自动生成 UUID）", func() error {
			id, err := s.ask("用户 ID", false)
			if err != nil {
				return err
			}
			return s.app.UserAdd(s.ctx, id, "")
		}},
		item{"删除用户", func() error {
			id, err := s.ask("用户 ID", false)
			if err != nil {
				return err
			}
			return s.app.UserDel(s.ctx, id)
		}})
}

func (s *session) nodes() error {
	return s.submenu("节点管理",
		item{"列出节点", func() error { return output(s, s.app.NodeList) }},
		item{"导入节点", func() error {
			fields, err := s.form("节点标签", "*节点链接")
			if err != nil {
				return err
			}
			return s.app.NodeImport(s.ctx, fields[0], fields[1], false, false, "")
		}},
		item{"切换主节点", func() error {
			tag, err := s.ask("节点标签", false)
			if err != nil {
				return err
			}
			return s.app.NodeUse(s.ctx, tag)
		}},
		item{"删除节点", func() error {
			fields, err := s.form("节点标签", "替代节点（可留空）")
			if err != nil {
				return err
			}
			return s.app.NodeDel(s.ctx, fields[0], fields[1])
		}},
		item{"并发测速", func() error {
			tag, err := s.ask("节点标签（留空测试全部）", false)
			if err != nil {
				return err
			}
			results, err := s.app.NodeSpeedtest(s.ctx, tag)
			if err != nil {
				return err
			}
			return json.NewEncoder(s.out).Encode(results)
		}})
}

func (s *session) forwards() error {
	return s.submenu("转发与 WARP",
		item{"列出转发", func() error { return output(s, s.app.ForwardList) }},
		item{"新增转发", func() error {
			fields, err := s.form("名称", "监听端口", "目标主机", "目标端口", "协议（空为 tcp）")
			if err != nil {
				return err
			}
			listen, err := strconv.Atoi(fields[1])
			port, portErr := strconv.Atoi(fields[3])
			if err != nil || portErr != nil {
				return errors.New("端口必须为数字")
			}
			return s.app.ForwardAdd(s.ctx, state.ForwardRule{Name: fields[0], ListenPort: listen,
				TargetHost: fields[2], TargetPort: port, Proto: fields[4]})
		}},
		item{"删除转发", func() error {
			name, err := s.ask("名称", false)
			if err != nil {
				return err
			}
			return s.app.ForwardDel(s.ctx, name)
		}},
		item{"启用或停用 WARP", func() error {
			on, err := s.askToggle()
			if err != nil {
				return err
			}
			return s.app.WarpSet(s.ctx, func(cfg *state.WarpConfig) { cfg.Enabled = on })
		}})
}

func itemsCSV(raw string) []string {
	if raw == "" {
		return nil
	}
	items := strings.Split(raw, ",")
	for i := range items {
		items[i] = strings.TrimSpace(items[i])
	}
	return items
}

func (s *session) routing() error {
	return s.submenu("分流与性能",
		item{"列出分流", func() error { return output(s, s.app.RoutingList) }},
		item{"新增策略组", func() error {
			fields, err := s.form("组名", "节点标签（逗号分隔）")
			if err != nil {
				return err
			}
			return s.app.RoutingGroupAdd(s.ctx, state.PolicyGroup{Tag: fields[0], Nodes: itemsCSV(fields[1])})
		}},
		item{"新增规则", func() error {
			fields, err := s.form("域名匹配（逗号分隔）", "IP 匹配（逗号分隔）", "出站或策略组")
			if err != nil {
				return err
			}
			return s.app.RoutingRuleAdd(s.ctx, state.RoutingRule{
				Domain: itemsCSV(fields[0]), IP: itemsCSV(fields[1]), Outbound: fields[2]})
		}},
		item{"删除规则", func() error {
			number, err := s.ask("规则序号（从 1 开始）", false)
			if err != nil {
				return err
			}
			n, err := strconv.Atoi(number)
			if err != nil {
				return errors.New("无效规则序号")
			}
			return s.app.RoutingRuleDel(s.ctx, n)
		}},
		item{"设置性能功能", func() error {
			feature, err := s.ask("功能 cn-direct / flowtable / cake", false)
			if err != nil {
				return err
			}
			switch feature {
			case "cn-direct", "flowtable", "cake":
			default:
				return errors.New("无效性能功能")
			}
			on, err := s.askToggle()
			if err != nil {
				return err
			}
			return s.app.PerfSet(s.ctx, func(cfg *state.PerfConfig) {
				switch feature {
				case "cn-direct":
					cfg.CNDirect = on
				case "flowtable":
					cfg.Flowtable = on
				case "cake":
					cfg.CAKE = on
				}
			})
		}},
		item{"去广告", s.adblock})
}

func (s *session) askToggle() (bool, error) {
	value, err := s.ask("启用 on / 停用 off", false)
	if err != nil {
		return false, err
	}
	switch value {
	case "on":
		return true, nil
	case "off":
		return false, nil
	default:
		return false, errors.New("请输入 on 或 off")
	}
}

func (s *session) toggle(callback func(context.Context, bool) error) func() error {
	return func() error {
		on, err := s.askToggle()
		if err != nil {
			return err
		}
		return callback(s.ctx, on)
	}
}

func (s *session) adblock() error {
	return s.submenu("去广告",
		item{"启用或停用", s.toggle(s.app.AdblockSet)},
		item{"编辑白名单", s.adblockDomain(s.app.AdblockAllow)},
		item{"编辑黑名单", s.adblockDomain(s.app.AdblockBlock)})
}

func (s *session) adblockDomain(edit func(context.Context, string, bool) error) func() error {
	return func() error {
		fields, err := s.form("域名", "操作 add / del")
		if err != nil {
			return err
		}
		if fields[1] != "add" && fields[1] != "del" {
			return errors.New("请输入 add 或 del")
		}
		return edit(s.ctx, fields[0], fields[1] == "add")
	}
}

func (s *session) features() error {
	return s.submenu("系统功能",
		item{"IPv6", s.toggle(s.app.IPv6Set)},
		item{"DDNS", s.toggle(func(ctx context.Context, on bool) error {
			return s.app.DDNSSet(ctx, func(cfg *state.DDNSConfig) { cfg.Enabled = on })
		})},
		item{"运行 DDNS", func() error {
			_, err := s.app.DDNSRun(s.ctx, false)
			return err
		}},
		item{"自动更新", s.toggle(func(ctx context.Context, on bool) error {
			return s.app.AutoUpdateSet(ctx, func(cfg *state.AutoUpdateConfig) { cfg.Enabled = on })
		})},
		item{"Web UI 设置", s.toggle(func(ctx context.Context, on bool) error {
			return s.app.UISet(ctx, func(cfg *state.UIConfig) { cfg.Enabled = on })
		})},
		item{"更新规则", func() error {
			dir, err := s.ask("离线规则目录（留空从上游更新）", false)
			if err != nil {
				return err
			}
			_, err = s.app.RulesUpdate(s.ctx, updater.RulesOptions{OfflineDir: dir}, false)
			return err
		}},
		item{"更新 den", func() error {
			fields, err := s.form("离线二进制路径（留空从发布地址下载）", "SHA256（留空读取校验文件）")
			if err != nil {
				return err
			}
			_, err = s.app.BinaryUpdate(s.ctx, updater.BinaryOptions{FilePath: fields[0], SHA256: fields[1]})
			return err
		}})
}

func (s *session) certificates() error {
	return s.submenu("证书管理",
		item{"导入 ZIP", func() error {
			zip, err := s.ask("ZIP 路径", false)
			if err != nil {
				return err
			}
			return s.app.CertImport(s.ctx, app.CertImportRequest{ZipPath: zip})
		}},
		item{"导入 PEM 证书与私钥", func() error {
			fields, err := s.form("证书路径", "私钥路径")
			if err != nil {
				return err
			}
			return s.app.CertImport(s.ctx, app.CertImportRequest{CertPath: fields[0], KeyPath: fields[1]})
		}},
		item{"导出 ZIP", func() error {
			path, err := s.ask("ZIP 输出路径", false)
			if err != nil {
				return err
			}
			return s.app.CertExport(s.ctx, path)
		}},
		item{"证书同步", s.sync},
		item{"签发证书", func() error {
			fields, err := s.form("域名", "*Cloudflare Token（留空读取已配置文件）", "ACME 联系邮箱（可选）")
			if err != nil {
				return err
			}
			result, err := s.app.CertIssue(s.ctx, acme.IssueRequest{Domain: fields[0], CFToken: fields[1], Email: fields[2]})
			if result != nil {
				fmt.Fprintln(s.out, "证书已签发，到期日", result.Info.NotAfter.Format("2006-01-02"))
			}
			return err
		}},
		item{"检查续签", func() error {
			renewed, err := s.app.CertRenew(s.ctx, acme.RenewRequest{})
			if renewed {
				fmt.Fprintln(s.out, "证书已续签")
			} else if err == nil {
				fmt.Fprintln(s.out, "证书尚未到续签期")
			}
			return err
		}})
}

func (s *session) sync() error {
	return s.submenu("证书同步",
		item{"列出同步目标", func() error { return output(s, s.app.CertSyncList) }},
		item{"新增同步目标", func() error {
			fields, err := s.form("名称", "SSH 目标", "SSH 端口（空为 22）")
			if err != nil {
				return err
			}
			port := 22
			if fields[2] != "" {
				port, err = strconv.Atoi(fields[2])
				if err != nil {
					return errors.New("SSH 端口必须为数字")
				}
			}
			return s.app.CertSyncAdd(s.ctx, cert.SyncTarget{Name: fields[0], Target: fields[1], Port: port})
		}},
		item{"删除同步目标", func() error {
			name, err := s.ask("名称", false)
			if err != nil {
				return err
			}
			return s.app.CertSyncDel(s.ctx, name)
		}},
		item{"推送证书", func() error {
			name, err := s.ask("名称（空为全部目标）", false)
			if err != nil {
				return err
			}
			results, err := s.app.CertSyncRun(s.ctx, name)
			if results != nil {
				return errors.Join(json.NewEncoder(s.out).Encode(results), err)
			}
			return err
		}})
}
