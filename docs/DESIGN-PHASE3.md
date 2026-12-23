# 第三阶段设计

第三阶段扩展 client 的 DNS、回家 VPN 与性能调优，并为四个角色补齐 DDNS、IPv6 和内核管理。CLI 与交互菜单共用 `den_main` 的参数校验和执行路径。涉及角色配置的变更沿用原有事务、渲染、校验、应用和回滚流程。

## 模块分工与状态

状态仍为 `schemaVersion: 1`。新增字段均可缺省，旧状态可直接读取。

| 阶段 | 模块与职责 | 新增状态 |
| --- | --- | --- |
| P3-1 | `lib/assets.sh` 拉取并校验广告规则，`lib/client.sh` 生成 mosdns 过滤链，白名单优先。`lib/ddns.sh` 管理 Cloudflare A/AAAA 记录、同步缓存、独立运行锁与 systemd timer / OpenRC crond 调度。 | `client.adblock.{enabled,allow,block}`，顶层 `ddns.{enabled,provider,domain,tokenFile,ipv4,ipv6,proxied,intervalMin}` |
| P3-2 | `lib/state.sh` 保存各角色 IPv6 开关，角色模块按需渲染双栈监听与转发，client 同时配置 TPROXY 和 IPv6 策略路由。 | `server.ipv6`、`landing.ipv6`、`relay.ipv6`、`client.ipv6` |
| P3-3 | `lib/wg.sh` 生成 WireGuard 配置、管理 Peer 密钥和地址，client 将 VPN 流量接入现有 IPv4 转发与分流。 | `client.wireguard.{enabled,interface,endpointHost,listenPort,publicPort,subnetCidr,mtu,privateKeyFile,publicKey,peers}`，Peer 使用 `name`、`address`、`publicKey` 和可选的 `privateKeyFile` |
| P3-4 | `lib/perf.sh` 探测 flowtable 与 CAKE 支持，client 渲染 nftables 和队列规则。同一模块查询内核状态，并为支持的 Debian 环境配置 APT 源和安装内核。 | `client.perf.{flowtable,cake,cakeBandwidth}`。内核安装不新增状态字段。 |
| P3-5 | `lib/menu.sh` 补齐四角色入口，经 `den_menu_run` 复用 CLI。保留 server/landing 1–8、relay 1–9、client 1–16。 | 无新增状态字段。 |

## 安全边界

- DDNS Token 和 WireGuard 私钥文件使用 `0600`，状态保存文件路径。DDNS 菜单读取 Token 时使用静默输入，使用 `set +x` 避免跟踪输出泄露。WireGuard 生成、读取私钥与导出 Peer 配置的敏感路径也关闭跟踪。显式查看本地生成的 Peer 配置和二维码会输出该 Peer 私钥。
- 旧 client 状态缺少 `ipv6` 字段时保留原 IPv4 行为。显式关闭 IPv6 时，mosdns 拦截 AAAA 查询，nftables 在转发与本机输出链拒绝发往公网的 IPv6 流量。
- 内核安装拒绝容器环境。Zabbly 支持 Debian amd64/arm64，XanMod 限 Debian amd64。菜单要求输入 `y` 或 `Y` 才向 CLI 传入 `--yes`，安装后由用户手动重启。

## 非目标

- 无 Web UI。
- 无 Pi-hole 独立服务，DNS 去广告集成在 client 的 mosdns 中。

## 验收记录

以下是对应阶段留下的实机记录。P3-5 在 macOS Bash 3.2 下完成离线回归，15 套测试共 1,997 项通过、0 项失败。

| 阶段 | 实机已验证 | 待实机验证 |
| --- | --- | --- |
| P3-1（`c09dc11`） | 真实 217,932 行 `reject-list.txt`、mosdns v5.3.4、systemd timer、OpenRC crond 和独立锁修复。 | 本次未重跑联网场景。 |
| P3-2（`6ece1b6`） | 真实 `nft -c -f`、Xray 和 mosdns 配置校验、`nginx -t`。 | 本次未重跑实机配置校验。 |
| P3-3（`e7bf3c3`） | 三种组合通过真实 `nft -c -f`。 | 安装 `wireguard-tools` 后验证实际握手。 |
| P3-4（`2182c9b`） | 真实 `den kernel status`、flowtable 和 CAKE 探针、四种组合的 `nft -c -f`。 | 在线 APT 安装自定义内核，重启后核验运行版本。 |

P3-5 的离线入口为 `tests/test_p3_5.sh`，覆盖全部新增分发、参数留空时的默认行为、内核确认、旧编号，以及常规输出和命令跟踪中不泄露 DDNS Token。全部 15 套离线测试的运行命令见 README。
