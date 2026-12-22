# den 第二阶段设计

本文承接 [第一阶段设计](DESIGN.md) 第 7 节。第 5 节区分既有依据与待核验项。新增角色、命令和第 7 节验收均为实施要求。

## 1. 设计目标与四跳拓扑

在外终端经国内公网入口回家，复用家里已有的分流和出海节点。保留 LAN 终端指定 Client 为 IPv4 网关和 DNS 的主路径，无需经过国内公网入口。

`server`、`landing`、`FWD0` 的对外代理入口统一使用 **VLESS + XHTTP + TLS**，底层均为纯 TCP。NAT 转发与业务映射默认使用 `tcp`。仅内部反向隧道 `RproxyS <-> RproxyC` 使用 **Xray VLESS + TCP (RAW) + TLS**，默认 `tls`，两端可显式选择 `none`。

```text
在外手机 / 电脑
  ↓ FWD0 使用 VLESS + XHTTP + TLS，业务映射默认 tcp
1. 国内公网 NAT（非特权 LXC，relay / RproxyS）
  ↕ Xray 反向隧道（家里主动建连，VLESS + TCP (RAW) 默认启用 TLS，可显式选 none）
2. 家里 Client（旁路网关 VM，client + RproxyC + FWD0）← LAN 终端
  ├─ 私网服务 → 家里 LAN
  ├─ 国内目标 → 家里宽带
  └─ 国外目标 → 当前主节点
       ↓
3. HK 等三网优化 NAT（非特权 LXC，relay L4 转发）
       ↓
4. 落地节点（VPS / 128MB 非特权 LXC，landing 或资源充足时用 server）
       ↓
     外网
```

第 3 跳可省略，Client 可直接连接标准 Server 或 Landing。四跳图表示业务流向，穿透映射到 LAN 服务时无需进入 FWD0。

沿用纯 Bash 编排（Bash 3.2+，Alpine 先装 Bash），单一入口 `./den`，终端菜单与 CLI 等价，无 Web UI。支持 Debian 13（systemd）和 Alpine（OpenRC），均覆盖 amd64、arm64。固定官方组件 xray `v26.11.9`、mosdns `v5.3.4`、acme.sh `3.1.8`，Loyalsoldier 的 geosite.dat、geoip.dat 固定同批发布。官方包、镜像和离线包均核对可信 SHA256，失败保留旧版。所有变更按第 3 节事务执行。

## 2. 角色职责与运行边界

### 2.1 server（既有）

适用于 VPS、VM 和 512MB LXC。保留单一 `port`，NAT 同端口映射。Nginx 终结 TLS 并启用 HTTP/2，XHTTP 经 `grpc_pass` 和 Unix socket 交给 xray，精确路径 `/dq` 代理至回环 mosdns 提供 DoH，其他路径返回伪装静态站。保留多 UUID、ACME DNS-01 签发续期和证书导入。

### 2.2 landing（新增）

面向 128MB 非特权 LXC 和廉价落地 VPS。仅由 xray 终结 VLESS + XHTTP + TLS，无 Nginx、无 mosdns、无 `/dq`。目标常驻内存约 20–30 MB，待实测。非特权 LXC 无权设置 BBR 或相关 sysctl 时记录 `[WARN]` 并跳过，不阻断安装和启动。

- 安装时用 `--cert`、`--key` 成对导入，后续用 `den cert import` 更换，也可选择 ACME DNS-01。检查域名、有效期及密钥匹配，证书和私钥均为 `0600`。
- `listenPort` 为容器监听端口，`publicPort` 为 NAT 外部映射端口，默认等于前者。直连分享使用 `landing.domain:publicPort`。有前置中转时用 `connectHost:connectPort` 覆盖分享连接地址，保持 `sni = landing.domain`、`path`、`uuid` 不变。链接显式包含端口，二维码编码同一链接，不派生 DoH。
- 复用 Server 的用户命令。每个用户独立 UUID，撤销后以新连接确认该 UUID 被拒，其他用户仍可用。

### 2.3 relay（新增）

国内公网 NAT 和 HK 等三网优化 NAT 均可部署，含 128MB 非特权 LXC。同机可单开 `forwards[]`、单开 `rproxyS` 或同时启用。引擎切换只作用于 L4 转发。

**L4 端口转发**

每条规则包含唯一 `name`、`listenPort`、可选 `publicPort`（默认同监听端口）、`targetHost`（IPv4 或域名）、`targetPort` 和 `proto`（默认 `tcp`，可选 `udp`、`tcp,udp`）。跨 NAT 时目标端口取下一跳公网映射端口。两种引擎均透传 TLS/SNI，不持有落地私钥。

| 引擎 | 选择与执行 |
| --- | --- |
| `auto`（默认） | 安装及应用前探测 IPv4 `ip_forward` 当前值、可写性和 nftables NAT 权限。能转发且能应用 NAT 时优先 nft，权限不足自动回退 xray，记录原因 |
| `nft` | 仅管理 `inet den_relay`，按协议和监听端口做 DNAT，按回程需要做源地址转换。无额外用户态常驻进程，禁止 `flush ruleset`。显式指定但能力不足时拒绝应用并保留旧配置 |
| `xray` | 用 `dokodemo-door` 在用户态按规则转发，无需内核 NAT。域名由 xray 按连接动态解析 |

`den status` 同时显示配置策略、生效引擎和回退原因。nft 生效且存在域名目标时，Debian 13 用 systemd timer，Alpine 用 OpenRC 管理的 crond，每 5 分钟执行一次 `den forward refresh`。解析全部域名的 IPv4，去重排序后与上次生效结果比较。单个域名解析失败保留其旧映射，首次无可用地址时拒绝启用该规则。静态 IP 规则不变。仅在结果变化时加锁复核当前状态，校验后以一个 nft 批次原子更新自有表。失败保留旧表。切离 nft 时停用刷新任务。

**内网穿透服务端 RproxyS**

反向隧道默认采用纯用户态 **Xray VLESS + TCP (RAW) + TLS**，国内非特权 NAT LXC 无需 WireGuard 或 `NET_ADMIN`。Relay 承担 portal，隧道监听 `listenPort`，对外公布 `publicPort`（默认同监听端口）。默认 `security: "tls"`，导入覆盖隧道域名（如 `r.example.com`）的单域或通配符证书。仅两端显式选择 `security: "none"` 时免证书，此时隧道外层不加密，FWD0 仍强制 TLS。

`rproxyS.mappings[]` 每项含 `name`、`extPort`、`proto`、`tag`。FWD0 业务映射默认 `proto: "tcp"`。每个业务端口按协议进入对应隧道路由，按 tag 与家里目标配对。隧道建连端口与业务映射端口分开。公网 NAT 需开放对应映射，LAN 服务仅暴露明确指定的 SSH、NAS、PVE 等端口，保留服务自身鉴权。

### 2.4 client（仅旁路网关 VM）

沿用单网口 TPROXY、策略路由和本机连接排除规则。缺少 TCP/UDP 透明接管能力时仍拒绝安装。Relay 的用户态回退不适用于 Client。

**节点与国外 DNS**

标准 Server 节点 `hasDoH=true`。Landing 直连和经 Relay 中转均设 `hasDoH=false`。节点 `domain:port` 指实际连接入口，`sni` 指落地证书域名。导入链接或手填时显式标记无 DoH，不能仅凭 SNI 与连接地址不同推断能力。

国内查询仍交给国内 DNS。按候选状态在渲染时选定唯一国外上游，按下表顺序处理。

| 条件 | 国外查询路径 |
| --- | --- |
| 节点为空 | 直接 `reject 2`，不启用公共 DoH |
| 主节点有 DoH | 只用当前主节点的 HTTPS `/dq` |
| 主节点无 DoH，列表有标准 Server | 按 `nodes[]` 顺序借用第一个 `hasDoH=true` 节点的 `/dq`，业务出口仍为当前主节点 |
| 主节点无 DoH，列表完全没有标准 Server | 仅此时在现有 xray 启用回环 SOCKS 入站 `socks-dns`（如 `127.0.0.1:10808`）。mosdns 通过 `socks5` 访问 `fallbackDoh`，默认 `https://1.1.1.1/dns-query`，可配置。按入站 tag 优先强制走当前主节点，禁止命中普通直连规则 |

上游失败、超时或无有效应答均返回解析失败（`reject 2`）。不轮询其他 Server，不改用公共 DoH、国内 DNS、系统解析器或直连。端点引导解析与用户查询隔离，避免依赖自身上游。节点增删、排序或手动切换时重新推导 DNS，退出最后一条分支即移除 SOCKS 入站。

`den node ping` 对标准节点测 `/dq` 或 TLS 延迟，对 Landing 测 `domain:port` 的 TCP/TLS 握手延迟，发送 `sni` 并校验证书。结果不写入状态，不改变 `primaryTag`。

**内网穿透客户端 RproxyC**

在现有 xray 实例增加反向隧道 `bridge` 出站及配套路由，默认采用 **Xray VLESS + TCP (RAW) + TLS**，主动连接 RproxyS 公网端口并校验隧道域名。两端可显式选择 `security: "none"`。建连套接字沿用主节点和 `direct` 的防回环 `sockopt.mark`，与 TPROXY 标记区分。按映射 tag 定向投递本机 FWD0 或指定 LAN `targetHost:targetPort`，未知映射拒绝。隧道中断后向原入口自动重连。

**回家代理 FWD0**

本机入站仅使用 **VLESS + XHTTP + TLS**，业务映射默认 `proto: "tcp"`。须导入 TLS 证书，配置域名、SNI 和 `path`，支持多个独立 UUID。

分享链接和二维码使用国内 NAT 公网地址与 FWD0 对应的业务映射端口，保留 Client 的 SNI 和 UUID。链接参数固定为 `type=xhttp&security=tls&sni=...&path=...`，`path` 与入站一致。仅在 FWD0 解封装后对目标执行与 LAN 相同的分流。

1. 私网 IP（`geoip:private`，含 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）经家里 `direct` 到 LAN。国内域名 `geosite:cn` 或国内 IP `geoip:cn` 经家里宽带 `direct`。
2. 其余 TCP/UDP 交给当前主节点，可经 HK NAT 到落地。域名原样转发，不为匹配 IP 规则在本地解析国外域名。只有 IP 时按 IP 分类。
3. 空列表时国外流量交给 `block`。主节点宕机时国外连接失败，不切其他节点或直连。私网、国内访问和国内解析保持可用。

## 3. 状态模型与事务安全

`/etc/den/state.json` 是唯一状态源。保留 `schemaVersion: 1`，单一 `role` 取 `server | client | landing | relay`。旧 Server 和 Client 状态无需改写即可加载。兼容验收要求原 611 项单测不改用例、零失败，新增测试单列。

| 分组 | 新增字段和不变量 |
| --- | --- |
| landing | `domain`、`listenPort`、`publicPort`、`path`、`users[]`、`cert`，可选分享覆盖 `connectHost`、`connectPort`。用户 ID 和 UUID 各自唯一 |
| relay | `engine`、`forwards[]`、可选 `rproxyS`。端口为 1–65535 的整数，展开双协议后检查监听冲突，包括隧道与业务端口 |
| client | 可选 `nodes[].hasDoH` 仅接受布尔值，缺省为 true，显式 false 必须保留。可选 `fallbackDoh` 取第 2.4 节默认值，`rproxyC`、`fwd0` 缺省关闭。非空时 `primaryTag` 引用现存节点，空时为 `""` |
| `relay.rproxyS`、`client.rproxyC` | VLESS 隧道传输固定为 TCP (RAW)，两端 `security` 必须一致，默认 `tls`，可显式选 `none` |
| `client.fwd0` | 固定为 VLESS + XHTTP + TLS，启用时必须有 `path` 和 TLS 证书 |
| 派生项 | 生效引擎、解析结果、国外上游、路由和服务定义均不可作为第二套可编辑状态 |

节点和映射 tag 各自唯一，同一实例内不得与生成的路由标识碰撞。沿用 `direct`、`block`，新增保留 `rproxy-bridge`、`fwd0`、`socks-dns`。新增和导入时拒绝占用保留名。旧节点若已使用新增保留名，保留原 tag 和主节点引用，为冲突的内部标识派生唯一别名并同步所有路由引用。

1. 取得事务锁，恢复未提交事务，保存上一可用状态、配置、规则、定时任务与服务启停信息。用 jq 校验候选字段、端口、证书引用和映射配对。
2. 在目标同一文件系统暂存，按角色执行 `xray run -test`、`nft -c`、`nginx -t` 和 mosdns 隔离监听试启动及查询。校验失败不切换。
3. 记录阶段，逐文件原子替换，先后端再入口。核对实际服务、转发与 DNS 后原子提交状态。多文件切换分阶段完成。
4. 失败逆序恢复入口、规则、路由、配置、服务、定时任务和状态，复查健康。首次安装仅撤销本次变更。回滚失败逐项报告，禁止放开国外直连。

证书、私钥、状态及含 UUID 的配置、暂存和备份文件均按 `0600` 管理，按服务身份设置属主。日志、状态视图和验收记录脱敏，不记录凭证、完整分享链接或二维码。

## 4. CLI 与终端菜单

以下为命令设计，竖线表示可选操作。菜单与 CLI 共用参数归一化、校验、执行、健康检查和回滚路径。

| 入口 | 操作 |
| --- | --- |
| 安装 | `den install --role server`、`den install --role client`、`den install --role landing`、`den install --role relay` |
| 证书和用户 | `den cert import --cert file --key file`，按角色选择证书用途。Server、Landing 共用 `den user add`、`del`、`list`、`show [id] [--qr]` |
| Relay | `den forward add`、`den forward del`、`den forward list`、`den forward refresh` |
| 穿透 | `den rproxy enable`、`disable`、`add`、`del`、`list`，按角色管理服务端映射或客户端目标 |
| 回家代理 | `den fwd0 enable`、`disable`、`user add`、`user del`、`user list`、`show [id] [--qr]` |
| 节点 | `den node add tag domain[:port] uuid path [--sni domain] [--no-doh]`，保留原位置参数写法。`den node import` 同样支持 `--no-doh`，保留 `list`、`use`、`del`、`ping` |
| 统一状态 | `den status` 展示角色、服务、监听与公网端口、转发策略和实际引擎、域名刷新、隧道连接、映射、FWD0、主节点与国外 DNS 路径 |

`den forward add` 和 `den rproxy add` 的 `--proto` 均默认 `tcp`。`den fwd0 enable` 可用 `--path` 指定路径，省略时自动生成并写入 `client.fwd0.path`。

## 5. 已核实依据与实施前待实机验证项

**已有实测及源码记录**（据任务提供的记录，本次编写未重复实测）

- 第一阶段三平台 611 项单测通过。Debian 13 VM、Alpine 3.22 VM 和 Alpine 非特权 LXC（512MB）实机通过，标准 Server 约 46 MiB。
- mosdns v5.3.4 的 `forward` 插件支持 `socks5` 和 `idle_timeout`。参数支持不能证明代理链路可用。
- Xray 26.x 原生 VLESS Reverse 的 `reverse`、`portal`、`bridge` 字段作为设计参考。本文仅约定两端职责。

**待实施阶段实机核验**

| 对象 | 验证方法与判据 |
| --- | --- |
| 固定版 xray v26.11.9 | 用 `xray run -test` 核对原生 VLESS Reverse 精确 JSON Schema，比较 flat `settings` 与 `vnext`。仅针对反向隧道，用 `xray run -test` 和实机建连核对 TCP/RAW 字段写法（`network: "raw"` 与 `network: "tcp"`）。两端实际建连，验证 `dokodemo-door` 多端口路由不串流 |
| mosdns v5.3.4 | 通过 `socks5` 查询 `https://1.1.1.1/dns-query`，核对真实应答。断代理、断网后查询未缓存域名，确认失败且无 DNS 泄露 |
| 非特权 Alpine LXC | 分别限制转发和 nftables NAT 权限，核对自动探测、回退至 xray `dokodemo-door`、状态显示与 TCP/UDP 往返 |
| 128MB 非特权 Alpine LXC | Landing、Relay 分开测空闲与负载下 RSS、峰值及 OOM 情况。Relay 区分 L4、穿透和共存模式 |

## 6. 第二阶段明确不做的范围（Non-goals）

不使用 WireGuard、FRP 或 Gost 做内网穿透。不做自动故障转移（含 `observatory`）、Web UI、IPv6、DDNS 或非特权 LXC Client。隧道向原入口重连不改变主节点。域名刷新只更新转发目标，不更新公网 DNS 记录。

## 7. 分批实施路线与四跳 PVE 验收矩阵

每批先跑第一阶段回归和本批单测，再从 PVE 干净快照建场。记录快照、系统、架构、组件摘要、预期、实测和脱敏证据。以下均待执行，缺少环境时标为未测。

| 批次 | 实施范围 | 单测重点 |
| --- | --- | --- |
| M1 出海链路 | Landing、Relay L4（nft 优先、xray 兜底、5 分钟刷新）、Client 落地节点与第一阶段第 7 节 DNS 规则 | 旧状态、端口和 SNI、撤销隔离、引擎选择、刷新失败保留、DNS 各分支和回滚 |
| M2 回家链路 | RproxyS ↔ RproxyC 使用 VLESS + TCP/RAW（默认 TLS，显式可选 `none`），FWD0 固定使用 VLESS + XHTTP + TLS | 隧道两端 `tls` 与 `none` 的配置渲染、FWD0 路径和证书必填校验、分享地址及链接格式（`type`、`security`、`sni`、`path`）、映射配对、端口与 tag 冲突、防回环、分流顺序和空节点拒绝 |
| M3 整合 | 终端菜单全覆盖、等价 CLI、统一状态和四跳联调 | 两入口生成一致状态，校验失败和启动失败均恢复旧代，状态输出脱敏 |

| 编号 | PVE 路径与操作 | 通过条件 |
| --- | --- | --- |
| M1-1 | LAN 探针 → Client VM → 落地 LXC，再插入 HK NAT LXC | 直连落地和经中转均可出海，核对出口、TLS/SNI、路径和内外端口。国内域名和 IP 仍走家里宽带 |
| M1-2 | 分别测试可用 nft 和受限 LXC，混合静态 IP 与域名，改变或撤销解析 | TCP、UDP 均往返，实际引擎符合探测结果。nft 在下一轮 5 分钟刷新时仅对变化重载，失败保留旧值。xray 新连接按域名解析。记录两台 128MB LXC 的 RSS |
| M1-3 | 依次选标准主节点、带标准备用节点的 Landing、仅有 Landing、空列表。分别阻断所选上游 | 抓包确认只查主节点 `/dq`、首个标准节点 `/dq`、经主节点访问公共 DoH、直接拒绝。阻断后均无备用查询或直连泄露，国内解析正常 |
| M2-1 | 外部探针 → 国内 NAT LXC → 家里 Client VM → LAN 服务或 FWD0。RproxyS ↔ RproxyC 使用默认 VLESS + TCP/RAW + TLS 隧道，导入 FWD0 的 VLESS + XHTTP + TLS 分享链接实连 | 核对公网映射地址和端口、默认 `tcp` 映射，确认 SNI 和 `path` 与入站一致。SSH/NAS/PVE 分别到指定目标。FWD0 可访问私网，国内走家里宽带，国外走主节点，国外域名无本地解析泄露 |
| M2-2 | RproxyS ↔ RproxyC 的 VLESS + TCP/RAW 分别启用 TLS 和显式 `none`，每轮重启两端并复测 FWD0 的 VLESS + XHTTP + TLS 链接 | 隧道自动重连并恢复映射，两轮均可实连，外部探针始终校验 FWD0 的 TLS 证书，FWD0 始终校验 UUID。撤销单用户不影响其他用户，错误隧道证书不能自动降级 |
| M3-1 | 外部探针 → 国内 NAT 非特权 LXC → 家里 Client VM → HK NAT 非特权 LXC → 128MB 落地非特权 LXC → 外网 | 逐跳核对连接、出口、DNS 和 `den status`，同时复测 LAN 主路径。全节点重启后重做整条链路和分流检查 |
| M3-2 | 分别断主节点、断 HK 中转、断反向隧道，每次单独恢复 | 前两项国外业务失败，不换节点、不直连，家里私网与国内访问正常，DNS 按第 2.4 节独立核验。断隧道仅影响外部回家，LAN 主路径正常。恢复后隧道自动重连，复测全部映射与出口 |
