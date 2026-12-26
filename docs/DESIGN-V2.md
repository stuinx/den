# den v2 架构规格书

## 1. 范围与目标

- **目标场景**：Server + Client 双端 KVM（主支持 Debian 12/13/14 `systemd`，兼顾 Alpine 3.x `OpenRC`）。
- **核心设计原则**：
  - **一次顶层设计，不再按阶段打补丁**：控制面、规则编译器、数据面拓扑、状态模型与 Web UI 从第一天按完整功能定稿。
  - **DNS 与隧道物理分离**（吸收 `de_GWD` 七年演进教训）：代理内核坚持 `Xray`，DNS 坚持独立组件（Client 单进程 `mosdns`，Server `unbound` 递归根服务器），不切 `sing-box`、不混装 Docker Pi-hole / PHP 7.4 / SmartDNS。
  - **零多余宿主机依赖**：控制面编译为单一静态 Go 二进制（`CGO_ENABLED=0`，`amd64` / `arm64`），彻底摆脱 `jq`、`python3`、`openssl` CLI、`zip`、`acme.sh` 与 PHP。
  - **安全与回滚不退化**：单一事实源 `state.json`（`schemaVersion: 2`）、`0600` 敏感文件权限、敏感字段脱敏输出、原子事务提交、失败自动回滚与崩溃恢复。

## 2. 控制面：Go 单静态二进制 (`den`)

单一二进制 `den`（平时不常驻，仅开启 Web UI 或 `doh-bridge` 时常驻轻量进程）统一承载：

1. **CLI**：强类型参数校验、`status`（`<10ms`）、`apply`（`<300ms`）、并发节点测速、规则编译、证书签发/同步/导出导入、DDNS、自动更新。
2. **终端菜单**：参考 `de_GWD` 风格的仪表盘状态面板 + 分组菜单，与 CLI 共用同一套后端函数与事务路径。
3. **内置可选 Web UI（OpenWrt LuCI Bootstrap 风格）**：
   - 使用 Go `embed.FS` 将纯静态 HTML/CSS/JS 打入二进制；**默认关闭（0 MB 内存）**，开启后约 `10–15 MB`。
   - 视觉采用经典 OpenWrt LuCI Bootstrap 布局：浅灰背景、顶部深色导航栏、清晰卡片与表格、状态徽章（运行中 / 停用 / 异常），无重型前端构建依赖。
   - 覆盖能力：状态总览、节点延迟/吞吐测速与一键切换、策略分流组管理、`Adblock` / `FWD0` / `FWD1` / `Rproxy` / `WireGuard` / `Perf` 开关、实时 DNS 查询与拦截环形日志、证书与自动更新管理。
4. **纯 Go 离线规则编译器**：
   - 直接读写 Xray Protobuf 二进制 `geoip.dat` / `geosite.dat`，无需 `protoc` 或 Python。
   - `CompileCNSet`：校验 `geoipSha256`，按 SHA256 缓存编译后的 `cn-nft.cache`（合并相邻 IPv4/IPv6 CIDR）。
   - `CompileLiteGeo`：自动扫描 `state.json` 实际引用的所有 `geoip:*` / `geosite:*` 标签，按需裁剪生成 `geoip-lite.dat` / `geosite-lite.dat`（平时 `<300KB`，新增 `openai`/`netflix` 等规则自动编入，绝不锁死未来分流扩展）。
5. **内置 ACME DNS-01 客户端（M2）**：替代 `acme.sh`，直接支持 Cloudflare DNS-01 通配符证书签发、续签、SSH 推送与 `.zip` 离线导入导出。
6. **内置 `den doh-bridge`（M2）**：Go 标准库极薄 RFC 8484 DoH→DNS 桥接，连接 `Nginx /dq` 与本机 `unbound`。
7. **原子事务引擎**：`flock` 文件锁 + `.txn/journal.json` + staging + 备份 + 原子替换 + 失败回滚 + 启动崩溃恢复。

## 3. 双端 KVM 数据面架构

### 3.1 Server KVM（3 个原生进程，0 MB 规则文件）
- **`Nginx`**：监听 443，承载静态伪装站、Xray XHTTP Unix Socket 反代、以及 `/dq` DoH 反代。
- **`Xray`**：VLESS + XHTTP/TCP + TLS 入站（兼容 VMess + WS + TLS）、可选多端口 L4 转发、可选原生 `wireguard`（WARP）出站。
- **`den doh-bridge` + `unbound`**：真自建递归根服务器（可选切换上游公共 DNS），不再部署 29 MB 无用规则文件和 Server 端 `mosdns`。

### 3.2 Client KVM（2 个常驻数据面进程，目标 ~55–65 MB RSS）
- **`Xray`**：加载按需编译的 `<300KB` `geo*-lite.dat`，承载多节点池（`observatory` 健康探测 + 故障转移）、通用多策略分流组（`direct` / `proxy` / `ai` / `streaming` / `warp` / `block` / 自定义）、`FWD0`（回家分流）、`FWD1`（全局出海）、`RproxyC` 反向穿透。
- **单进程 `mosdns`**：统一监听 53 端口，负责缓存、去广告与黑白名单、国内域名直连、国外 DoH 防泄露（上游故障 `reject 2` / `SERVFAIL`，绝不回退国内 DNS）以及供 CLI/Web UI 读取的环形查询日志。
- **单表 `inet den` nftables**：合并原有 `den_guard` 与 `den_tproxy`，共享唯一一份 `@cn4` / `@cn6` 集合，一次性原子加载防泄露保护、DNS 劫持、国内 IP 内核直连、TPROXY 与 `flowtable`。
- **内核网络与回家**：`BBR` + `CAKE` + `IPv6` 双栈 + 内核级 `WireGuard`（`wg0`）。

> 拓扑分工原则：在外纯出海流量优先经公网中转直连国外节点；`Rproxy` 反向穿透聚焦回家分流（`FWD0`）与内网服务（SSH / NAS）。

## 4. Schema v2 (`state.json`)

顶层字段：`schemaVersion: 2`、`role`（`server` / `client` / `landing` / `relay`）、`ipv6`、`server`、`client`、`dns`、`ddns`、`autoUpdate`、`ui`。

- **`server`**：`domain`、`port`、`path`、`users[]`、`cert`、`forwardEngine`、`forwards[]`、`warp`。
- **`client`**：`lanInterface`、`lanCidr`、`chinaDns[]`、`fallbackDoh`、`primaryTag`、`nodes[]`、`routing`（`groups[]` + `rules[]`）、`adblock`、`wireguard`、`rproxyC`、`fwd0`、`fwd1`、`perf`（`cnDirect`、`flowtable`、`cake`、`cakeBandwidth`）。
- **`dns`**：`mode`（`unbound` / `upstream`）、`upstreams[]`、`dohPath`、`listen`、`logSize`。
- **`ddns`**：`enabled`、`provider`、`domain`、`tokenFile`、`ipv4`、`ipv6`、`proxied`、`intervalMin`。
- **`autoUpdate`**：`enabled`、`rulesCron`、`binaryCron`。
- **`ui`**：`enabled`、`listen`、`port`、`authUser`、`passwordHash`、`tls`。

所有密钥、Token、私钥与密码哈希仅存 `0600` 文件或引用路径；`Redact()` 与状态输出必须隐藏 UUID、Token、私钥与密码哈希。

## 5. 四阶段里程碑

| 里程碑 | 交付内容 | 验收标准 |
| --- | --- | --- |
| **M1** | Go 工程骨架（零外部依赖）+ `internal/state`（Schema v2 + 校验 + 脱敏 + 原子读写）+ `internal/txn`（锁 + 日志 + 回滚 + 崩溃恢复）+ `internal/rules`（纯 Go Protobuf 编解码、`CompileCNSet` 缓存、`CompileLiteGeo` 按需裁剪、`ExtractRequiredTags`） | `go vet ./...`、`go test -race ./...` 全绿，Linux `amd64`/`arm64` 静态交叉编译通过 |
| **M2** | Server & Client KVM 配置渲染/校验/并行激活引擎、`den doh-bridge` + `unbound`、单表 `inet den` nftables、单进程 `mosdns`、内置 ACME DNS-01 + 证书同步/zip、DDNS、自动更新 | 渲染黄金样例与防火墙/防泄露单元测试通过 |
| **M3** | 完整 CLI + `de_GWD` 风格终端仪表盘菜单 + 并发节点延迟/吞吐测速 | CLI/菜单等价测试与脱敏测试通过 |
| **M4** | 内置 OpenWrt LuCI Bootstrap 风格可选 Web UI + `dec` / `1239` 双端 KVM 实机联调与性能对比 | 实测内存、启动耗时、DNS 防泄露与端到端链路全部达标 |
