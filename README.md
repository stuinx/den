# den

纯 Bash（兼容 Bash 3.2+）编排的四角色代理与内网穿透工具。单一入口 `./den`，终端菜单与 CLI 共用同一套校验、事务渲染、原子切换与回滚逻辑，无 Web UI。

- 设计文档：[第一阶段设计](docs/DESIGN.md)｜[第二阶段设计](docs/DESIGN-PHASE2.md)｜[第三阶段设计](docs/DESIGN-PHASE3.md)

## 一键安装

安装依赖并将 `den` 部署到 `/opt/den`（自动建 `/usr/local/bin/den` 与 `/usr/local/lib/den` 软链）；若存在交互终端，跑完自动进入安装向导（已安装则直接进入 `den menu`）：

```bash
curl -Lso- https://raw.githubusercontent.com/stuinx/den/main/install.sh | bash
# 或
wget -qO- https://raw.githubusercontent.com/stuinx/den/main/install.sh | bash

# Alpine 精简镜像（无 bash 时用 sh）
wget -qO- https://raw.githubusercontent.com/stuinx/den/main/install.sh | sh

# 仅安装程序不进向导 / 使用镜像前缀
DEN_NO_INTERACTIVE=1 curl -Lso- https://raw.githubusercontent.com/stuinx/den/main/install.sh | bash
DEN_MIRROR_PREFIX="https://mirror.example.com/" \
  curl -Lso- https://mirror.example.com/https://raw.githubusercontent.com/stuinx/den/main/install.sh | bash
```

> 通过向导选择 `server` 角色时会自动安装 Nginx 并初始化静态伪装页；使用纯 CLI 安装 `server` 需先安装 Nginx（`apt-get install -y nginx` 或 `apk add nginx`）。

## 拓扑与协议

```text
在外手机 / 电脑
  ↓ VLESS + XHTTP + TLS（默认 tcp 映射）
1. 国内公网 NAT（非特权 LXC，relay / RproxyS）
  ↕ Xray 反向隧道（VLESS + TCP，默认 tls，显式可选 none）
2. 家里 Client（旁路网关 VM，client + RproxyC + FWD0）← 局域网终端
  ├─ 家里私网 / 国内域名与 IP → 家里宽带直连
  └─ 国外流量 → 当前主节点
       ↓
3. HK 等三网优化 NAT（非特权 LXC，relay L4 转发）
       ↓
4. 落地节点（VPS / 128MB 非特权 LXC，landing 或 server）
       ↓
     外网
```

- **对外代理协议统一**：`server`、`landing`、`FWD0` 均使用 `VLESS + XHTTP + TLS`（底层纯 TCP，NAT 转发/映射默认 `tcp`）。
- **内部反向隧道**：仅 `RproxyS <-> RproxyC` 使用纯用户态 `Xray VLESS + TCP`（默认 `tls`，可选 `none`），无需 WireGuard 或 `NET_ADMIN`。
- **防 DNS 泄露**：`client` 切到标准 `server` 主节点时仅查该节点 `/dq`；切到 `landing`（无 `/dq`）时优先借用列表中首个标准 `server` 的 `/dq`，完全没有标准 `server` 时才经回环 `socks-dns` 走当前主节点访问公共 DoH（默认 `https://1.1.1.1/dns-query`）。上游故障均 `reject 2`，不回查国内 DNS，也不直连。

## 支持环境与固定组件

- **系统**：Debian 13（`systemd`）、Alpine 3.22（`OpenRC`，需先装 Bash），`amd64` / `arm64`。
- **固定版本**（均核对 SHA256，支持离线包与镜像回退）：`xray v26.11.9`、`mosdns v5.3.4`、`acme.sh 3.1.8`、Loyalsoldier `v2ray-rules-dat`（`geosite.dat` / `geoip.dat` / `direct-list.txt`）与 `cn.txt`。
- **状态源**：唯一声明式状态 `/etc/den/state.json`（`schemaVersion: 1`），私钥、证书、状态与含 UUID 配置均按 `0600` 权限管理（`server` 下供 Nginx 读取的证书按系统读权配置）。

## 四角色快速上手

### 1. 标准服务端 `server`（Nginx + XHTTP + `/dq` DoH + 伪装站）

```bash
# 方式 A：Cloudflare DNS-01 自动签发两级通配符多 SAN 证书（默认 443，可加 :端口）
# 输入 a.b.c.com 会签发 a.b.c.com + *.a.b.c.com + *.b.c.com，方便跨节点导入复用
./den install --role server --endpoint srv.example.com:443 \
  --cf-token "<CF_TOKEN>" --user main
# 或导入已有证书：
./den install --role server --endpoint srv.example.com:24443 \
  --cert /path/fullchain.pem --key /path/privkey.pem --user main

./den user list
./den user add guest
./den user show guest --qr
./den user del guest
./den cert import --cert /path/fullchain.pem --key /path/privkey.pem
```

### 2. 精简落地 `landing`（无 Nginx/mosdns，适合 128MB 非特权 LXC）

```bash
./den install --role landing --domain land.example.com \
  --listen-port 14443 --public-port 24443 \
  --connect-host relay.example.com --connect-port 30443 \
  --cert /path/fullchain.pem --key /path/privkey.pem --user main

./den user show main --qr
./den cert import --cert /path/fullchain.pem --key /path/privkey.pem
```

### 3. 中转与穿透服务端 `relay`（L4 转发 + `RproxyS` 可共存）

默认引擎策略 `auto`：优先 `nftables`（自有表 `inet den_relay`，零额外常驻内存，域名目标 5 分钟定时刷新），无权限时自动回退至 `xray dokodemo-door`。

```bash
./den install --role relay --engine auto

# L4 端口转发（默认 --proto tcp）
./den forward add to-land 30443 192.0.2.10 24443 --proto tcp
./den forward list
./den forward refresh
./den forward del to-land

# 内网穿透服务端（默认 --security tls，可选 none）
./den rproxy enable --endpoint r.example.com:20443 \
  --uuid "<UUID>" --security tls \
  --cert /path/fullchain.pem --key /path/privkey.pem
./den rproxy add home-fwd0 21443 --proto tcp
./den rproxy add home-lan 22280 --proto tcp
./den rproxy show
./den rproxy list
```

### 4. 家里旁路网关 `client`（仅 VM，强制 TPROXY + `RproxyC` + `FWD0`）

```bash
./den install --role client --lan-iface eth0 --lan-cidr 10.0.0.0/24 \
  --china-dns 223.5.5.5,119.29.29.29

# 节点管理（落地或经中转节点加 --no-doh）
./den node import hk-to-dec "vless://..." --no-doh --primary
./den node add std1 srv.example.com:24443 "<UUID>" /path
./den node list
./den node ping hk-to-dec
./den node use std1
./den node del hk-to-dec std1

# 在 client 申请两级通配符 SSL 证书（Cloudflare DNS-01）
# 签发后保存在 /etc/den/ssl/{fullchain,privkey}.pem：
# - 本机 FWD0 省略 --cert/--key 时自动复用（续签自动重载）；也可直接导入自定义证书
# - relay 上的 RproxyS 无需存放 CF Token，复制上述证书后通过 --cert/--key 或 den cert import 导入
./den cert issue --domain home.example.com --cf-token "<CF_TOKEN>"

# 可选：配置 SSH 推送目标，续签后自动同步到 relay (RproxyS) 或 landing（失败仅告警，不影响本机）
./den cert sync add relay1 root@192.0.2.20 --port 22
./den cert sync list
./den cert sync run
./den cert sync del relay1

# 回家代理 FWD0（固定 VLESS + XHTTP + TLS；已申请证书可省略 --cert/--key）
./den fwd0 enable --domain home.example.com \
  --public-host 192.0.2.20 --public-port 21443 --listen-port 18443 \
  --user outside
# 或导入指定证书：
# ./den fwd0 enable --domain home.example.com --public-host 192.0.2.20 --public-port 21443 \
#   --listen-port 18443 --cert /path/fullchain.pem --key /path/privkey.pem --user outside
./den fwd0 user add phone
./den fwd0 show phone --qr

# 内网穿透客户端 RproxyC
./den rproxy enable --server 192.0.2.20:20443 \
  --uuid "<UUID>" --security tls --sni r.example.com
./den rproxy add home-fwd0 21443 127.0.0.1 18443 --proto tcp
./den rproxy add home-lan 22280 10.0.0.50 8080 --proto tcp
```

### 通用命令与终端菜单

```bash
./den menu              # 四角色交互式菜单（与 CLI 共用执行与回滚路径）
./den status            # 角色、引擎、隧道、FWD0、主节点、故障转移与国外 DNS 模式
./den apply             # 重新渲染、校验并原子生效当前状态
./den rules update      # 更新分流规则
./den update            # 从 GitHub 原子更新程序（保留 /etc/den 配置）
./den uninstall --yes   # 卸载并清理 den 服务、规则与配置（不动 /root/.acme.sh）
```

> `client` 配置 2 个及以上节点时自动启用 Xray `observatory` 健康探测（`30s` 并发探测 `generate_204`）与 `leastPing` 故障转移：2 节点时严格主节点优先，故障回退备节点；3+ 节点时自动选取可用低延迟节点。

> 签发证书时自动检测 `PATH` 与 `/root/.acme.sh/acme.sh`，缺失则自动安装官方 `acme.sh` 并设默认 CA 为 Let's Encrypt。

## 第三阶段使用示例

下面的命令也可通过 `den menu` 操作。去广告、WireGuard 和性能调优仅用于 `client`，DDNS、IPv6 和内核管理适用于四个角色。

```bash
den rules update
den adblock enable
den adblock allow login.example.com
den adblock status

den ddns status
den ddns enable --domain home.example.com --ipv4 --no-ipv6 --interval 5
den ddns run --force

den ipv6 status
den ipv6 enable

den wg enable --endpoint home.example.com
den wg peer add phone
den wg peer show phone --qr

den perf flowtable enable
den perf cake enable --bandwidth 500mbit
den kernel status
den kernel install zabbly --yes
# Debian amd64 VM 也可选用 XanMod
den kernel install xanmod --variant x64v3 --yes
```

首次启用 DDNS 时，可在交互菜单隐藏输入 Cloudflare API Token，后续可以留空复用。WireGuard 默认使用 `wg0` 和 UDP `51820`，公网入口需要将对应 UDP 端口转发到 client。由 den 生成密钥的 Peer，其配置和二维码含私钥。自定义内核安装需要 Debian，容器内禁止安装，安装结束后由用户手动重启。

## 离线包与镜像

安装前可通过环境变量指定本地离线资产目录或镜像前缀（所有来源均校验可信 SHA256）：

```bash
DEN_OFFLINE_DIR=/opt/den-offline ./den install --role ...
DEN_MIRRORS="https://mirror.example.com/" ./den install --role ...
```

## 单元测试

仓库共 15 套离线测试（兼容 macOS Bash 3.2、Debian 13、Alpine 3.22）：

```bash
for f in den lib/*.sh tests/*.sh; do bash -n "$f" || exit 1; done
/bin/sh -n install.sh && git diff --check || exit 1
for t in tests/test_step1.sh tests/test_step2.sh tests/test_step3.sh \
         tests/test_step4.sh tests/test_step5.sh tests/test_step6.sh \
         tests/test_m1.sh tests/test_m2.sh tests/test_m3.sh tests/test_m4.sh \
         tests/test_p3_1.sh tests/test_p3_2.sh tests/test_p3_3.sh tests/test_p3_4.sh tests/test_p3_5.sh; do
    bash "$t" || exit 1
done
```
