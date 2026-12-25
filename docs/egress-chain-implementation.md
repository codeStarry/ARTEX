# 出口链路、出口 IP 自检与内置 kill switch 实施文档

状态：**实施中**（分支 `feat/egress-chain`）。已完成阶段 1 的数据层与阶段 2 的链式拨号与传递：
迁移 `0051_egress_chain.sql`、`db/egress_chain.go`（加密 hops CRUD）、`sandbox/egress_chain.go`
（校验与 `ChainDialer`）、`sandbox/policy.go`/`proxy.go`（`DialTarget` 与三条代理路径接入）、
`sandbox/chain_check.go`（出口 IP 自检）、`cmd/artex-egress-proxy --probe`、
`sandbox/docker.go`（`ARTEX_EGRESS_CHAIN`/`ARTEX_EGRESS_CHECK`、链指纹并入代理重建键、
镜像 `org.artex.egress.chain=1` 能力门禁）、`HealthResponse.EgressChain` 能力通告、
`agent`/`server` 的链加载与 exec/MCP 传递（旧 runner 拒绝发送链路，读链失败 fail closed）。
阶段 3 已补齐：`/api/egress/chains` CRUD/激活/检查/健康、`PUT /api/tasks/{id}/egress-chain`、
runner `POST /v1/egress/check`、`require_healthy` 新鲜度门控（在任务加载链路时检查）、
30s 调度器按周期检查启用链路、设置页 `EgressChainCard` 与任务 egress 卡片的链路摘要（含 i18n）。
阶段 4 已加入 `cmd/artex-egress-gateway`（HTTP CONNECT + SOCKS5，仅链路拨号、无直连）、
`Dockerfile.egress-gateway`、`Dockerfile.tor`、compose 的 `chain-net` 与 `artex-tor` 服务，
网关通过 `EgressPolicy.AllowAll` 跳过任务 scope（仅受信网关构造）。runner 在
`kill_switch=true` 时为任务创建网关容器（挂 `chain-net` + `egress-net`），任务代理只挂
`task-net` + `chain-net`（+ capture），其链路被替换为指向网关的单跳；网关随链配置重建并在
任务删除/恢复时清理。`.env.example`/compose 与 `docs/SANDBOX.md` 已记录相关变量与语义。
面板目标路径已接入链路：`SandboxScopeDialContext` 在链路生效时通过
`EgressPolicy.DialTarget` 拨号（远程解析交给链路，本地解析先 pin 再走链路），
`CheckURL` 在远程链路下跳过本地解析，浏览器 guard 与 target health probe 使用无解析检查；
这些路径没有直连回退。健康检查失败会经 `POST /v1/tasks/{id}/egress/stop` 移除相关任务的
代理/网关并按 sandbox-failure 路径暂停任务。Tor 容器仍需运维通过 compose 的 `tor` profile
启动，runner 不会按任务创建 Tor。Kubernetes 后端不支持链路且 fail closed（健康不通告、
runner 对链路请求返回 409）。`docs/SANDBOX.md`、`README.md`、`docs/ARCHITECTURE.md` 与
`CHANGELOG.md` 已补充说明。任务启动前已增加链路健康 preflight；检查优先通过
`POST /v1/tasks/{id}/egress/check` 在任务代理容器内执行 `artex-egress-proxy --probe`，
面板提供 `GET /api/egress/chains/{id}`，配置/激活链路前校验 runner 的链路能力。
阶段 4 加固已补齐：创建每任务网关前 inspect 镜像并要求 `org.artex.egress.gateway=1`
（缺失/不可 inspect/非法 JSON 均 fail closed，不创建网关）；`StopEgress`、`Delete`、
空闲回收、`Recover` 与代理创建失败路径都会清理网关并按 ID/名称重试；Docker 后端在
`kill_switch=true` 且配置 `ARTEX_ADB_ENDPOINTS` 时明确失败（任务代理无到 ADB 网络的
路由，避免静默绕过链路），`kill_switch=false` 保留精确 ADB 例外；`chain-net` 的
端口级限制不由 Docker bridge 网络强制，残余风险见 `docs/SANDBOX.md`（需宿主
`DOCKER-USER`/iptables 或 Kubernetes NetworkPolicy）。

发布范围（2026-12-25 确定）：

- **核心支持**：Docker 沙箱后端 + SOCKS5 / HTTP CONNECT 出口链路、出口 IP 自检、健康门控与
  kill switch 网关。
- **Kubernetes**：明确不支持，fail closed。Kubernetes 后端不声明 `EgressChain`，runner 对
  链路请求返回 409，面板拒绝下发；不允许静默回退直连。
- **Tor**：可选实验特性。`tor` hop、`Dockerfile.tor` 与 compose `tor` profile 保留，但 Tor
  服务由运维自行部署（runner 不按任务创建），端到端验证不阻塞核心发布。

基线：`f7051756`（2026-12-24）。该基线上最新迁移为 `0050_magpie_local_gateway.sql`。

相关文档：

- [docs/SANDBOX.md](SANDBOX.md) — 当前任务 egress proxy、抓包链与网络布局
- [docs/ARCHITECTURE.md](ARCHITECTURE.md) — panel / runner / worker 边界
- [docs/traffic-socks5.md](traffic-socks5.md) — 可选的入站 SOCKS5 监听（另一个功能）
- [AGENTS.md](../AGENTS.md) — 本仓库分支约定

## 1. 问题

目前如果希望目标流量经由 Tor 电路、跳板机或多级代理链出站，只能在 ARTEX 外部配置（主机
TUN、WireGuard 或透明代理）。这带来三个问题：

1. ARTEX 自己的“全局代理”只覆盖面板侧目标请求和非 sandbox 的本地执行路径。在
   `ARTEX_SANDBOX=required` 模式下，worker 里的 Bash/nmap 流量由任务 egress proxy 直接
   拨号，**不走全局代理**（见 [SANDBOX.md](SANDBOX.md) 的 “Traffic capture of worker
   commands”：“Chained traffic does not use the global egress proxy”）。
2. 主机层路由对面板不可见：没有产品内的健康检查、出口 IP 校验，也没有和任务绑定的 kill
   switch。
3. 把 ARTEX 迁移到另一台服务器或另一个供应商时，需要手工重建主机网络。

本方案新增三个原生能力：

- **出口链路（Egress chain）** — 用有序的多跳（SOCKS5、HTTP CONNECT、Tor）承载所有目标连接。
- **出口 IP 自检** — 将链路实际观察到的出口 IP 与配置的期望值核对。
- **内置 kill switch** — 链失败或校验失败时 fail closed；可选择网络级隔离，移除任务代理的
  直连互联网路由。

## 2. 目标与非目标

目标：

- 目标出口配置只有一个来源：全局生效链路，加可选的任务级覆盖。
- 配置链路后，所有目标流量路径都经过同一个链式拨号器：sandbox worker、MCP/浏览器容器、
  面板侧目标工具。
- 链失败绝不回退到直连。
- 运维可查看每条链路的最近出口 IP、延迟、健康状态和错误，并可要求新任务开始前拥有新鲜的
  健康检查结果。
- 硬隔离模式：任务 egress proxy 没有互联网路由，只有链路网关/Tor 容器有。网关消失意味着
  出口消失，而不是泄漏。
- 配置可迁移：数据库设置加 env/compose 文件；链路功能本身不依赖主机 NAT 或 TUN 规则。

非目标：

- 对链路运营商、VPS 供应商、支付身份或端点指纹的匿名保证。链路只改变目标看到的内容，不使
  操作者匿名。
- NAT 穿透、UDP/ICMP 隧道或完整 VPN 语义。首版只做 TCP，与现有 egress proxy
  （HTTP/HTTPS CONNECT、SOCKS5 CONNECT）一致。
- 替换现有的目标 scope allowlist、target gate、资产阻断规则、流量抓包或录制代理。
- 对 runner 隐藏凭据。runner 和 Docker daemon 是受信组件；传给 egress proxy 的链路凭据对
  runner 可见（与现有代理请求头、配置凭据的信任模型一致）。

## 3. 现状与缺口

基线中的相关组件：

| 组件 | 当前行为 | 本功能的缺口 |
| --- | --- | --- |
| [sandbox/policy.go](../sandbox/policy.go) `EgressPolicy` | 域名/CIDR allowlist、deny 规则、DNS 解析、pin IP 拨号（`DialPinned`）、审计日志 | 无多跳链路；始终直连目标（最多经 `EgressPolicy.Dialer`，且发生在本地解析之后） |
| [sandbox/proxy.go](../sandbox/proxy.go) `EgressProxy` | HTTP CONNECT、明文 HTTP、SOCKS5 CONNECT；可选 `CaptureChain` 到录制代理 | 三条路径都调用 `DialPinned`/`dialPinnedAddr`；没有替代拨号器 |
| [sandbox/docker.go](../sandbox/docker.go) | 每任务 internal 网络 + 挂到 `egress-net` 的 egress proxy；代理 env；抓包链；按 `scopeHash` 重建代理 | 无链 env/指纹；代理始终加入 `egress-net`；没有网关/Tor 容器 |
| [cmd/artex-egress-proxy/main.go](../cmd/artex-egress-proxy/main.go) | 读取 scope/CIDR/deny/capture env；启动 HTTP+SOCKS5 监听 | 无链配置、无 probe 模式 |
| [agent/sandbox.go](../agent/sandbox.go) / [server/sandbox.go](../server/sandbox.go) | `ExecRequest` 携带 scope、deny 规则、capture；按任务构建 `SandboxRunInfo` | 无链字段或刷新回调 |
| [sandbox/runner.go](../sandbox/runner.go) | 校验 exec 请求；后端执行 | 无新字段校验或能力检测 |
| 面板目标工具（`server/customtool.go`、`server/browser_proxy.go`、`server/sharedbrowser_guard.go`、`server/target_fingerprint.go`、`server/target_health_probe.go`） | 使用全局代理或各自 dialer/policy | 若未显式接入，会绕过任务级链路 |
| [db/settings.go](../db/settings.go)、[db/secrets.go](../db/secrets.go) | 加密 settings 与 secret 列（如 `global_proxy`） | 无链路表/setting 或 secret 列 |
| [docker-compose.yml](../docker-compose.yml) | 网络 `egress-net`、`capture-net`（internal）、`runner-net`（internal） | 无 internal 链路网络、无网关/Tor 服务 |

现有 `CaptureChain` 不是出口链路。它通过把流量发给面板录制代理、再返回 egress proxy 的
direct leg 来实现抓包。**direct leg 仍然是真正打开目标连接的地方**。出口链路必须应用在
那里（以及每一个非抓包的直连路径）。

## 4. 目标架构

```
                         可信 panel（设置、链路 profile、健康调度）
                            │  已认证的 runner API
                            ▼
   task-net (internal)   chain-net (internal)            egress-net (互联网)
  ┌─────────┐  ┌──────────────────┐   ┌─────────────────────────┐
  │ worker  │──│ task egress proxy │──│ 链路网关 / Tor           │── Internet
  └─────────┘  │  (scope + 审计)  │   │ (多跳链路拨号器)         │
               └──────────────────┘   └─────────────────────────┘
                  capture-net（internal，仅抓包开启时）
```

- task egress proxy 仍是策略执行点（scope、deny 规则、审计、ADB 例外、抓包链）。它通过配置
  的链路打开最终目标连接。
- **内联模式**（快速路径，仅应用层 kill switch）：egress proxy 自己拨第一跳。适用于第一跳可
  从 `egress-net` 直接可达的链路。
- **网关模式**（硬 kill switch；`kill_switch=true` 时默认）：由运维/runner 管理的链路网关是
  唯一挂到互联网的容器。egress proxy 只加入 `chain-net` 并指向网关。网关挂掉即无路由出去。
- **Tor** 是一种链 hop 类型，后端为受管的 Tor SOCKS 端点。Tor 容器挂 `chain-net` 与
  `egress-net`（需要连接 Tor 网络）；任务代理只能访问它在 `chain-net` 上的 SOCKS 监听。
- 面板自己的目标工具通过一条可从面板网络到达的网关端点使用同一条链路 profile（或把网关
  配置为 `global_proxy`）。链路生效后，它们不能再绕过链路。

### 4.1 流量分类

并非所有外联都是目标流量。以下为独立类别，后续需要明确策略（至少要在 UI 中可见）：

| 类别 | 当前路径 | 是否走链路 |
| --- | --- | --- |
| sandbox worker 命令、MCP/浏览器容器 | 任务 egress proxy | **是** |
| 面板 WebFetch、HTTP 自定义工具、共享浏览器、目标探测 | 面板 HTTP 客户端 / `EgressPolicy` / `global_proxy` | **是** — 接入同一个运行时 |
| LLM 供应商请求 | `ARTEX_LLM_PROXY` 或直连 | 默认否；可选走链路/网关 |
| Web 搜索供应商 | `web_search_proxy` / 直连 | 默认否；可选 |
| DNS 富化 / OOB 轮询 | 面板解析器 / HTTP 轮询 | 默认否；如果威胁模型包含它，必须列为泄漏面 |
| ADB 端点 | 经任务代理 SOCKS5 的平台例外 | 否；精确端点保留为显式例外 |
| 包管理/更新/遥测/健康检查 | 主机/面板直连 | 否；如有需要由部署层 egress 策略覆盖 |

## 5. 配置模型

### 5.1 数据库迁移

新增 `db/migrations/0051_egress_chain.sql`（0050 为当前最新）：

```sql
CREATE TABLE IF NOT EXISTS egress_chains (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    hops JSONB NOT NULL DEFAULT '[]',              -- 加密保存的 JSON，含凭据
    resolve_mode TEXT NOT NULL DEFAULT 'remote'
        CHECK (resolve_mode IN ('local','remote')),
    check_urls JSONB NOT NULL DEFAULT '["https://api.ipify.org"]',
    expected_exit_ips JSONB NOT NULL DEFAULT '[]', -- 精确 IP 或 CIDR 字符串
    check_interval_seconds INT NOT NULL DEFAULT 300
        CHECK (check_interval_seconds >= 30),
    require_healthy BOOLEAN NOT NULL DEFAULT true,
    kill_switch BOOLEAN NOT NULL DEFAULT true,
    enabled BOOLEAN NOT NULL DEFAULT true,
    last_check_at TIMESTAMPTZ,
    last_check_ok BOOLEAN,
    last_exit_ip TEXT,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS egress_chain_id BIGINT
    REFERENCES egress_chains(id) ON DELETE SET NULL;
```

全局默认：setting key，例如 `egress_chain_default_id`（非敏感文本）。`tasks.egress_chain_id`
覆盖它；首版中显式 `NULL` 表示“继承全局”（后续若需要任务级强制直连，可增加单独的
`egress_chain_override=explicit-direct` 标记）。

`hops` 含用户名/密码，属于敏感数据。在 [db/secrets.go](../db/secrets.go) 中新增：

```go
var colEgressChainHops = secretColumn{"egress_chains", "hops", true, ""}
```

- 通过现有加密 JSON helper 读写；API 绝不返回明文 `hops`。
- API 返回凭据时做 mask；编辑沿用 [server/proxy_pool.go](../server/proxy_pool.go) 的
  `keepIfMasked` 模式。
- 增加与现有 secret 轮换测试同类别的测试。

### 5.2 链路 profile JSON

```json
{
  "hops": [
    {
      "type": "socks5",
      "addr": "jump1.example:1080",
      "username": "operator",
      "password": "secret"
    },
    {
      "type": "tor",
      "addr": "10.20.0.10:9050"
    }
  ],
  "resolve_mode": "remote",
  "check_urls": ["https://api.ipify.org", "https://api64.ipify.org"],
  "expected_exit_ips": ["203.0.113.10/32"],
  "check_interval_seconds": 300,
  "require_healthy": true,
  "kill_switch": true
}
```

Hop 顺序为**离 ARTEX 最近者在前，离目标最近者在后**：

1. 第一跳地址由 egress proxy/网关作为平台基础设施直接解析并连接。
2. 后续每一跳的地址作为前一跳的 CONNECT 目标发送；由前一跳解析（远程 DNS），不在本地
   解析。
3. 最后一跳收到目标的 `host:port`（`local` 模式下为 pin 定的 IP），打开最终连接。

校验规则：

- 1..8 个 hop；`type` 为 `socks5`、`http` 或 `tor`。
- `addr` 为裸 `host:port`；不允许 path、query、fragment 或 userinfo。
- `tor` 仅允许无用户名/密码；实现为 SOCKS5 + 远程 DNS。
- `resolve_mode` 为 `local` 或 `remote`；存在 `tor` hop 或运维显式选择时强制 `remote`。
- 第一跳允许私网地址（跳板机）；目标地址仍遵守任务 scope。第一跳属于运维信任配置，允许
  管理网段之外的私网跳板，并在 UI 中对管理网段给出明确提示，不做静默硬阻断以免破坏部署。

### 5.3 Scope 语义与远程 DNS 的取舍

现有 `EgressPolicy` 在本地解析目标、pin 地址，并对解析出的 IP 检查 scope CIDR、never-list
和 deny 规则。在 `resolve_mode=remote` 下：

- 域名 allowlist 与域名 deny 规则仍在代理层生效。
- 代理看不到最终解析出的 IP；**无法对出口解析出的目标执行 IP-CIDR / never-list / metadata
  地址检查**。
- 运维必须显式选择 `remote`（或使用 `tor` hop）。UI 必须显示该策略放宽含义：“目标由出口
  解析；IP 级检查不适用”。
- `local` 模式保留现有的 pinned-IP 行为，并把 pin 定的 IP 传给链路；本地 DNS 能看到目标
  域名。这是普通跳板机的安全默认值。
- 后续可增强为“经链路进行 DoH 解析、返回 IP 通过策略校验后再按 IP 连接”，这样出口只见到
  IP，同时本地仍能校验。

该取舍必须有测试覆盖，并在 [SANDBOX.md](SANDBOX.md) 中记录。

## 6. 核心改动

### 6.1 新增 `sandbox/egress_chain.go`

将共享类型和拨号器放在 sandbox 包，供面板与 runner 同时使用：

```go
type EgressChainHop struct {
    Type     string `json:"type"` // socks5 | http | tor
    Addr     string `json:"addr"` // host:port
    Username string `json:"username,omitempty"`
    Password string `json:"password,omitempty"`
}

type EgressChain struct {
    Hops           []EgressChainHop `json:"hops"`
    ResolveMode    string           `json:"resolve_mode"` // local | remote
    RequireHealthy bool             `json:"require_healthy,omitempty"`
    KillSwitch     bool             `json:"kill_switch,omitempty"`
}

type ChainDialer struct {
    chain EgressChain
    base  *net.Dialer // 仅用于第一跳
}

// DialContext 让 target 经过所有 hop。network 必须是 TCP 网络。
func (d *ChainDialer) DialContext(ctx context.Context, network, target string) (net.Conn, error)
```

拨号算法：

1. 校验 `network` 为 `tcp`、`tcp4` 或 `tcp6`；拒绝 UDP/ICMP 并返回明确错误。
2. 直接拨 `Hops[0].Addr`（带超时）；失败记 `chain_error`。
3. 对 i 从 0 到 len(Hops)-1：
   - `next` = `Hops[i+1].Addr` 或最终 `target`；
   - 在当前连接上执行该 hop 握手：
     - SOCKS5：greeting（no-auth 或 RFC 1929 用户名/密码）、CONNECT（域名用 ATYP domain，
       即远程解析；字面量用 IPv4/IPv6）；
     - HTTP：`CONNECT next HTTP/1.1`、可选 `Proxy-Authorization: Basic`、解析状态行；
     - tor：SOCKS5 no-auth；目标是主机名时强制域名形式；
   - 失败则关闭连接并返回含 hop 序号的 `chain_error`（不得包含凭据）。
4. 返回已隧道化的连接给调用方。

要求：

- 每个 hop 的握手超时由请求 context 加固定上限控制（例如 15 秒），与现有 capture/dial
  超时一致。
- 不使用 HTTP `Proxy` 环境变量，不跟随重定向，不回落直连。
- 错误分类可区分链路错误与目标错误，供代理分别记录。
- 测试使用进程内的假 SOCKS5/HTTP 服务，不依赖外部网络。
- 类型不依赖 `db`，保证 `sandbox`、`agent`、`server`、`cmd` 均可导入。

### 6.2 `EgressPolicy` 与 `EgressProxy`

在 [sandbox/policy.go](../sandbox/policy.go) 的 `EgressPolicy` 增加：

```go
type EgressPolicy struct {
    // ... 现有字段 ...
    Chain     *EgressChain
    ChainGate func() error // 可选健康门控；返回非 nil 错误即拒绝拨号
}

func (p *EgressPolicy) DialTarget(ctx context.Context, host string, port int, protocol string) (net.Conn, netip.Addr, error)
```

- `Chain == nil`：委托现有 `DialPinned` 路径，行为零变化。
- `Chain != nil`：
  1. 若设置了 `ChainGate`，先检查；失败记 `kill_switch` 决策并拒绝。
  2. 按现有方式校验 host/port、域名策略和 deny 规则。
  3. `remote` 模式：跳过本地解析和 IP 检查；通过链路拨 `host:port`；审计
     `ResolvedIP=""`，并用约定标记表示远程解析。
  4. `local` 模式：保留 `Check`/`ResolveAndCheck`；pin 地址；通过链路拨该 pinned 地址。
  5. 任何链路错误记 `chain_error` 并返回。**绝不调用 `p.Dialer`/`net.Dialer` 作为回退。**

更新 [sandbox/proxy.go](../sandbox/proxy.go) 的三条路径：

- `handleConnect`：直连分支改用 `pol.DialTarget`；capture 分支不变（录制代理最终回到
  direct leg，此时 `Capture == nil`，由 `DialTarget` 处理）。
- `handlePlainHTTP`：非 capture 分支改用 `DialTarget`；capture 分支不变。
- `handleSOCKS5Conn`：用 `pol.DialTarget` 取代 `pol.DialPinned`。保留 ADB 过滤流分支：ADB
  端点是明确的平台例外，继续要求现有的精确端点允许，**不经过目标链路**；在审计日志中记录
  该例外。

在 [sandbox/policy.go](../sandbox/policy.go) 中与 `EgressDecisionError` 并列新增审计决策：

- `chain_error` — 某一跳或链路握手失败。
- `kill_switch` — 健康门控拒绝了连接。
- 远程解析标记（空 resolved IP 加一个约定的决策/详细字段），让运维能区分“远程解析”与
  “缺少 IP”。

未配置链路时，现有 scope、capture、ADB 或审计记录格式不得改变。

### 6.3 Runner 传递

在 [sandbox/types.go](../sandbox/types.go) 和 [sandbox/mcp.go](../sandbox/mcp.go) 扩展
`ExecRequest` / `MCPRequest`：

```go
type ExecEgress struct {
    Chain   *EgressChain `json:"chain,omitempty"`
    // 可选检查配置；runner 用于 preflight/缓存检查。
    CheckURLs       []string `json:"check_urls,omitempty"`
    ExpectedExitIPs []string `json:"expected_exit_ips,omitempty"`
    RequireHealthy  bool     `json:"require_healthy,omitempty"`
    CheckIntervalMS int      `json:"check_interval_ms,omitempty"`
}

type ExecRequest struct {
    // ... 现有字段 ...
    Egress *ExecEgress `json:"egress,omitempty"`
}
```

`MCPRequest` 加同一字段，避免浏览器/MCP 启动路径创建或使用语义不同的代理。

在 `ValidateExecRequest`（以及 MCP 请求校验）中校验：

- hop 类型/地址/数量按 §5.2；序列化总大小有上限（环境变量限制，参考 `MaxDenyEnvBytes`）；
- check URL 必须是 `http://` 或 `https://`，且不含凭据；拒绝空列表/超大列表；
- expected exit IP 必须能解析为 IP 或 CIDR；
- 校验错误中绝不回显 hop 凭据。

[sandbox/docker.go](../sandbox/docker.go) 中的 runner 配置与代理创建：

- 从校验后的结构生成紧凑 JSON 作为 `ARTEX_EGRESS_CHAIN` 传给 egress proxy 容器（以及网关
  使用时）。env 名常量加在 `EnvCaptureUpstream` 附近。
- 增加 `egressChainFingerprint(cfg)`（对校验后的规范 JSON 做哈希；若检查 URL 不影响容器，
  可不纳入）并加入代理重建键（与 `scopeFingerprint` 并列的 `sh`）。链路变化必须重建/销毁
  代理，不能让旧路由残留。
- 在创建任务代理的所有路径（含 MCP 容器/浏览器代理）中带上链配置。
- 保持 `TaskDNS` 与 never-list 行为；`remote` 模式下 egress proxy 不得解析目标，因此不要把
  目标名交给任务 DNS 路径。
- **代理镜像能力门禁**：给支持链路的 egress proxy 镜像加标签（例如
  `org.artex.egress.chain=1`），启用链路模式前 inspect 镜像。新 runner 向旧代理镜像发送
  `ARTEX_EGRESS_CHAIN` 时旧镜像会静默忽略并直连——这是安全问题，不是小版本兼容问题。镜像
  缺少能力标签时拒绝创建代理并返回明确错误。
- **Runner 能力通告**：在 `HealthResponse` 中增加字段（例如 `EgressChain bool` 或能力列表）。
  面板拒绝向未声明支持的 runner 启用/启动链路任务。旧面板不发送 `Egress`；新面板配旧
  runner 必须 fail closed。

`cmd/artex-egress-proxy/main.go`：

- 启动时解析并校验 `ARTEX_EGRESS_CHAIN`；配置非法直接 `log.Fatalf`；
- 用配置构造 `EgressPolicy.Chain`，按需设置健康门控；
- 增加 `--probe` 模式：读取同一份 env，执行 `CheckChain`，输出单行 JSON 后退出。runner 用于
  自检；该模式不得启动监听；
- 无链 env 时行为与现在完全一致。

### 6.4 链路网关与 Tor

引入硬 kill switch 的同一阶段加入网关服务/二进制：

- **`cmd/artex-egress-gateway/main.go`**（或 egress proxy 二进制的 `--gateway` 模式）：在
  `chain-net` 上监听 HTTP CONNECT + SOCKS5；没有任务级 scope 策略；所有出站连接使用
  `EgressChain`；无直连回退。由 runner 管理，绝不对外暴露。
- **Tor 容器**：新增 `Dockerfile.tor`（或 compose 中基于固定 Tor 镜像的服务），最小 torrc
  只在 internal 网络暴露 SOCKS；新增 internal 的 `chain-net` 网络，Tor 挂 `chain-net` +
  `egress-net`。为网关模式增加类似现有 `artex-egress-proxy` build-only 服务的
  `artex-chain-gateway` 定义。
- [sandbox/docker.go](../sandbox/docker.go) 与 [docker-compose.yml](../docker-compose.yml)
  中的拓扑变化：
  - `chain-net` 为 internal；egress proxy 加入 `task-net` + `chain-net`（抓包开启时再加
    `capture-net`），**启用 `kill_switch` 时不加入 `egress-net`**。
  - 网关/Tor 是唯一挂 `egress-net` 的组件。移除它后，任务代理没有去互联网的默认路由。
  - 保留 `egress-net` 名称与现有 compose 网络以兼容旧部署；新增 `chain-net`，支持独立 env
    （`ARTEX_EGRESS_CHAIN_NET`，默认 `chain-net`）。
  - 网关生命周期由 runner 管理：按活跃 profile/任务按需创建、健康检查、无任务时移除、
    kill-switch 失败时移除。网关创建失败时不得静默回退到 `egress-net`。
- §5.2 的多跳顺序语义在网关内同样适用。使用 Tor 时典型 profile 是单个指向受管 Tor SOCKS
  的 `tor` hop。如果要在 Tor 之前加代理，应使用正确的产品组合方式（Tor 的 upstream proxy
  配置），或把外部 hop 放在前一跳可达的位置；不要假设远程 hop 能访问本地 Tor 容器。
- iptables/NetworkPolicy 只允许任务代理访问网关/Tor 监听端口，网关可访问互联网。网关/任务
  容器不要使用 `network_mode: host`。

Docker 后端当前只在可行范围内加固：网关镜像能力标签门禁、内部 `chain-net`、不发布宿主
端口、任务代理 never-list 包含 `chain-net` 子网与桥网关、任务代理只配置网关 HTTP 端口
作为单跳，并在 `kill_switch=true` + `ARTEX_ADB_ENDPOINTS` 时 fail closed。Docker bridge
网络本身不提供容器间端口级 ACL；任务代理容器仍可在网络层访问 `chain-net` 上其他容器的
监听端口。严格限制代理只能访问网关/Tor 监听端口需要宿主 `DOCKER-USER`/iptables（或
Kubernetes NetworkPolicy），不能仅靠 runner 代码声明已强制。

Kubernetes 后端（[sandbox/kube.go](../sandbox/kube.go)）：用 NetworkPolicy 镜像同样的 env/
网络拆分，限制 pod 只能出站到网关服务；如果 Docker 先交付，Kubernetes 支持必须标为单独
验收项。

### 6.5 出口 IP 自检

新增 `sandbox/chain_check.go`：

```go
type ChainCheckResult struct {
    OK        bool      `json:"ok"`
    ExitIP    string    `json:"exit_ip,omitempty"`
    ExitIP6   string    `json:"exit_ip6,omitempty"`
    LatencyMS int64     `json:"latency_ms"`
    CheckedAt time.Time `json:"checked_at"`
    Error     string    `json:"error,omitempty"`
}

func CheckChain(ctx context.Context, chain EgressChain, urls []string, timeout time.Duration) ChainCheckResult
```

实现：

- `http.Transport{DialContext: chainDialer.DialContext}`（网关模式下为网关的 SOCKS/HTTP 端点）；
  不使用环境代理，不回落直连，禁用重定向；
- GET 每个配置的 URL，从响应体解析裸 IP（限制读取长度、短超时）；
- 至少取得一个 IPv4 结果才算成功；若 `expected_exit_ips` 非空，观察到的 IP 必须匹配某个
  精确 IP/CIDR；IPv6 可通过单独 URL 检查，但如果期望 IPv6 出口而观察到不匹配，必须报告
  失败；
- 返回延迟和结构化错误；`Error` 中不得包含凭据或完整代理 URL。

运行位置与传递：

- 探测必须在链路可达的地方运行：runner 侧，使用任务的 egress proxy/网关（例如
  `docker exec <egress-proxy> artex-egress-proxy --probe`；失败时退化到一次性容器）。面板侧
  链路检查使用网关端点（若面板网络可达）。
- 新 runner API：
  - `POST /v1/tasks/{id}/egress/check` — 用任务配置的链路执行检查，返回 `ChainCheckResult`。
  - `POST /v1/egress/check` — 对传入的链配置（全局 profile）执行检查，或检查指定网关。
- 新面板端点与持久化：
  - `POST /api/egress/chains/{id}/check` — 调用 runner、持久化 `last_*` 字段并返回结果。
  - `GET /api/egress/chains` / `GET /api/egress/chains/{id}` — 包含健康状态、最近出口 IP、
    延迟、最近检查时间、脱敏后的 hop 地址/凭据。
- 调度：
  - 创建/更新/激活后；
  - 启用期间每 `check_interval_seconds`（manager goroutine，参考 `manager.go` 现有后台任务）；
  - `require_healthy=true` 时在任务启动前（engine/preflight 门控；见 §6.6）；
  - 运维手动按钮。
- 过期判定：`require_healthy` 将早于两个检查周期的结果（或缺失结果）视为不健康；期望出口
  不匹配即使链路可达也算不健康。
- 建议使用自建检查 URL，避免把出口 IP 暴露给第三方；默认值只是方便，并在 UI 展示。

UI 必须显示链路状态（`unknown`、`healthy`、`unhealthy`、`disabled`）和观察到的出口 IP；
对于远程解析链路，必须显示“目标 IP 未在本地校验”，不能隐藏这个事实。

### 6.6 Kill switch

实现四层，各层可独立测试：

1. **应用层 fail-closed。**
   只要 `Chain != nil`，所有目标拨号路径都使用 `ChainDialer`；任何 hop 失败返回
   `chain_error`。任何代码路径不得把 `net.Dialer`/`p.Dialer` 作为目标回退。设置了
   `EgressPolicy.ChainGate` 时，拒绝记 `kill_switch`。所有面板目标工具在链路生效后必须使用
   同一链路策略（见 §6.7）。

2. **健康门控。**
   `require_healthy=true` 时，任务不能在检查结果不新鲜或不健康时启动，exec 也不能被准入。
   检查失败时：
   - 面板把链路标记为 unhealthy，停止调度新工作；
   - runner 移除任务的 egress proxy（空闲时连同网关），已有隧道随之断开；
   - 任务走现有 sandbox-failure 暂停路径，原因写明“egress chain unhealthy”；不得静默继续
     直连。

   定时检查失败时，面板/runner 不应等到下一次用户操作才停掉运行中的任务。

3. **网络隔离（硬 kill switch）。**
   `kill_switch=true`（网关模式）时，任务 egress proxy 不挂 `egress-net`。它只能访问 internal
   的 task 网络、internal 的 chain 网络，以及（抓包开启时的）capture 网络。只有网关/Tor
   容器挂到互联网。网关创建/挂载失败是任务启动错误，绝不能因此把代理挂到 `egress-net`。

4. **DNS 与地址族泄漏。**
   `remote` 模式下代理不得解析目标；`local` 模式下 DNS 仍按现状在代理处发生。IPv6 必须由
   链路承载或在任务代理上禁用，绝不能留下第二条默认路径。测试计划中用 AAAA 查询与纯 IPv6
   测试目标验证。`ARTEX_TASK_DNS` 仍是本地解析模式下 exit proxy 的固定解析器。

启动时 kill switch 状态校验：链路配置无法加载、校验失败或网关无法挂载时 fail closed（代理
创建失败，或已有代理解除）。不允许带着半套链路启动任务。

在途行为：移除 egress proxy 容器会断开 worker 连接，这是预期的 kill。文档要说明对任务的
影响（暂停，不会静默恢复），并保证 kill-switch 移除后 `Delete` 清理仍然正常。

### 6.7 面板侧目标路径

新建 `server/egress_runtime.go`，作为任务目标出口运行时的唯一来源：

- 解析任务覆盖 → 全局链路 → 直连；
- 构造带链和检查门控的 `EgressPolicy`；
- 构造 `DialContext` 走链路或网关的 HTTP transport；
- 暴露给下方面板工具使用的小接口。

接入以下调用点（逐项审计，不要假设）：

| 文件 / 函数 | 当前路径 | 需要的改动 |
| --- | --- | --- |
| `server/customtool.go` HTTP 工具 | global proxy / 直连 | 链路生效时使用运行时 transport |
| `server/browser_proxy.go`、`server/sharedbrowser_guard.go` | 每任务 `sandbox.NewEgressPolicy`、任务代理 | 给 policy 设置链，或经链路网关路由 |
| `server/target_fingerprint.go`、`server/target_health_probe.go` | global proxy 或直连 | 使用运行时 transport |
| `server/egress_guard_export.go` | 构造 egress policy | 支持链 |
| WebFetch / `agent` 中任何目标 `http.Client` | 代理 env / 直连 | 确保目标请求走链；面板工具不得绕过 |
| `server/customtool.go` `proxyURLString(globalProxy)` | global proxy | 仅在未配置链路时作为回退 |

首版明确不在范围内、但要在 UI 中列明为独立配置项：LLM、Web 搜索、DNS 富化/OOB、ADB 平台
端点、管理/更新调用。若运维希望它们走链路，需要独立的设置/决策，不能静默复用目标链路。

### 6.8 Tor 细节

- `tor` hop 是 SOCKS5 hop，强制远程 DNS、无认证，绝不能当作普通直连或被静默降级。
- 受管 Tor 服务：固定镜像/构建，只在 `chain-net` 暴露 SOCKS，无宿主机端口，资源限制，重启
  策略，日志不含敏感数据。
- `tor` hop 地址是 Tor SOCKS 监听地址。若 Tor 是唯一 hop，任务代理可为网关模式，Tor 容器
  是互联网出口。
- Tor 可能很慢或被封。超时和健康检查必须可配置，且不能把慢 Tor 电路变成意外的直连回退。
  检查失败就暂停/终止，绝不直接重试。
- 该链式拨号器不支持 SOCKS5 UDP ASSOCIATE；QUIC/UDP 会失败而不是泄漏（任务 egress proxy
  默认本来也不提供 UDP ASSOCIATE）。

## 7. API 与 UI

### 7.1 端点

在 [server/server.go](../server/server.go) 中按现有 settings/proxy-pool 的权限与脱敏模式
新增路由：

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | `/api/egress/chains` | 链 profile 列表（凭据脱敏，含健康状态） |
| POST | `/api/egress/chains` | 创建链 profile |
| PUT | `/api/egress/chains/{id}` | 更新；脱敏凭据保留已存值 |
| DELETE | `/api/egress/chains/{id}` | 未使用时删除，或解除任务关联 |
| POST | `/api/egress/chains/{id}/activate` | 设为全局默认 |
| POST | `/api/egress/chains/{id}/check` | 执行出口 IP 检查并持久化结果 |
| GET | `/api/egress/health` | 活跃链路健康摘要 |
| PUT | `/api/tasks/{id}/egress-chain` | 设置/清除任务级覆盖 |

使用现有的已认证路由 helper；凭据不得出现在错误或日志中。非法 hop 配置返回 4xx；“runner/
镜像不支持链路”返回 409；runner 或网关不可达返回 503。

### 7.2 DTO 示例

创建/更新请求（凭据只写；mask 值不能作为字面量提交）：

```json
{
  "name": "tor-via-jump",
  "hops": [
    {"type": "socks5", "addr": "jump.example:1080", "username": "u", "password": "p"},
    {"type": "tor", "addr": "tor:9050"}
  ],
  "resolve_mode": "remote",
  "check_urls": ["https://api.ipify.org"],
  "expected_exit_ips": ["203.0.113.10"],
  "check_interval_seconds": 300,
  "require_healthy": true,
  "kill_switch": true,
  "enabled": true
}
```

响应包含 `last_check_at`、`last_check_ok`、`last_exit_ip`、`last_error`、`health`
（`unknown|healthy|unhealthy|disabled`）以及脱敏后的 hop 配置。

### 7.3 UI

设置页新增卡片，参考
[web/src/app/(main)/system/settings/proxy-pool-card.tsx](<../web/src/app/(main)/system/settings/proxy-pool-card.tsx>)：

- 链路列表：启用/激活状态、健康徽章、最近出口 IP、最近错误；
- 编辑器：有序 hop（type/addr/username/password）、resolve 模式、检查 URL、期望出口 IP、
  检查周期、require healthy、kill switch；远程 DNS 给出明确警告；
- 操作：保存、激活、立即检查、删除；检查进行中禁用；
- 任务 Overview / Task egress 卡片：显示所选链路（继承或覆盖）、健康状态、最近出口 IP、
  最近检查时间；跳转到设置；
- 在 `web/src/i18n/locales/` 下所有 locale 增加文案（至少维护 `zh-CN` 与 `en` 源键，且不
  破坏现有 catalog）；
- 按需更新 `web/src/lib/api.ts` / 共享类型与 query keys。

## 8. 文件改动清单

新增：

- `sandbox/egress_chain.go`、`sandbox/egress_chain_test.go`
- `sandbox/chain_check.go`、`sandbox/chain_check_test.go`
- `cmd/artex-egress-gateway/main.go`（及测试）— 或在代理二进制中实现 gateway 模式
- `db/egress_chain.go`、`db/egress_chain_test.go`
- `db/migrations/0051_egress_chain.sql`
- `server/egress_chain.go`、`server/egress_runtime.go`（及测试）
- `web/src/app/(main)/system/settings/egress-chain-card.tsx`（及状态 helper）
- `Dockerfile.tor` 或等价的 compose Tor 服务定义

修改（最少）：

- `sandbox/policy.go` — `Chain`、`ChainGate`、`DialTarget`、链审计决策
- `sandbox/proxy.go` — 所有目标拨号路径改用 `DialTarget`
- `sandbox/types.go` — `ExecRequest.Egress`、env 常量、限制/能力字段
- `sandbox/mcp.go` — `MCPRequest.Egress`
- `sandbox/runner.go` — 校验与新端点
- `sandbox/client.go` — 新 check/kill 客户端调用（如有）
- `sandbox/docker.go` — env、链指纹、网络/网关生命周期、镜像能力检查
- `sandbox/kube.go` — env、NetworkPolicy、网关服务（若延后则单独验收）
- `cmd/artex-egress-proxy/main.go` — 解析 env、校验、`--probe`
- `agent/sandbox.go` — `SandboxRunInfo` 链 + exec/MCP 请求组装
- `server/sandbox.go` — 按任务加载链；fail closed
- `server/engine.go` — preflight 健康门控，链不健康时暂停原因
- `server/manager.go` — 加载默认链、健康调度、应用变更
- `server/server.go` — 路由与 DTO
- `server/customtool.go`、`server/browser_proxy.go`、`server/sharedbrowser_guard.go`、
  `server/target_fingerprint.go`、`server/target_health_probe.go`、
  `server/egress_guard_export.go` — 使用面板运行时链
- `db/secrets.go` — 加密链 hops 列
- `docker-compose.yml`、`.env.example`、`Dockerfile.egress-proxy`/新网关与 Tor Dockerfile
- `web/src/app/(main)/system/settings/page.tsx`、任务 Overview egress 卡片、`web/src/lib/api.ts`、
  类型、i18n locales
- `docs/SANDBOX.md`、`docs/ARCHITECTURE.md`、`README.md`（运维章节）；如项目发布说明要求，
  更新 `CHANGELOG.md`

## 9. 分阶段交付与验收

### 阶段 1 — 数据与校验

- 迁移、加密 CRUD、API/UI 读写、脱敏、校验。
- 验收：运维可保存/激活带凭据的链路；API 从不返回明文凭据；非法 hop 被拒；现有全局代理/
  代理池功能不变。

### 阶段 2 — 内联链路拨号与传递

- sandbox 链式拨号器；policy/proxy 三协议接入；exec/MCP 传递；runner env 与指纹；镜像能力
  检查；面板目标路径接入。
- 验收：单测/集成测试证明 HTTP CONNECT、明文 HTTP、SOCKS5 目标连接都经过完整链路；任一
  hop 失败都不会产生直连；修改链路会重建代理；旧代理镜像和旧 runner 在请求链路时 fail
  closed。

### 阶段 3 — 自检与健康门控

- `CheckChain`、probe 模式、runner/面板端点、调度、DB 持久化、UI 状态、`require_healthy`
  preflight、暂停原因。
- 验收：出口 IP 匹配 → healthy；出口错误或探测不可达 → unhealthy；过期结果被拒；不健康时
  拒绝任务启动/exec；检查绝不离开链路。

### 阶段 4 — 硬 kill switch 与 Tor/网关

- `chain-net`、网关/Tor 容器、代理网络挂载变更、runner 生命周期、健康触发移除代理、K8s 对
  等实现。
- 验收：停掉/移除网关 → worker 的 curl/nmap 失败，无法经代理旧的 `egress-net` 出网；无回退；
  任务暂停；健康的网关恢复后工作恢复；Tor profile 报告与服务器公网 IP 不同的出口 IP；无
  宿主机端口暴露。

### 阶段 5 — 面板统一与加固

- 完成面板侧路径审计、文档、凭据脱敏测试、性能/浸泡测试、发布说明。
- 验收：§6.7 所有行要么使用链路运行时，要么明确记录为独立类别；链路生效时目标流量没有
  global-proxy 绕过。

## 10. 测试计划

单元测试：

- 链式拨号器：单跳、多跳、SOCKS5 no-auth/用户名密码、HTTP CONNECT、tor 语义、远程 DNS
  断言（假解析器返回错误）、错误凭据、hop 超时、context 取消、半截握手、无回退、某 hop
  失败时目标从未被直连。
- `EgressPolicy.DialTarget`：域名允许/拒绝、deny 规则、local pinned 路径、remote 路径、
  chain_error 决策、kill-switch 门控、ADB 例外、审计字段。
- `CheckChain`：本地假 HTTP 服务、期望 IP/CIDR 匹配与不匹配、IPv6 不匹配、响应体解析上限、
  拒绝重定向、超时、错误中无凭据。
- 配置校验：hop 数量/类型/地址、tor 凭据约束、URL 校验、expected-exit 解析、大小上限。
- DB：在副本上应用迁移、加密 hops 往返、脱敏 API、损坏 secret fail closed。

集成 / 端到端：

- Docker 后端 + 假链路网关容器：worker 的 HTTP、HTTPS CONNECT、SOCKS5 流量经过网关；
  审计决策记录；网关关闭 → 失败且无直连回退。
- 网络隔离：`kill_switch=true` 时任务代理除网关外无到测试互联网端点的路由；移除网关即无法
  拨号。测试用 `docker inspect` 校验网络挂载。
- capture + chain：流量仍被录制，direct leg 使用链路；现有 capture 测试必须通过。
- Tor 可选端到端（环境开关）：出口 IP 检查、目标看到 Tor 出口、无直连回退。
- 健康门控：定时检查失败会移除代理/暂停任务；`require_healthy` 阻断新 exec。
- 面板路径：链路生效时 WebFetch/自定义 HTTP/浏览器/目标探测都报告链出口 IP。
- 回归：未配置链路的路径行为与审计 schema 完全一致；所有现有 `sandbox`、`server/sandbox_*`、
  `egress_*`、`docker_*` 测试通过。

安全检查：

- 日志断言：凭据不出现在日志、HTTP 错误、exec 响应、API 响应或审计 JSONL；
- 链路 profile API 的权限/认证测试，与 settings 边界一致；
- 镜像能力不匹配在任务运行前返回 409/明确错误；
- 回滚/混合版本：新面板 + 旧 runner、旧面板 + 新 runner。

## 11. 兼容、迁移与回滚

- 所有数据库改动都是追加式。现有未配置链路的部署行为完全不变。
- 链路为 opt-in，默认关闭。`global_proxy` 与代理池继续支持当前路径；UI 标明它们是面板/
  非 sandbox 辅助项，链路生效时目标路径改用链路。
- 滚动升级：面板拒绝向未声明链路支持的 runner 使用链路。新 runner 在配置的 egress proxy
  镜像缺少能力标签时拒绝链路任务（旧镜像会忽略 `ARTEX_EGRESS_CHAIN` 并直连）。
- 回滚：在降级前先停用链路，让任务回到旧路径。存在链路任务时降级到迁移版本以下不受支持；
  如果不下删 schema，保留表和 task 列（旧二进制会忽略它们）。
- 迁移到另一台服务器：复制数据库（含 `ARTEX_SECRET_KEY`/keys）、`.env`、compose 网络与
  镜像；链路 profile 和任务覆盖随数据库迁移，主机 TUN/WireGuard 规则不再属于链路路径。
- 按 [AGENTS.md](../AGENTS.md) 使用 `feat/egress-chain` 分支；不要在 `main` 或 `master` 上
  开发。

## 12. 可观测与审计

- 任务 egress 审计增加 `chain_error`、`kill_switch` 和远程解析标记；保留现有字段。记录链
  指纹/ID 与 hop 序号/类型，绝不记录凭据。
- 记录代理/网关生命周期：创建、移除、链路非法、能力不匹配、健康失败、kill-switch 移除
  （任务 ID、链 ID，无凭据）。
- 面板 API 暴露每条链路最近检查结果与错误；任务 Overview 显示链健康。
- 现有 JSONL 审计文件继续是每任务连接记录的权威来源；首版链路模式不新增第二套记录存储。
- 检查失败时，错误字符串必须可安全展示在 UI/API（无 userinfo、无原始代理 URL）。

## 13. 风险与待决问题

1. **远程 DNS 弱化 IP 级控制。** 需要运维显式 opt-in、UI 警告、测试与文档。后续可考虑
   “经链路 DoH + 本地 IP 校验”。
2. **面板网络拓扑。** 面板刻意不在 `egress-net`。把面板接入链/面板网络，或暴露网关端点，
   需要安全评审；不要破坏现有“任务代理不能访问面板”的属性。`capture-net` 是同类先例，
   但需要明确决策并记录。
3. **链路凭据出现在 runner 请求/env。** runner 与 Docker daemon 受信；保护 API 日志和错误，
   避免在加密 DB 之外持久化明文，必要时限制生成 env 的文件权限。
4. **ADB 与其他平台例外。** 它们被有意排除在目标链路之外；网络隔离可能破坏 ADB，必须保留
   显式例外路径并用 ADB 测试验证。
5. **Tor/UDP/ICMP。** 首版仅 TCP；文档说明 UDP/QUIC 可能失败，原始/ICMP 扫描不走隧道。
   不得让它们静默回退直连。
6. **Kubernetes 对等实现。** Docker 可以先交付；Kubernetes 的 NetworkPolicy/网关路径未经
   测试前不得宣称支持。
7. **健康检查 URL 信任。** 运维可能把检查指向第三方；URL 由运维控制且可见，并支持自建
   echo 端点。检查结果不得作为任何目标授权决策的依据。
8. **不提供匿名保证。** 链路隐藏服务器对目标的出口 IP，但链路运营商、VPS 供应商、支付链路
   和应用指纹仍是归因面。

## 14. 参考

- [sandbox/types.go](../sandbox/types.go) — `ExecRequest`、capture env 常量、runner 模式
- [sandbox/policy.go](../sandbox/policy.go) — egress policy、拨号与决策常量
- [sandbox/proxy.go](../sandbox/proxy.go) — HTTP/HTTPS/SOCKS5 代理路径与 capture chain
- [sandbox/docker.go](../sandbox/docker.go) — 任务网络、代理生命周期、env 与 scope 指纹
- [sandbox/runner.go](../sandbox/runner.go) — runner API 与请求校验
- [agent/sandbox.go](../agent/sandbox.go) — sandbox run info 与 exec 请求组装
- [server/sandbox.go](../server/sandbox.go) — 任务 scope/deny 加载与 runner preflight
- [db/secrets.go](../db/secrets.go)、[db/migrations/](../db/migrations) — 加密存储与迁移
- [docker-compose.yml](../docker-compose.yml) — egress/capture 网络布局
