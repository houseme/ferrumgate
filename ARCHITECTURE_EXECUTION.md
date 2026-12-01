# ARCHITECTURE_EXECUTION.md — FerrumGate 架构设计与执行文档

## 当前对齐状态

基线为 Gately `442162e4d0b6`。下表对照当前源码的运行入口、Cargo feature 和已记录的测试。各子功能的验收证据和剩余依赖见 [79 个工作包的进度表](docs/GATELY_PARITY_PLAN_ZH.md#17-进度跟踪表) 和 [执行手册](docs/EXECUTION.md)。

| 模块 ID | 当前实现 | 剩余验收 |
|---|---|---|
| `webservice` | `fgate` 运行 HTTP/1.1、HTTP/2、gRPC 与 WebSocket，支持目录固定拓扑多监听、最低 TLS 版本、同端口明文 HTTP 和主动断开站点、后端池、健康检查、每站超时、错误页、固定文本与静态 gzip、Clean URLs、自定义 404、日期条件请求与 If-Match 强前置条件、Unix 弱 ETag 和流式多区间、站点指标、后端健康读出、响应日志、请求速率及显式的每来源并发限制。管理 API 支持监听器、站点集合、批量分组和启停及面板管理（含外观读取、暂存、停用副本及无引用草稿删除），Web 页可组合面板状态与名称或分组筛选，按显示名称排序并按需查看外观和活动站点统计，管理员可读取和筛选停用普通面板的链接清单，链接暂存可校验读取时的修订，管理员可预览并确认单条普通链接的变更、追加、移除或移动，预览要求 ASCII 主机或 Punycode，外观保存可预览原值与候选值并按字段校验修订，结果不确定时要求重新读取，管理员可确认暂存停用面板的标题、副标题、描述及桌面和移动列数、复制停用草稿或删除停用面板，复制删除结果无法核实时要求重新读取 | 拓扑热变更、HTTP/3、代理压缩、缓存和扩展观测（WP-20、21、27～30） |
| `ssl` | `fgate` 按 SNI/IP 选择证书，支持热换证，关闭 ACME 自动续签后仍刷新活动文件和 fnOS 来源。旧 TOML 支持 HTTP-01、Cloudflare DNS-01 和本地部署，目录支持 ACME 和 DNS-01 参数预检并可续用迁移的有效凭据。管理 API 支持脱敏清单、续签原因与签发可用状态、上传、轮换、分组、备注、排序、停用副本、受限单项和批量删除、受限启停暂存及续签策略读写 | 目录模式签发、全 DNS 提供商、其他来源写入、SSH 与 Docker 部署（WP-31～33） |
| `portforward` | `fgate` 运行 TCP/UDP 转发，支持多目标、来源规则、配额、出站 PROXY 和回环指标。管理 API 可保存规则和设置，来源策略可按现有兼容性门槛重载，目录模式可选择查询 guard 封禁表，其他运行变更重启后应用 | 监听与目标自动应用、Lucky 导入及防火墙实机联调（WP-34、37） |
| `ddns` | `fgate` 从显式 `ddns.json` 装配调度、事件及脱敏任务和记录清单，可查看提供商能力目录、活动任务运行时间、活动与已保存时间选项及记录模板 STUN 引用状态，可按活动任务的 STUN 引用状态筛选，搜索和分页查看已保存任务及按键查询摘要、按关键词和精确类型分别筛选活动与已保存记录，活动与已保存记录暂时刷新失败时保留带标记的快照并按差异类型筛选任务记录对比，并在记录清单定位脱敏标识，并可按需对比全局设置，并可按读取时的原值条件暂存任务名称与备注，管理台可分别确认暂存已保存任务的名称或备注，并支持任务设置、记录排序、分组、启停及停用空任务及停用记录草稿的暂存与本地移除，支持显式零强制周期，可将 STUN 映射用于关联任务（WP-40） | 其他任务写入、统一出站组件与真实 DNS 提供商联调 |
| `protoroute` | `fgate` 从显式配置启动 TCP 协议分流，提供受保护的管理查询和规则启停暂存（WP-35） | 防火墙与授权协作、规则热应用和其他管理写入 |
| `stun` | `fgate` 支持显式 UDP STUN 绑定探测和受保护的规则状态，已发布的映射可供 DDNS 使用（WP-42） | 自动映射、内置转发、真实 NAT 环境 |
| `frp` | 显式配置下提供受保护的脱敏清单及离线导入预览，可托管可信路径的 frpc 并按出站策略排空（WP-44） | frps、热应用、登录检查和真实 frp 联调 |
| `tailscale`、`netbird`、`easytier` | 各自的显式模块配置启用受保护的实例及状态只读清单，EasyTier 和 Tailscale 可显式托管受限用户态实例（WP-45） | 其他托管程序和真实网络联调 |
| `cloudflared` | 显式 `cloudflared.json` 启用脱敏隧道清单及状态查询，托管程序本地夹具原子发布运行记录，可显式托管一个可信路径的 Token Connector（WP-46） | Quick Tunnel、Ingress 管理和真实服务联调 |
| `waf` | 显式配置启用实例、CRS 清单和状态的受保护只读查询，支持可选离线导出（WP-55） | 请求管线、CRS 回归和外部引擎联调 |
| `guard` | 可按显式规则处理管理登录与目录站点本地密码失败事件，提供内存封禁状态、可选的本地持久化、启动恢复、受保护的手工封禁、解封和一致分页，可在目录模式 TCP/UDP 端口转发和业务 Web 站点显式应用（WP-50、52） | 其他数据面、更多事件来源和系统防火墙 |
| `knock` | 显式配置启用规则及状态只读清单（WP-54） | SPA 接收、授权联动和真实防火墙验收 |
| `wol` | 支持显式设备脱敏清单、唤醒就绪状态、受保护的单播唤醒、批量展示分组及名称和备注暂存，管理台按需读取全局启用、唤醒方式和出站策略（WP-72） | 设备在线探测、客户端、SSH 和实机联调 |
| `webdav` | 回环 WebDAV、共享用户元数据、bcrypt 账号密码暂存和按网关 DNS SNI 选证的 TLS（WP-63） | 非回环、其余共享账户写入和自助改密 |
| `filebrowser` | `fgate` 监督配置指定的 File Browser 程序，提供管理查询及实例启停、名称、备注、批量分组和排序暂存（WP-66） | 安装链路、完整配置编辑和真实 Quantum 联调 |
| `ftp` | 回环被动 FTP、显式/隐式 FTPS、当代网关 SNI 证书、监听和端口暂存及无绑定预检（WP-64） | 非回环、完整配置写入及独立共享用户生命周期 |
| `storage` | `fgate` 提供本地挂载草稿、启停、名称、备注、分组及只读策略暂存、活动清单、已保存本地挂载清单与元数据、差异提示及预检、受限目录查询、带 UTF-8 附件名的流式及范围下载、Unix 目录创建、单项元数据和受支持平台的本地无覆盖改名和同文件系统流式上传。管理台可按需分页查看已保存本地挂载清单，当前挂载清单可按显示分组查找，并读取摘要及差异。管理员可按需检查已启用本地挂载的根元数据、根目录清单、可信条目元数据及根内单层子目录清单及其中的单项元数据。两类清单均可按基名与条目类型筛选并独立按名称排序，同一根清单或子清单暂时刷新失败时保留只读快照，管理员可显式下载已核对元数据的根文件或单层子目录文件，并确认在可写本地挂载根目录新建一层目录或无覆盖改名（WP-67） | 其他文件操作、WebDAV/SMB 后端和实机联调 |
| `backup` | 本地手动与定时备份、保留预览及 Unix 管理员下载。即时 ZIP 使用独立名额，支持描述符锚定的本地归档清单与摘要核验，支持上传和本地归档的差异预检，使用独立合成加密归档验证本地预检。本地预检分块读取并通过原描述符检查归档与当前配置的变化，容量超限固定返回 413，归档下载在结束前也复核描述符状态，管理台可按分类筛选并分页查看明文归档预检结果，管理台显示计划与最近运行状态，可按需读取已保存设置并比较已读取的生效字段、核验归档摘要和分别预览生效及已保存的本地保留策略。两种预览提供候选归档的逻辑字节数及管理员下载入口，支持下载时本地归档清单也提供入口，清单按名称和加密状态本地筛选，可按字节大小排序，暂时刷新失败后保留只读快照（WP-70、85） | 恢复写入、远程目标和实机验收 |
| `docker` | 显式 Unix socket 的 Engine、容器清单、脱敏详情、一次性资源统计、镜像、脱敏卷和网络概要清单、镜像磁盘占用、脱敏镜像层历史及按完整摘要查询镜像平台元数据，管理台按需读取 Engine 概要、容器脱敏详情、镜像平台、创建时间、大小及磁盘占用，并分页展示镜像、最新成功镜像清单的层历史、卷及网络，容器状态、镜像标签、卷驱动与网络驱动及内部标志筛选在浏览器内进行，已加载的镜像标签可本地展开分页，镜像可按大小或关联容器数排序，容器、镜像、卷与网络清单刷新暂时保留上一次成功结果（WP-60、84） | 容器管理、持续统计、Compose、SSH 与真实 Docker 联调 |
| `webterminal` | `fgate` 提供显式配置的脱敏连接与凭据清单，支持可选离线导出（WP-61） | 会话、SSH、SFTP 和本机终端 |
| `smb` | 托管显式配置的回环 Samba，提供脱敏设置、状态和本地用户备注写入（WP-65） | 真实 Samba、网络发现和其他在线写入 |
| `notify` | `fgate` 按 `notify.json` 启动事件投递，提供本地化渠道测试和默认备份完成及失败、DDNS 整轮失败通知、停用 Webhook 草稿、由管理员确认保存的草稿表单、按需遮蔽渠道清单和脱敏管理 API、规则与设置编辑、规则匹配预览、停用规则元数据暂存、渠道启停、名称备注、批量分组、排序、可筛选的有界历史、尝试次数排序与查询结果计数及只读运维页及待重试队列（WP-68） | 渠道端点和凭据写入、渠道格式对齐和真实服务商联调 |
| `perf` | 采样进程 CPU/RSS、站点流量和匿名后端状态，支持历史及告警。管理台可查看主机 CPU、内存使用率、配置分区使用率、网络收发速率、一分钟负载及 FerrumGate 进程 CPU 与 RSS 的 60 秒、1 小时及 24 小时历史。Linux 可采样受监督的直接子进程（WP-69） | 其他平台的托管进程采样 |
| `nettools` | `fgate` 支持对指定 UDP 解析器发起有界 DNS 查询，查询可轮询或取消，启用后系统页可按需读取 DNS 能力、任务限额与最近任务状态计数，管理员可显式提交和手动读取单次 A/AAAA 查询（WP-71） | 其他诊断工具和运行指标 |
| `cron` | 从显式配置装配调度、时区、执行日志、实际下次触发时间和受保护的任务备注写入。可按指定 IANA 时区预检最多 5 次触发，管理台可按需查看最多 20 条运行事件，HTTP 调用支持热切换显式 IP 或 DoH 解析器（WP-62） | IPv6 字面量 DoH 地址 |

实时 OpenAPI 的预压缩响应复用既有字节，无需申请转换名额。离线 API 导出默认包含核心管理路由，支持显式选择 24 个可选模块，也可一次选择当前构建及平台支持的全部可选模块。JSON 模块发现沿用同一清单。离线导出和核对复用生产路由元数据，无需完成 HTTP 封装及 gzip。导出先校验两条输出路径再逐文件发布，也可只读核对现有两个产物。平台已接入配置历史存储、管理员版本元数据分页和顶层字段变更计数、回滚 CLI（含只读候选状态、单遍历史选择及守护设置下次启动回滚登记）、管理 API、会话与 API 令牌、审计、包含 Unix 配置分区容量的诊断摘要和 ZIP，以及 `ctl`/MCP。Unix 管理面支持显式加载部署方的静态界面构建，本地 Unix tar 可选择封装这套资源，发布工作流预装 Linux 作业所需的 Rust 目标标准库及校验过的固定 Zig，按目标路径读取二进制，并将一份管理台制品接入 Unix 归档。手动验证模式保留归档和镜像构建，跳过镜像推送。管理台提供总览、Web、DDNS、端口转发、协议分流、SSL 证书、性能、Docker、File Browser、文件服务状态、计划任务、STUN 状态、组网状态、隧道状态、网络唤醒、通知历史、存储挂载、系统、配置历史、备份、审计、API 文档和管理员令牌元数据、最近使用时间、权限目录、限时只读签发及条件轮换。总览显示既有状态接口提供的进程 RSS、UTC 启动时刻及单调运行时间。系统页展示构建语言档，并按需展示安全评分、已有发布缓存、公网地址缓存可用性和日志来源，管理员可按级别筛选已读取白名单来源的日志，并在读取成功后显式流式导出，导出阻塞读取按块检查取消，暂时刷新失败时保留同一来源的标记快照，也可查询引导、已保存运行参数、字段变更生效规则及语言与待重启状态、两步验证、Passkey 和密码登录状态、只读账号、诊断摘要、配置分区容量及预览文件字节总量、配置占用和暂缓状态，并可按需运行本机自检、启停 TOTP、创建和删除只读账号、重置其密码、预检单个回环候选端口及管理访问策略。单端口预检按可信客户端地址或实际直连 TCP 对端提示内网限制风险，空监听地址复用生产默认值，显式 HTTPS 监听候选在试绑前拒绝，动态端口标记为无法验证。纯访问策略候选同步计算风险。设置保存按实际绑定地址检查 HTTP 和 HTTPS 监听冲突。批量预检可识别空队列或报告当前无法验证。成功预览后可按需下载诊断 ZIP。状态、诊断与 Prometheus 复用进程单调运行时间起点。本机双栈自检排除已知特殊用途地址。证书页、通知页、性能页和文件服务页分别按需读取续签策略、规则摘要、告警及策略、FTP、WebDAV 和 SMB 已保存策略及共享账号摘要。API 文档页提供原始 OpenAPI 下载，并可按 HTTP 方法、声明权限和令牌支持本地筛选，暂时刷新失败时保留带标记的目录快照，并查看已声明的请求范围与响应简要类型。安全上下文的管理登录页支持显式 Passkey 登录，管理员可单向恢复已停用的密码登录。直连回环管理页支持确认所展示的同一代候选，活动手动回退版本绑定启动代际。成功确认会进入审计队列，审计页可按类别和 UTC 日期查询保留记录。Unix 普通管理实例可在已生效守护设置超时后排空重启并恢复原稿，目录同步失败时可核对本次回滚状态并重试同步。启动恢复也会处理激活时间早于登记时间的独立守护设置，设置确认头在进入共享写槽前校验。已被替换或混有其他归档的守护设置会隐藏确认原点。历史正文、逐行脱敏差异、网页恢复和其余业务页面仍待交付。部署契约见 [DESIGN.md](docs/DESIGN.md)。以下为原始架构规划，当前执行顺序以上方进度表为准。

# 项目命名

## 名称：**FerrumGate**

- **英文名**：FerrumGate
- **中文名**：铁门网关
- **Cargo workspace 前缀**：`ferrumgate`
- **二进制名**：`fgate`
- **模块 crate 前缀**：`fg-`
- **命名理由**：
    - `Ferrum` 为拉丁语“铁”，呼应 Rust 的“铁锈/铁”语义；
    - `Gate` 延续 [Gately](https://github.com/wangwanjie/gately) 的网关定位；
    - 名称短、可注册、适合作为单二进制网关、构建站点与品牌名；
    - 可衍生：`FerrumGate Build`、`fgate-build`、`FerrumGate Cloud`。

## 1. 文档目的

本文档定义 FerrumGate 用 Rust 重写 [Gately](https://github.com/wangwanjie/gately)
的架构方案、实施阶段、工作分解、验收标准、测试矩阵、构建站点方案与风险控制。本文档面向架构师、Rust
工程师、DevOps、安全评审与 AI 编码代理。

## 2. 可行性结论

**结论：可实现，工程复杂度中等偏高。**

- 网络核心、TLS、ACME、认证、可观测性在 Rust 生态成熟。
- Cargo Features 可原生实现 [Gately](https://github.com/wangwanjie/gately) 的“编译期可选安装”。
- 最大技术决策点是 WAF：建议优先 `coraza-rs` FFI 保证 OWASP CRS 兼容，纯 Rust 实现作为长期探索。
- DDNS 提供商数量多但模式统一，可通过 Provider trait 分批实现。
- 构建站点逻辑可复用 Gately 思路：用户选择 → feature 白名单 → `cargo build --no-default-features --features ...` → 产物签名。

## 3. 总体架构

```text
┌─────────────────────────────────────────────────────────────┐
│                        fgate 单二进制                        │
│                                                             │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │
│  │ fg-runtime  │  │ fg-config   │  │ fg-observability    │  │
│  │ 生命周期    │  │ 配置/热加载 │  │ 日志/指标/追踪/审计 │  │
│  └──────┬──────┘  └──────┬──────┘  └──────────┬──────────┘  │
│         │                │                    │             │
│  ┌──────▼────────────────▼────────────────────▼──────────┐  │
│  │              fg-core: Module Registry / Context        │  │
│  └──────┬──────────────┬──────────────┬──────────────────┘  │
│         │              │              │                     │
│  ┌──────▼─────┐ ┌──────▼─────┐ ┌──────▼─────┐               │
│  │ fg-proxy   │ │ fg-l4      │ │ fg-acme    │               │
│  └──────┬─────┘ └──────┬─────┘ └──────┬─────┘               │
│  ┌──────▼─────┐ ┌──────▼─────┐ ┌──────▼─────┐               │
│  │ fg-ddns    │ │ fg-waf     │ │ fg-ban     │               │
│  └──────┬─────┘ └──────┬─────┘ └──────┬─────┘               │
│  ┌──────▼─────┐ ┌──────▼─────┐ ┌──────▼─────┐               │
│  │ fg-auth    │ │ fg-api     │ │ fg-webui   │               │
│  └────────────┘ └────────────┘ └────────────┘               │
└─────────────────────────────────────────────────────────────┘

外部：
  build.gately.cn 同类站点 → fg-buildctl → CI/CD → 定制产物
```

## 4. 进程模型

- 单进程 Tokio 多任务；管理面与业务面可分离监听。
- 模块生命周期：`load config → validate → init → run → shutdown`。
- 每个模块拥有独立 `CancellationToken`，支持优雅关闭。
- 关键后台任务：ACME 续期、DDNS 更新、封禁过期清理、证书清理、构建任务轮询。
- 管理 API 与业务代理使用独立限流与超时策略。

## 5. 核心抽象

### 5.1 ModuleContext

```rust
pub struct ModuleContext {
    pub config: Arc<Config>,
    pub storage: Arc<dyn Storage>,
    pub metrics: Arc<Metrics>,
    pub tracer: Arc<Tracer>,
    pub cancel: CancellationToken,
    pub feature_set: FeatureSet,
}
```

### 5.2 Registry

```rust
pub struct Registry {
    modules: Vec<Box<dyn Module>>,
}

impl Registry {
    pub fn validate_dependencies(&self) -> Result<()> { /* ... */ }
    pub async fn init_all(&self, ctx: &ModuleContext) -> Result<()> { /* ... */ }
    pub async fn shutdown_all(&self, ctx: &ModuleContext) -> Result<()> { /* ... */ }
}
```

### 5.3 Feature 元数据

`features.toml` 示例：

```toml
[[feature]]
name = "proxy"
display = "反向代理"
default = true
risk = "low"
depends = ["core"]
description = "HTTP/HTTPS 反向代理、WebSocket、gRPC"

[[feature]]
name = "waf"
display = "WAF / OWASP CRS"
default = false
risk = "high"
depends = ["proxy"]
description = "基于 Coraza 的 WAF 防护"

[[feature]]
name = "ddns"
display = "动态 DNS"
default = false
risk = "medium"
depends = ["core"]
description = "多提供商 DDNS 更新"
```

`xtask` 生成：

- `registry.generated.rs`
- `modules.json`
- `web/src/generated/features.json`
- 构建站点 feature 白名单

## 6. 功能模块实施映射

| 能力       | Rust 方案                 | 实施优先级 | 验收标准                                      |
|------------|---------------------------|-----------:|-----------------------------------------------|
| 反向代理   | axum/hyper/tower          |         P0 | HTTP/1.1、HTTP/2、WebSocket、gRPC、逐跳头正确 |
| 自动 HTTPS | instant-acme + rustls     |         P0 | 申请、续期、失败重试、状态可观测              |
| 证书管理   | 存储 + rustls resolver    |         P0 | 导入、热加载、到期告警                        |
| 管理 API   | axum                      |         P0 | 认证、审计、限流                              |
| Web UI     | React/Vue + include_dir   |         P0 | 模块选择、配置、证书、日志                    |
| 认证       | 本地 + OIDC/TOTP/Passkeys |      P0/P1 | 登录、MFA、会话安全                           |
| DDNS       | Provider trait            |         P1 | 首批 5 家，后续扩展                           |
| L4/SNI     | tokio + SNI 解析          |         P1 | TCP/UDP 分流、ALPN                            |
| NAT 穿透   | 隧道库思路                |         P2 | 反向连接、断线重连                            |
| WAF        | coraza-rs FFI             |         P1 | OWASP CRS 核心规则通过                        |
| Fail2ban   | nftables/iptables/ipset   |         P1 | 自动封禁、白名单、过期                        |
| 构建站点   | axum + CI API             |         P1 | feature 白名单、任务隔离、产物签名            |
| 可观测性   | tracing/metrics/otlp      |         P0 | 日志、指标、追踪、审计                        |

## 7. 分阶段执行计划

### M0：对齐与骨架（1-2 周）

- 对齐 Gately 与 `build.gately.cn` 功能清单。
- 建立 workspace、`features.toml`、`xtask`、CI 骨架。
- 实现 `fg-core` Module trait、Registry、Config 基础。
- 输出 `modules.json` 与前端 feature 清单。
- 验收：默认构建、最小构建、全 feature 构建均可编译。

### M1：核心网关 MVP（3-4 周）

- 反向代理、TLS、证书存储、管理 API、基础 Web UI。
- 本地认证 + 审计日志 + Prometheus 指标。
- 配置热加载与校验。
- 验收：可代理真实 HTTP/HTTPS 服务；证书可导入；API 有认证与审计。

### M2：自动化与安全（3-4 周）

- ACME 自动证书申请与续期。
- Fail2ban 式封禁；nftables/iptables/ipset 后端。
- 认证扩展：OIDC、TOTP、Passkeys 子 feature。
- 验收：ACME 测试环境通过；封禁规则可观测；MFA 登录通过安全测试。

### M3：可选模块扩展（4-6 周）

- DDNS Provider trait 与首批提供商。
- L4/SNI 路由。
- NAT 穿透原型。
- WAF `coraza-rs` 适配与规则加载。
- 验收：DDNS 更新成功；SNI 分流正确；WAF 核心 CRS 规则通过。

### M4：构建站点与发布（3-4 周）

- `fg-buildctl`：创建构建任务、feature 白名单、队列、状态查询。
- CI/CD：多 feature 矩阵、产物签名、SBOM、Docker/安装包。
- 迁移工具：Gately 配置迁移。
- 验收：用户选择 feature 后生成定制二进制；产物可验证签名；迁移报告完整。

### M5：加固与 GA（2-3 周）

- 安全评审、模糊测试、性能压测、故障注入。
- 文档、升级策略、回滚策略。
- 验收：安全评审通过；性能达标；回滚演练成功。

## 8. 工作分解与责任

| 工作流     | 主要 crate            | 负责角色   | 关键交付                         |
|------------|-----------------------|------------|----------------------------------|
| 核心运行时 | fg-core, fg-runtime   | 架构/后端  | Module trait、Registry、生命周期 |
| 配置       | fg-config             | 后端       | Schema、热加载、迁移             |
| 代理       | fg-proxy              | 网络工程师 | HTTP/WS/gRPC 代理                |
| TLS/ACME   | fg-acme, fg-certs     | 安全/网络  | 证书申请、续期、存储             |
| DDNS       | fg-ddns               | 后端       | Provider trait + 提供商          |
| 安全       | fg-waf, fg-ban        | 安全工程师 | WAF 适配、封禁                   |
| 认证       | fg-auth               | 安全/后端  | OIDC/TOTP/Passkeys               |
| API/UI     | fg-api, fg-webui, web | 全栈       | 管理面                           |
| 构建站点   | fg-buildctl           | DevOps     | 构建任务与产物                   |
| 测试/CI    | tests, xtask          | QA/DevOps  | 矩阵、SBOM、签名                 |

## 9. 构建站点设计

### 9.1 用户流程

1. 用户访问构建站点，前端读取 `features.json`。
2. 选择模块，前端提交 `POST /api/v1/builds`：
   ```json
   {
     "version": "0.1.0",
     "target": "x86_64-unknown-linux-musl",
     "features": ["core", "proxy", "acme", "ddns"],
     "artifact": ["binary", "docker"]
   }
   ```
3. 后端校验 feature 白名单与依赖闭包。
4. 生成构建任务，调用 CI API，使用固定模板：
   ```bash
   cargo build --release --locked \
     --no-default-features \
     --features "core,proxy,acme,ddns"
   ```
5. 产物：二进制、校验和、SBOM、签名、构建元数据。
6. 用户下载；任务状态可查询。

### 9.2 安全控制

- Feature 白名单，禁止任意 Cargo 参数。
- 目标三元组白名单。
- 队列隔离与速率限制。
- 构建日志脱敏。
- 产物签名与校验和。
- 构建环境可复现：固定 Rust 版本、`Cargo.lock`、容器镜像摘要。

## 10. 测试矩阵

| 构建   | Features                | 目的               |
|--------|-------------------------|--------------------|
| 最小   | `core`                  | 验证核心可独立运行 |
| 默认   | 默认 feature            | 生产默认路径       |
| 代理   | `core,proxy,acme,certs` | 核心网关           |
| 安全   | `core,proxy,waf,ban`    | WAF/封禁           |
| 自动化 | `core,proxy,acme,ddns`  | ACME+DDNS          |
| 全功能 | 所有稳定 feature        | 集成与体积基线     |
| 无默认 | `--no-default-features` | 构建系统健壮性     |

测试类型：

- 单元测试、集成测试、端到端测试；
- 配置迁移测试；
- 证书状态机测试；
- WAF 规则兼容测试；
- 封禁后端测试（nftables/iptables/ipset）；
- 构建站点 API 安全测试；
- 性能压测与故障注入。

## 11. 可观测性与运维

- 日志：`tracing` JSON/文本可切换，请求 ID 贯穿。
- 指标：请求量、延迟、错误率、证书到期、DDNS 更新、封禁计数、构建任务。
- 追踪：可选 OTLP。
- 审计：登录、配置变更、证书操作、封禁、构建任务。
- 健康检查：`/healthz`、`/readyz`。
- 升级：单二进制替换 + 配置版本迁移；支持回滚上一版本。

## 12. 安全与合规

- `cargo deny` 许可证与漏洞检查。
- `cargo audit` 与依赖更新策略。
- SBOM：CycloneDX。
- 产物签名：cosign/minisign。
- 管理面默认认证与 CSRF/Origin 校验。
- WAF 规则加载需签名与版本校验。
- 外部命令调用禁止 shell 拼接。
- 最小权限运行；systemd 加固；容器只读根文件系统可选。

## 13. 迁移与兼容

- `fgate migrate gately --config ./gately.toml --out ./ferrumgate.toml`
- 映射表：
    - Gately 反向代理 → `proxy`
    - Gately 自动 HTTPS → `acme,certs`
    - Gately DDNS → `ddns`
    - Gately WAF → `waf`
    - Gately Fail2ban → `ban`
    - Gately 认证 → `auth` 及子 feature
- 输出不兼容项报告与建议。
- 第一阶段保证核心路径迁移；冷门模块标记为后续。

## 14. 风险与回滚

| 风险                 | 概率 | 影响 | 缓解                   | 回滚               |
|----------------------|-----:|-----:|------------------------|--------------------|
| WAF FFI 稳定性       |   中 |   高 | 隔离进程/超时/失败策略 | 关闭 `waf` feature |
| Feature 组合编译失败 |   中 |   高 | CI 矩阵 + 生成注册表   | 固定默认 feature   |
| 构建站点滥用         |   中 |   高 | 白名单/限流/隔离       | 暂停构建任务       |
| DDNS 提供商差异      |   高 |   中 | Provider trait + 分批  | 禁用单 provider    |
| 证书续期失败         |   中 |   高 | 重试/告警/手动导入     | 回退证书           |
| 性能不达标           |   低 |   中 | 压测/池化/零拷贝       | 调整默认配置       |

## 15. 交付物清单

- `ferrumgate` 源码 workspace；
- `features.toml` 与生成产物；
- `fgate` 单二进制；
- Web UI 静态资源；
- Docker 镜像、deb/rpm、校验和、SBOM、签名；
- Gately 迁移工具；
- 构建站点后端与 API 文档；
- 安全评审报告、性能报告、测试报告；
- 运维手册与升级/回滚手册。

## 16. 最终验收标准

1. 默认构建可生产运行反向代理 + 自动 HTTPS + 管理面。
2. 最小构建仅 `core` 可启动并暴露健康检查。
3. 用户可在构建站点选择 feature 并生成定制二进制。
4. DDNS、WAF、封禁、L4、NAT 至少各有一个可演示路径。
5. Gately 核心配置迁移成功率达到约定阈值（建议 ≥90% 核心字段）。
6. 安全评审无阻断项；供应链检查通过。
7. 性能基线：默认构建空闲内存、P99 代理延迟、证书续期成功率达标。
8. 所有 feature 组合在 CI 矩阵中可编译；关键组合有集成测试。
