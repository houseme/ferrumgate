# FerrumGate

FerrumGate 是 Rust 编写的自托管网关，按模块参考 Gately 的公开行为。当前提供 HTTP/1.1 反向代理、Host 和路径路由、手动 TLS、HTTPS 上游验证、Unix 配置热加载、WebSocket（`ws` / `wss`）、HTTP/2、原生 gRPC 代理和加权后端池。参考 [Gately 源码仓库](https://github.com/wangwanjie/gately)和 [Gately Web 服务文档](https://gately.cn/en/docs/modules/web)。

## 启动

```bash
cargo build --release --locked -p ferrumgate
./target/release/fgate run -c ./data
```

默认在回环地址 `127.0.0.1:16680` 提供管理 API。首次启动时若未预设管理员密码，进程会生成密码并打印到终端。配置目录可通过 `-c` 或 `FERRUMGATE_CONFIG_DIR` 指定。`fgate check --dir ./data` 校验目录中的数据面配置。

Unix 管理实例可用 `--admin-ui-dir <构建目录>` 加载部署方提供的静态界面产物。资源在启动时校验并加载到内存。[资源约束](docs/EXECUTION.md#wp-80-显式挂载管理界面资源)

要运行代理样例，可先用 `fgate migrate --config ferrumgate.example.toml --dir ./demo-data` 转换配置，再用 `fgate run -c ./demo-data` 启动。样例将 `app.test:8080` 转发至 `127.0.0.1:9000`。[执行手册](docs/EXECUTION.md)

目录模式支持显式 TCP 地址族监听、额外 HTTP 端口、代理站点按路径分流、静态文件流式 gzip、可选的小型代理响应 gzip、Nginx 和 Nginx Proxy Manager 配置导入，以及证书上传和轮换。站点支持批量分组、Prometheus 指标、可选响应日志和目录反代上传读空闲期限。通知设置、规则及渠道启停可在线管理，计划任务按全局时区调度并输出执行结果日志。Linux 和 macOS 可用 `fgate service install --dry-run` 预览服务配置。[配置与模块状态](docs/GATELY_PARITY_PLAN_ZH.md#17-进度跟踪表)

## 离线恢复配置备份

Linux 和 macOS 的 `mod-backup` 构建可把本地备份恢复到新的私有配置目录。选择由当前操作员控制的父目录，确保组及其他用户没有写权限。

使用 `fgate restore-backup --archive ./saved.zip --inspect` 核对归档条目和原始文件的 SHA-256。加密归档还需要 `--password-file`。恢复时可附加 `--expected-sha256 <archiveSha256>`，使恢复以本次检查的归档字节为条件。

```bash
fgate restore-backup --archive ./saved.zip --dir ./recovered --restore-credentials
```

加密备份使用 `--password-file <权限为 0600 的文件>`。命令校验归档、管理账号、令牌和网关配置，然后一次发布新目录。`--restore-credentials` 明确接受归档中的凭据和令牌，恢复副本会轮换管理会话签名密钥。目标路径须为空缺。备份仅包含顶层 JSON，运行前需按部署要求准备配置引用的证书、程序及其他文件。

## WebSocket

在需要升级的 `[[routes]]` 内设置 `websocket = true`。TLS 入口使用 `wss://`。子协议、连接寿命和重连行为见 [WebSocket 配置](docs/EXECUTION.md#4-启用-websocket)。

## HTTP/2 和 gRPC

TLS 监听器通过 ALPN 提供 HTTP/2 和 HTTP/1.1。明文 HTTP/2 后端的路由使用 `upstream_h2c = true`，HTTPS 后端通过 ALPN 协商。原生 gRPC 使用两端 HTTP/2，可转发双向数据及 `grpc-status` 等 trailers。[配置与实战验证](docs/EXECUTION.md#5-启用-http2-和-grpc)

## 多后端

同一路由可以配置多条 `[[routes.backends]]`，以 `weight` 分配主后端流量，以 `backup = true` 声明备用后端。连接连续三次失败后暂停选择该后端 30 秒。[配置示例和故障演练](docs/EXECUTION.md#6-配置多后端和备用切换)

## 工作区

根包 `ferrumgate` 生成 `fgate`，`crates/fg-gateway` 负责数据面。每个功能模块单独提交，同时更新本页的能力说明和相应验证记录。[架构设计](docs/DESIGN.md) · [贡献规范](AGENT.md) · [实施任务 v3](docs/IMPLEMENTATION_TASKS_V3_ZH.md)

`fg-config` 负责原子读写模块 JSON，`fg-core` 登记受保护目录。已有 TOML 部署可继续使用 `fgate check/serve --config <TOML>`，也可用 `fgate migrate` 转换到配置目录。[配置目录设计](docs/DESIGN.md#10-配置目录存储wp-00)

`fgate serve` 按模块运行 Web、证书和 TCP/UDP 转发。TOML 顶层 `disabled_modules` 可在启动时关闭已编译模块。模块间依赖由 `fgate check` 校验。[模块框架](docs/DESIGN.md#11-模块框架与注册表wp-01)

为 `fgate serve --config <TOML>` 加上 `--log-dir <绝对路径>` 可启用运行日志落盘，保存当前和上一份日志，并在重启后恢复近期记录。[运行日志验证](docs/EXECUTION.md#wp-09-运行日志基础链路)

运行中的 `GET /api/openapi.json` 提供该实例已注册的管理路由。`fgate api-docs <目录>` 默认离线导出核心管理接口。可重复传入 `--module` 选择已编译且平台支持的可选模块，包括 `backup`、`cloudflared`、`cron`、`ddns`、`docker`、`easytier`、`filebrowser`、`frp`、`ftp`、`guard`、`knock`、`netbird`、`nettools`、`notify`、`perf`、`protoroute`、`smb`、`storage`、`stun`、`tailscale`、`waf`、`webdav`、`webterminal` 和 `wol`。WAF 导出只读清单，Web 终端另提供管理员会话专用的 SSH 主机密钥和 SFTP 就绪检查。备份依赖存储模块，Docker 仅支持 Unix。使用 `--all-modules` 可一次选择全部可用的可选模块，该选项与 `--module` 互斥。`fgate api-docs --list-modules` 用同一批 24 个选项输出 ID 和构建可用性 JSON，单独运行，省略输出目录。使用 `fgate api-docs <目录> --check` 可按相同模块选择只读核对现有两个产物。[可选模块导出](docs/EXECUTION.md#wp-11-可选模块离线-api-目录)

在根目录运行 `cargo test --workspace --locked`，可执行 Rust 单元测试和真实回环端到端测试。

为代理路由添加 `[routes.health]` 可开启 HTTP 或 TCP 主动检查，探测按连续失败和成功次数摘除或恢复后端。[健康检查配置](docs/EXECUTION.md#主动健康检查)

本地站点响应支持 HTTP 重定向和带状态码、内容类型的固定文本。[配置示例](docs/EXECUTION.md#本地响应路由)

目录站点可主动断开连接或重置 HTTP/2 流。管理 API 支持受限的停用证书批量删除和 Docker 镜像元数据查询。显式启用的 STUN 与 DDNS 支持映射联动，登录防护可选择持久化封禁状态。各功能范围和待验收项见 [79 个工作包状态](docs/GATELY_PARITY_PLAN_ZH.md#17-进度跟踪表)。

目录模式支持最低 TLS 版本、文件证书更新、显式 frpc 托管和转发封禁。Unix 回环管理台可回退符合条件的已生效守护设置。时钟自检可选择固定参考地址，Cron HTTP 可按当前设置使用自定义 DNS。 [配置与验收](docs/EXECUTION.md#2026-12-02-平台回退与运行接线)

管理台支持 Passkey 和可写本地挂载根条目改名。目录 TLS 监听可配置同端口明文服务或跳转，Cron HTTP 可使用显式 DoH，标签发布可选择对安装包清单签名。 [配置与验收](docs/EXECUTION.md#2026-12-02-同端口传输与运行验证)

静态站点支持目录索引、Clean URLs、自定义 404、HEAD 和单区间 Range，目录访问受配置根限制。[静态站点配置](docs/EXECUTION.md#静态站点)

域名路由支持精确域名、单星通配规则和 `*` 兜底。TLS 优先选精确 SNI 证书，同时支持明确配置的 `*.suffix` 证书。[域名配置](docs/EXECUTION.md#通配域名与证书)

TCP 端口转发通过 `[[tcp_forward]]` 配置，可独立运行或与 Web 监听并存，支持多个目标、连接失败时的顺序切换、首次数据超时及双向半关闭。[端口转发配置](docs/EXECUTION.md#tcp-端口转发) · [Gately 功能对齐状态](ARCHITECTURE_EXECUTION.md#当前对齐状态)

可为 TCP/UDP 转发启用独立的回环 Prometheus 监听，采集连接、流量和来源规则拒绝计数。[转发流量指标](docs/EXECUTION.md#转发流量指标)

UDP 可用 `[[udp_forward]]` 按客户端维护独立会话，支持多目标轮询、会话建立时切换和空闲回收。TCP 和 UDP 规则均支持端口列表和范围。[UDP 配置](docs/EXECUTION.md#udp-端口转发) · [多端口映射](docs/EXECUTION.md#tcp-与-udp-多端口映射)

自动 HTTPS 支持 ACME HTTP-01、自主续期和在线换证。配置 `[acme]` 后，默认连接 Let's Encrypt staging；生产 CA 可显式指定。[ACME 配置与验证](docs/EXECUTION.md#acme-http-01-与自动续期)

ACME DNS-01 支持 Cloudflare 托管区自动发现、CNAME 委托、通配证书、TXT 传播检查和重启后的记录清理。[DNS-01 配置](docs/EXECUTION.md#acme-dns-01-cloudflare)

可通过 `acme.profile` 选择 CA 支持的证书档位，例如 `shortlived`。调整档位后重启会触发重新签发。[证书档位](docs/EXECUTION.md#acme-http-01-与自动续期)

可为 IPv4 或 IPv6 地址手动配置证书，也可通过 ACME HTTP-01 shortlived 档位自动签发。无 SNI 客户端按连接本地地址选择证书，并支持 NAT 场景下的有效期兜底。[配置 IP 证书](docs/EXECUTION.md#手动配置-ip-证书)

TCP 端口转发支持向后端发送 PROXY v1/v2，以传递网关看到的连接地址。[TCP 转发配置](docs/EXECUTION.md#tcp-端口转发)

ACME 可将签发和续期后的证书链与私钥自动部署到 Unix 本地目录。[本地证书部署](docs/EXECUTION.md#acme-本地证书部署)

TCP 和 UDP 转发可使用来源 IP／CIDR 允许与拒绝规则，来源规则支持热重载。[来源访问控制](docs/EXECUTION.md#tcp-与-udp-的来源规则)

TCP 可设置每源并发配额，IPv4 按地址、IPv6 按 /64 计数。[配额配置](docs/EXECUTION.md#tcp-与-udp-的来源规则)
