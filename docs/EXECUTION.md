# FerrumGate 实战与实施路线

架构与配置契约见 [DESIGN.md](DESIGN.md)，贡献门禁见 [AGENT.md](AGENT.md)。以下先走通核心代理，再逐阶段增加服务能力。

## 1. 本地启动

目录模式通过 `fgate run -c ./data` 启动，可先运行 `fgate check --dir ./data` 校验数据面配置。空目录会初始化管理凭据并启动回环管理 API。以下 TOML 演练仍适用于原有部署。迁移到目录模式可先运行 `fgate migrate --config ferrumgate.example.toml --dir ./demo-data`，再运行 `fgate run -c ./demo-data`。

在仓库根目录执行。需要 Rust stable、Cargo 和 curl。样例用业务端口 8080、后端端口 9000。端口冲突时同时修改后端端口和配置，先运行校验。

终端一启动 Rust 编写的演练后端。

```bash
cargo run --locked -p ferrumgate --example demo_origin
```

终端二验证配置并运行代理。

```bash
cargo build --locked --release -p ferrumgate
./target/release/fgate check --config ferrumgate.example.toml
./target/release/fgate serve --config ferrumgate.example.toml
```

终端三确认成功和默认拒绝。

```bash
curl --noproxy '*' -fsS --resolve app.test:8080:127.0.0.1 http://app.test:8080/
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' -H 'Host: unknown.test' http://127.0.0.1:8080/
```

预期首条返回 `hello from upstream`，第二条显示 404。停止代理用 Ctrl-C。用 Ctrl-C 停止测试后端。生产环境使用独立服务账户、文件权限、日志收集和经过验证的 TLS。定位上游连接或响应故障时，可通过 `fgate serve --log-level debug --config …` 提高日志级别。

## 2. 重载与恢复

Unix 环境可验证热加载。准备独立运行配置，启动时传入该文件。选取进程 PID 并正常记录。准备新的完整 TOML 后，按下列顺序替换。候选文件和运行配置必须在同一目录。演练使用文件副本。

```bash
./target/release/fgate check --config ./candidate.toml
cp ./live.toml ./last-good.toml
mv ./candidate.toml ./live.toml
kill -HUP "$fgate_pid"
```

用实际 Host 再请求一次并确认日志中已应用。若候选运行效果异常，校验 `last-good.toml`，复制到同目录临时文件，原子替换运行文件，再发 SIGHUP 并复验。格式错误、未知字段或重载时修改运行参数会拒绝候选。进程重启会重新读当前文件，因此在重启前恢复有效文件。变更 `listen` 和资源预算时，验证候选并由进程管理器实施排空与重启。

| 现象 | 先查 | 处理 |
|---|---|---|
| 启动失败 | 退出码和配置校验或 bind 日志 | 核对地址、端口、文件与 schema |
| 400 / 404 | 请求目标、Host、路径前缀 | 用 `curl --resolve` 和已配置域名验证 |
| 502 | 网关到上游的连接、HTTP 响应和协议 | 从同一网络环境直连固定上游 |
| 504 | 上游响应头预算、上传耗时 | 分开测连接与响应头时间，检查后端饱和 |
| 长连接中断 | 连接寿命、退出预算、上游关闭 | 核对配置的硬期限和应用容错 |
| SIGHUP 未生效 | reload 日志、有效文件与运行参数 | 恢复已验证配置后再请求 |

## 3. 启用 TLS 与轮换

网关使用 `aws-lc-rs` 为 rustls 提供 TLS 1.2 和 TLS 1.3 的密码学实现。

将签发好的 PEM 证书链与对应私钥保存到配置文件旁的 `tls` 目录。下面的本地演练可生成短期自签名证书。保持私钥仅运行账户可读。

```bash
tls_demo=$(mktemp -d)
umask 077
mkdir "$tls_demo/tls"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
  -subj /CN=app.test -addext 'subjectAltName=DNS:app.test' \
  -keyout "$tls_demo/tls/app.key" -out "$tls_demo/tls/app.pem"
```

将以下内容写入 `$tls_demo/live.toml`，继续使用第 1 节的 HTTP 后端。把上游 URL 换成 `https://...` 即可启用出站 TLS 验证。使用私有 CA 时在 `[server]` 前配置 `upstream_ca_file = "tls/upstream-ca.pem"`。

```toml
schema_version = 1

[server]
listen = "127.0.0.1:8443"
tls = true

[[routes]]
host = "app.test"
upstream = "http://127.0.0.1:9000"

[[certificates]]
host = "app.test"
cert_file = "tls/app.pem"
key_file = "tls/app.key"
```

```bash
./target/release/fgate check --config "$tls_demo/live.toml"
./target/release/fgate serve --config "$tls_demo/live.toml"
```

从另一终端把命令中的 `/path/to/tls-demo` 替换成创建的目录并验证。

```bash
curl --noproxy '*' --fail --cacert /path/to/tls-demo/tls/app.pem \
  --resolve app.test:8443:127.0.0.1 https://app.test:8443/
```

轮换时写入新的证书和私钥文件，以不同文件名作为一组。在候选 TOML 改引用，执行 `fgate check`，随后按第 2 节替换和重载。复验新连接看到的证书、SAN 和到期时间，旧连接保留已协商状态。保留旧版本文件直到回滚窗口结束。TLS PEM 配置需要可读文件和兼容密钥，部署前在实际 TLS 客户端核验证书链。

### 手动配置 IP 证书

路由和证书的 `host` 可填写 IPv4 或 IPv6 地址。证书的 SAN 必须包含所配置的 IP。配置中 IPv6 可以写成 `2001:db8::1`，浏览器 URL 中使用方括号。

```toml
[[routes]]
host = "192.0.2.10"
upstream = "http://127.0.0.1:9000"

[[certificates]]
host = "192.0.2.10"
cert_file = "tls/ip-fullchain.pem"
key_file = "tls/ip-key.pem"
```

没有 SNI 时优先选连接本地地址对应的有效证书。若监听在 NAT 后且本地地址与证书地址不同，选择有效期结束最晚的 IP 证书。同一连接上的 HTTP authority 必须属于已选证书配置的 IP。 [Gately IP 证书](https://gately.cn/en/docs/modules/ssl#short-lived-and-ip-address-certificates)

### ACME HTTP-01 与自动续期

先创建私有状态目录，再启用专用的 HTTP-01 明文端口。域名的 DNS 应解析到网关，CA 需要能通过公网 TCP 80 到达该端口。通过端口映射部署时，`challenge_listen` 使用对应的本地端口。 HTTP-01 支持精确 DNS 名和带 shortlived 档位的 IP 地址。通配 DNS 名使用 DNS-01。 [Gately 证书文档](https://gately.cn/en/docs/modules/ssl#http-01-validation)

```bash
mkdir -m 700 ./acme-state
```

```toml
schema_version = 1

[acme]
domains = ["app.example.com"]
email = "ops@example.com"
accept_terms = true
state_dir = "acme-state"
challenge_listen = "0.0.0.0:80"

[server]
listen = "0.0.0.0:443"
tls = true

[[routes]]
host = "app.example.com"
upstream = "http://127.0.0.1:9000"
```

默认使用 Let’s Encrypt staging。生产用途可在确认外部网络与部署条件后设置 `directory = "https://acme-v02.api.letsencrypt.org/directory"`，为不同 CA 使用独立状态目录。自有测试 CA 通过 `ca_file` 指定 CA 服务端根证书。这一信任配置只用于 ACME 客户端。

通过 `fgate check` 后启动。看到 `ACME certificate installed` 后，用实际客户端检查域名、链和到期时间。配置代内的在线证书在文件持久化成功后切换。连接已建立时继续使用原会话。重启读取 `identity.pem` 和持久化账户。修改 ACME 设置需重启。

标准档位默认提前 720 小时，shortlived 默认提前 24 小时。实际提前量取配置值与证书寿命三分之一中的较短者。失败后指数退避，初次间隔 30 秒，最长 1 小时。保留已有证书直到新身份验证并持久化。状态目录有进程锁，避免两个实例同时管理。

CA 要求外部账户绑定时，在 `[acme]` 后添加：

```toml
[acme.eab]
key_id = "your-ca-issued-key-id"
hmac_key_file = "secrets/eab.key"
```

文件包含 CA 提供的 base64url 编码 HMAC 密钥。Unix 上仅运行账户可读，例如 0600。EAB 只在创建账户时使用，账户状态文件保存注册后的凭据。首次注册成功后，可在后续启动配置移除 EAB 表，并沿用原状态目录。

可在 `[acme]` 下设置 `profile = "shortlived"`，前提是 CA 支持该证书档位。更改或移除档位并重启后，已持有证书将被重新签发。具体有效期由 CA 决定。 [Gately 证书档位](https://gately.cn/en/docs/modules/ssl#short-lived-and-ip-address-certificates)

本机测试使用 Pebble 和 pebble-challtestsrv。确保两者在 PATH 上，或通过 `FGATE_PEBBLE`、`FGATE_PEBBLE_DNS` 指定二进制路径。

```bash
cargo test --locked -p ferrumgate --test gateway pebble_ -- --ignored --test-threads=1
```

### ACME 签发 IP 证书

在 `[acme]` 的 `domains` 中加入 IP 地址，设置 `profile = "shortlived"` 并使用 HTTP-01。DNS 名和 IP 可以放在同一订单。 `[[routes]]` 的 `host` 填写相应 IP。IPv6 证书标识和配置可写裸 IPv6，HTTP Host 和访问 URL 使用方括号。

```toml
[acme]
domains = ["192.0.2.10", "app.example.com"]
profile = "shortlived"
email = "ops@example.com"
accept_terms = true
state_dir = "acme-state"
challenge_listen = "0.0.0.0:80"
```

示例地址用于演示。使用公开 CA 时，配置其可验证的公网 IP 和对应的 TCP 80 路径。自有 CA 可验证其能够访问的内网地址，需要支持 IP 标识与 shortlived 档位。签发后无 SNI 按本地地址或有效期选择，HTTP authority 与已选证书的配置地址一致。 [RFC 8738](https://www.rfc-editor.org/rfc/rfc8738) · [Gately IP 证书](https://gately.cn/en/docs/modules/ssl#short-lived-and-ip-address-certificates)

### ACME 本地证书部署

Unix 环境可创建独立部署目录，并向 `[acme]` 配置加入一个或多个目标。目录需要由运行账户管理，部署目录不能包含 ACME 状态目录，也不能由组或其他用户写入。

```toml
[[acme.deploy]]
directory = "/var/lib/ferrumgate-deployed/app"
fullchain_name = "fullchain.pem"
key_name = "privkey.pem"
```

文件位于 `directory/current/`。每次发布先写完整的证书代，校验并同步后再原子更新 `current` 链接。需要读取证书和私钥两份文件时，先解析一次 `current`，再从同一代目录读取。私钥权限为 0600。网关保留上一代，同时修复缺失或改动的文件。

部署工作在签发、续期、进程重启时触发，并按小时检查文件是否需要修复。通过 `ACME certificate deployed` 确认发布完成。目录中的 `current` 与 `.fgate-acme` 保留给网关，已有无关路径保持原样。部署失败会记录日志并重试，业务 TLS 继续由内部证书存储提供。 [Gately 本地部署](https://gately.cn/en/docs/modules/ssl#auto-deploy)

### ACME DNS-01 Cloudflare

使用 Cloudflare 该托管区的 DNS 编辑 API Token，保存到运行账户可读的私有文件，例如 Unix 0600。为 `acme.domains` 配置精确域名或 `*.example.com`，提供以下表。 `zone_id` 是 Cloudflare 托管区的 ID，`resolver` 指定能读取该公开托管区的 DNS 解析器。

```toml
[acme.dns01]
zone = "example.com"
zone_id = "0123456789abcdef0123456789abcdef"
token_file = "secrets/cloudflare.token"
resolver = "1.1.1.1:53"
propagation_timeout_secs = 120
```

删除 HTTP-01 专用的 `challenge_listen` 设置。签发验证通过 TXT 记录进行。可同时省略 `zone` 与 `zone_id`，网关会按挑战最终落点查询 SOA，再用 Cloudflare API 找到唯一匹配的活动区域。自动模式需要该区域的 Zone Read 和 DNS 编辑权限。能够确认权威区域时才写入 TXT。生产请求默认发送至 Cloudflare HTTPS API。本地测试可通过 `api_base` 和 `api_ca_file` 使用自有 HTTPS 测试端点。

默认跟随 `_acme-challenge` 的 CNAME 委托。跨区委托使用自动发现，或显式配置 TXT 最终落点所在的 Cloudflare 区域。设置 `follow_cname = false` 后改为在原始名称写入。DNS 查询失败或 CNAME 链有循环时，签发在写入 TXT 前停止。传播检查从原始挑战名称查询，清理以记录首次写入时的名称和 ID 为准。 [Gately DNS-01 验证](https://gately.cn/en/docs/modules/ssl#dns-01-validation)

等待日志 `ACME certificate installed` 后核对预期域名的 HTTPS 证书。在发生 `ACME DNS cleanup will retry` 时，保留原托管区、令牌和 `dns-cleanup.json`，让网关重试清理。每条记录的区域与 ID 随清理状态保存。从旧显式配置切换到自动发现前，需要先清完旧格式的待删除记录。授权和记录审计仍可在提供商端确认。

## 4. 启用 WebSocket

为上游 WebSocket 接口添加更长的路径匹配。保留第 1 节的根路由以代理普通请求。两个路由都可使用 HTTP 或 HTTPS 上游。

```toml
[[routes]]
host = "app.test"
path_prefix = "/ws"
upstream = "http://127.0.0.1:9001"
websocket = true
```

在替换配置前运行 `fgate check`，再按第 2 节重载。用真实 WebSocket 客户端连接 `ws://app.test:8080/ws`，设置 DNS 或主机映射使其指向网关。TLS 监听器使用 `wss://`。浏览器客户端的来源授权由上游处理。连接默认仍受 300 秒寿命限制，预期长期保持连接的部署应按业务调整 `connection_lifetime_ms`，并验证客户端重连。

可运行 `cargo test --locked -p ferrumgate --test gateway websocket::validates_upgrades_and_relays_text_binary_ping_and_close` 使用测试自带的独立上游及客户端，核验子协议、文本、二进制、Ping/Pong 和 Close，避免依赖另外安装 WebSocket 测试工具。

## 5. 启用 HTTP/2 和 gRPC

先按第 3 节配置入口 TLS，再为明文 HTTP/2 后端设置路由。将 `9001` 换成上游 gRPC 服务的端口。HTTPS 后端直接使用 `https://`，使用私有 CA 时按第 3 节配置 `upstream_ca_file`。

```toml
[[routes]]
host = "app.test"
path_prefix = "/echo.Service"
upstream = "http://127.0.0.1:9001"
upstream_h2c = true
```

路径匹配采用段边界。请将 `/echo.Service` 替换成实际全限定服务名。上游需接受直接 HTTP/2 连接。对同时支持 HTTP/1.1 WebSocket 和 h2c 的后端，可以再设置 `websocket = true`。入口需要验证 TLS 域名及证书。gRPC 客户端使用 `app.test:8443` 和对应根证书，并用已知方法验证响应数据与最终 gRPC 状态。502 时先核对上游是否实际支持 h2c 或协商到 `h2`。[Gately Web 服务文档](https://gately.cn/en/docs/modules/web)

独立协议回归使用 Rust 在本机生成证书，启动 TLS 和 h2c 测试后端。

```bash
cargo test --locked -p ferrumgate --test gateway http2::
```

## 6. 配置多后端和备用切换

为同一条路由定义主后端和备用后端。以下例子将两个主后端的健康流量约按 3:1 分配。三个 origin 均可用时，备用后端保持待命。使用 gRPC 的池应为每个后端准备可用的 HTTP/2。

```toml
[[routes]]
host = "app.test"

[[routes.backends]]
upstream = "http://127.0.0.1:9001"
weight = 3

[[routes.backends]]
upstream = "http://127.0.0.1:9002"

[[routes.backends]]
upstream = "http://127.0.0.1:9003"
backup = true
```

先通过 `fgate check`，再按第 2 节重载。用后端标识验证分流比例。停止两个主后端，观察连续连接失败导致的 502，以及随后转到备用。启动主后端，等待冷却期结束再发请求，验证权重分流恢复。故障注入使用本机回环环境。

```bash
cargo test --locked -p ferrumgate --test gateway backends::selects_weighted_backends_and_switches_after_connect_failures
```

### 主动健康检查

在该路由下添加以下表，默认关闭。HTTP 检查默认访问 `/`，TCP 模式省略 `path`。

```toml
[routes.health]
mode = "http"
path = "/ready"
interval_secs = 10
timeout_secs = 3
fails = 3
passes = 2
```

`interval_secs` 允许 1–3600，`timeout_secs` 允许 1–60，`fails` 和 `passes` 允许 1–20。观察日志中 `upstream unavailable` 和 `upstream recovered`。使用真实探测路径返回 503 后再恢复 200，验证备用切换和恢复次数。

### 本地响应路由

为选定的 Host 和路径直接生成重定向或固定文本。响应路由与后端、健康检查及 WebSocket 配置互斥。

```toml
[[routes]]
host = "app.test"
path_prefix = "/move"
[routes.response]
type = "redirect"
target = "https://{host}:8443"
status = 308
keep_path = true

[[routes]]
host = "app.test"
path_prefix = "/maintenance"
[routes.response]
type = "text"
status = 503
body = "服务维护中"
content_type = "text/plain; charset=utf-8"
```

重定向支持 301、302、307 和 308，默认 302。目标须为绝对 HTTP(S) URL。目标 authority 中的 `{host}` 使用已匹配的主机名。保留原路径时，原始路径追加到目标路径。目标查询参数优先，未设置时保留请求查询。固定文本默认 200，接受 200–599，HEAD 只返回头部。 [Gately 站点类型](https://gately.cn/en/docs/modules/web#site-types)

### 静态站点

```toml
[[routes]]
host = "app.test"
path_prefix = "/assets"
[routes.response]
type = "static"
root = "/srv/ferrumgate-site"
clean_urls = true
not_found = "404.html"
```

`root` 使用独立的绝对目录，与配置目录分开，目录中不能包含配置引用的 TLS 文件。该路由会移除匹配的路径前缀。目录以 `index.html` 为入口，Clean URLs 同时尝试 `name.html`，目录内容不列出。缺少文件时返回 404，可用 `not_found` 指定根目录内的文件。GET 流式读取文件，支持一个字节范围。HEAD 返回元数据。

```bash
cargo test --locked -p ferrumgate --test gateway site::
```

### 通配域名与证书

`routes[].host` 可使用 `*.example.test`、`api-*.example.test`、`shop.*.example.test`、`tools.*` 或 `*`。优先精确域名，再按通配表达式长度和配置顺序选择域名规则。选定域名后再按最长路径前缀路由。

```toml
[[routes]]
host = "*.example.test"
upstream = "http://127.0.0.1:9000"

[[certificates]]
host = "*.example.test"
cert_file = "tls/wildcard.pem"
key_file = "tls/wildcard.key"
```

示例要求 TLS 监听已开启。通配路由可以匹配多层子域；通配证书覆盖一个子域标签，更深的域名仍需匹配的证书。证书 SAN 必须包含配置的通配名称。精确证书优先。 [Gately 域名匹配](https://gately.cn/en/docs/modules/web#structure-listeners-sites-and-the-default-site)

### TCP 端口转发

配置独立 TCP 规则。目标使用带端口的 IPv4 或 IPv6 地址，按列表顺序拨号。

```toml
schema_version = 1

[server]
http_enabled = false

[[tcp_forward]]
listen = "127.0.0.1:9443"
targets = ["127.0.0.1:9444", "127.0.0.1:9445"]
max_connections = 128
connect_timeout_ms = 2000
first_data_timeout_ms = 60000
connection_lifetime_ms = 300000
```

使用 `fgate check` 校验后启动。移除 `http_enabled = false` 并配置 Web 路由，即可并行提供两个监听器。已连接的数据流在终止时可在当前排空预算内完成。修改监听、目标或规则预算需重启。

`first_data_timeout_ms` 允许 1 到 3600000 毫秒。后端连接成功并写完可选 PROXY 头后开始计时，两端都未发送应用数据的连接到期释放接入名额。任一端开始传输后继续受总连接寿命约束，空半关闭也可传递给另一端。 [Gately 首次数据超时](https://gately.cn/en/docs/modules/portforward#connection-limits-and-empty-connections)

```bash
cargo test --locked -p ferrumgate --test gateway tcp::
```

TCP 目标支持匹配的 PROXY protocol 时，可在规则内设置 `proxy_protocol = "v1"` 或 `"v2"`。网关在转发应用数据前写入真实 TCP 对端和网关接收地址。启用后，后端需配置为从受信任的网关地址接收该版本。 [Gately 端口转发](https://gately.cn/en/docs/modules/portforward#proxy-protocol) · [PROXY protocol 规范](https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt)

### TCP 与 UDP 的来源规则

在转发规则下添加来源表，值可为单个 IP 或 CIDR。以下示例只允许指定网段，并永久拒绝其中一个地址。UDP 使用相同字段，表名替换为 `[udp_forward.source]`。

```toml
[tcp_forward.source]
allow = ["192.0.2.0/24", "2001:db8:12::/48"]
deny = ["192.0.2.9"]
```

`deny` 优先于 `allow`。省略 `allow` 表示接受未拒绝的来源，设置空数组表示拒绝所有来源。IPv4 映射地址按 IPv4 匹配。可通过 Unix SIGHUP 热重载来源规则。新 TCP 连接在拨号前应用规则，已建立的 TCP 连接继续工作。UDP 每次转发前检查请求和回复，规则修改后也会限制已有会话的报文。 [Gately 来源 IP 访问控制](https://gately.cn/en/docs/modules/portforward#source-ip-access-control)

TCP 可在规则的顶层启用每源并发配额。示例限制每个来源最多 16 条连接，并将指定的运维网段排除在每源配额之外。

```toml
max_connections_per_source = 16
source_limit_exempt = ["192.0.2.64/26"]
```

IPv4 按单地址计数，IPv6 按 /64 分组。先执行来源允许／拒绝规则，再检查并发配额。来源豁免仍受该规则的总连接上限约束。省略配额即保持原有接入行为，启用后修改配额需重启。 [Gately 连接限制](https://gately.cn/en/docs/modules/portforward#connection-limits-and-empty-connections)

### UDP 端口转发

```toml
schema_version = 1

[server]
http_enabled = false

[[udp_forward]]
listen = "127.0.0.1:5354"
targets = ["127.0.0.1:5353", "[::1]:5353"]
max_sessions = 128
idle_timeout_ms = 30000
```

用 `targets` 设置 1 到 8 个目标。旧配置可继续使用单个 `target`。每条规则填写其中一个字段。每个监听端口按客户端 IP 与端口建立独立会话。新会话轮询选择起始目标，绑定或连接失败时依次试下一个目标。建立后会话固定使用该目标，只有来自该目标的响应可返回客户端。UDP 目标无响应时会话按空闲期限回收，已发送的数据报不会重发。满载时丢弃超出预算的报文。收到响应时才借用回包缓冲，等待响应的会话不会常驻一份回包缓冲。修改目标或预算需重启。 [Gately UDP 参考实现](https://github.com/wangwanjie/gately/blob/442162e4d0b64df119bc5fe6469a088adee844c4/internal/modules/portforward/forwarder.go#L316-L355)

```bash
cargo test --locked -p ferrumgate --test gateway udp::
```

### TCP 与 UDP 多端口映射

在同一 IP 后用逗号列出端口，用连字符表示闭区间。每个目标可写一个端口供所有监听端口共享，也可按书写顺序逐个映射。IPv6 地址使用方括号。下例把 9443、9444 和 9550 分别映射到主后端的 443、444 和 8080。主后端拨号失败时改拨备用地址的 8443。UDP 将 5354、5355 分别映射到第一个目标的 5353、5354。第二个目标为两个监听端口都配置了 5353。

```toml
schema_version = 1

[server]
http_enabled = false

[[tcp_forward]]
listen = "127.0.0.1:9443-9444,9550"
targets = ["127.0.0.1:443-444,8080", "[::1]:8443"]

[[udp_forward]]
listen = "127.0.0.1:5354-5355"
targets = ["192.0.2.10:5353-5354", "192.0.2.11:5353"]
max_sessions = 128
```

需要同号映射时，在目标 IP 后重复监听端口表达式。每种协议最多展开 64 个监听器。配置校验拒绝重叠监听、无效范围和端口数量不匹配的目标。每个监听端口独立应用连接或会话上限，全部 UDP 监听端口的 `max_sessions` 之和不能超过 4096。调整映射需重启，来源规则可按原方式热重载。 [Gately 端口映射实现](https://github.com/wangwanjie/gately/blob/main/internal/l4proxy/ports.go)

### 转发流量指标

在现有 `[server]` 表中设置 `metrics_listen = "127.0.0.1:9090"` 后重启。省略该字段时关闭采集。也可使用 IPv6 回环地址 `[::1]:9090`。该监听独立于业务 HTTP 和转发监听，使用本机访问边界。可在同一主机运行 Prometheus，按以下配置采集。

```yaml
scrape_configs:
  - job_name: ferrumgate
    metrics_path: /api/metrics
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

`GET /api/metrics` 返回 Prometheus 0.0.4 文本。每个实际绑定的端口以 `protocol` 和 `listen` 为标签。标签取自监听器，采集结果不含请求内容或客户端标识。

| 指标 | 含义 |
|---|---|
| `ferrumgate_portforward_active_connections` | 当前运行的 TCP 连接任务或已连接上游的 UDP 会话 |
| `ferrumgate_portforward_connections_total` | 已启动的 TCP 连接任务或已连接上游的 UDP 会话总数 |
| `ferrumgate_portforward_bytes_total` | 双向成功写入套接字的应用字节。 `in` 是客户端到后端，`out` 是后端到客户端。出站 PROXY 头单独发送 |
| `ferrumgate_portforward_source_denied_total` | 入站来源规则拒绝的 TCP 连接或 UDP 数据报数 |

来源规则热重载保留累计值，进程重启重新计数。同一次采集独立读取各项值，持续传输时可看到实时进展。 [Gately 转发指标](https://github.com/wangwanjie/gately/blob/442162e4d0b64df119bc5fe6469a088adee844c4/internal/modules/portforward/metrics.go) · [Gately 监控文档](https://gately.cn/en/docs/reference/monitoring)

```bash
curl -fsS http://127.0.0.1:9090/api/metrics
cargo test --locked -p ferrumgate --test gateway metrics::
```

## 7. 交付阶段与退出标准

| 阶段 | 实施步骤 | 退出证据 |
|---|---|---|
| A 核心 HTTP | 严格 TOML 与 CLI → 精确 Host/最长前缀 → 流式代理及池 → 生命周期、热加载与回环测试 | 启动、转发、未知站点、头部清理、越权目标限制、超时、重载、排空 |
| B 手动 TLS | 集成 rustls → 文件证书和多站点 SNI → 证书原子更新 → 验证 HTTPS 上游 | 两个 SNI 站点，证书更新，错误证书拒绝；通过测试 CA 验证出站链与主机名 |
| C Web 协议与负载 | 先补真实 WebSocket 往返，接着 HTTP/2 和 gRPC trailers；再加多上游、健康检查、重定向、静态文件 | 独立后端 E2E、慢客户流量、重连和耗尽测试；平滑停止升级连接 |
| D 自动 HTTPS | 接入 ACME 客户端，实现订单持久化、HTTP-01 challenge 路由，再加 DNS-01 与续期调度 | 本地 Pebble 或等效环境签发与续期；staging 环境分开记录；失败时旧证书可继续服务 |
| E 管理、审计与可观测 | 先做配置版本和原子提交，再加独立管理 API、角色、初始化、指标和原创 UI | 并发更新有冲突响应，权限检查生效，回滚恢复可用。UI 在同版本 API 上验收 |
| F 站点安全 | 明确信任的代理与身份头模型，添加访问策略、OIDC/TOTP/Passkeys，验证 CRS 引擎和有限权日志封禁 | 代理信任、认证授权、WAF 负向测试、资源不足降级与审计、实验主机规则回收 |
| G DDNS 与 L4 | IPv4/IPv6 IP 来源 → 只在变化时更新 DNS → TCP 转发 → UDP 状态与 SNI/ALPN | DNS 幂等和退避，连接数限制、半关闭、协议解析输入预算和地址策略测试 |
| H NAT 与隧道 | STUN 地址发现 → 局域网与公网边界验证 → 隧道生命周期 → 支持经签名的外部程序版本管理 | 已记录实际 NAT 拓扑，按协议验证连通。外部进程崩溃、升级失败和恢复可观察 |
| I 迁移与发布 | 固定 Gately 样本，构建 dry-run 迁移 → 功能白名单与构建隔离 → 产物发布 | fixtures 可重放，失败不覆盖源，产物能验证签名和 SBOM，多平台可启动 |
| J 外围能力 | 按 Docker、文件、终端、系统命令、计划任务等分别制定授权和宿主机边界 | 单项权限和恢复测试通过，再启用相应模块 |

### C 代理协议与站点能力

1. C1 WebSocket 已接入路由开关和双向流式转发。当前测试覆盖握手校验、子协议、普通拒绝响应、两跳 TLS、连接名额、寿命和停机。
2. C2 HTTP/2 和 h2c 已接入入口 ALPN、独立上游池、流控和 authority 校验。gRPC 验证双向流、客户端取消及 trailers。
3. C3 已接入加权后端池、备用切换和被动冷却。主动 HTTP/TCP 探测已验证失败阈值、备用和恢复。自动重试限制在能证明尚未写出请求的情形。
4. 重定向目标由站点配置生成。静态文件使用明确根目录，验证符号链接、目录索引、HEAD、Range、路径编码和跨平台行为。SSE、WebDAV、大文件等依赖长时连接的场景需要独立的上传与响应超时策略。

### D 证书签发与续期

1. HTTP-01 已接入账户、订单、授权、签发、重启恢复和续期。证书和密钥以一个身份文件原子写入。未完成订单恢复与调度状态持久化作为后续切片。
2. HTTP-01 challenge 按精确 Host 和 token 匹配，并随订单结束、错误和取消清理。Cloudflare DNS-01 已实现传播检查和可恢复清理。其他提供商继续独立交付。
3. 当前按证书有效期调度续期和退避，已支持 EAB 注册，后续接入 ARI。未获得新证书时持续使用原证书，记录失败阶段和证书剩余寿命。
4. 在本地通过真实握手确认新旧证书切换，再独立运行公开 staging。记录域名、挑战类型、签发链、真实客户端验证和撤销/恢复演练。生产密钥和真实域名不进入测试 fixtures。

### E 管理、审计与观测

1. 实现版本化配置的本地存储与恢复工具。对配置验证、资源准备、持久化、发布增加失败注入，重启后应恢复到已提交快照。涉及监听器的变更要预绑定，管理入口提供超时确认与回滚。
2. 开放独立管理 listener，再提供候选配置校验、当前版本读取、配置提交和历史回滚接口。写提交用 If-Match 或同等预期版本。验证并发冲突、响应丢失后重试以及权限不足。
3. 把认证初始化、最小权限、CSRF、来源校验和审计接入写入口。审计记录操作者、版本、结果与时间。UI 的写操作经相同 API，移除原始密钥和未经脱敏的差异显示。
4. 指标先覆盖配置代数与重载失败、并发连接、响应码、上游错误/超时以及读取响应头时延。站点维度来自有限的配置标识。用负载验证指标基数和采集开销，再接入运维面板。

### F 访问控制与防护

1. 先明确可信代理范围、地址链顺序、身份头和策略优先级。在部署拓扑中验证直连、单层代理与多级代理。
2. 逐个接入站点 ACL、前置认证与 OIDC/TOTP/Passkeys。并发登录、会话撤销、角色变更、身份头清理与审计需要端到端负向验证。
3. WAF 选择能通过匹配版本 CRS 回归的引擎，在检测模式建立延迟和误报基线，再验证阻断和超载行为。封禁使用有界、可过期的状态，内核表只能由受限组件修改其拥有的规则。切换与卸载后验证已有宿主机规则与合法流量。

### G DDNS 与 L4

1. 先选择一个 DNS API，完成 A/AAAA 获取、地址校验、记录归属确认、条件性更新和状态持久化。用模拟服务系统验证无变化、5xx、429 和部分失败。真实供应商跑签名、授权与更新读回。
2. TCP 转发设置监听和目标白名单、接入预算、连接期限与双向半关闭。UDP 跟踪有限会话和空闲过期。SNI/ALPN 解析使用维护中的库或已有解析能力，入口限制缓冲和等待，配置显式的未知协议结果。
3. 分别记录 IPv4、IPv6、TCP、UDP 与平台覆盖。具备等价配置、恢复检查和网络拓扑记录后，再在小流量站点试运行。

### H NAT 与托管隧道

1. STUN 先完成公网映射发现、变化事件与保活。用可控制 NAT 类型的节点矩阵评估可达性，记录链路不成立与中继降级的行为。启用端口映射时记录映射所有权、刷新和退出清理。
2. 外部隧道实例具有独立配置路径、进程标识、权限、健康和重启预算。下载仅使用批准的来源和签名产物。安装先暂存和验证，升级失败则恢复原版本，发布前演练二进制或配置损坏。

### I 迁移、定制构建与发布

1. 固定 Gately tag 和脱敏导出，生成结构化字段级迁移报告。状态包含已转换、需确认、需手工迁移。缺失安全策略或证书依赖时阻止发布候选。迁移工具只读源文件，用目标版本的 `fgate check --dir <目标目录>` 校验生成的 JSON 配置目录。
2. 在同一后端先做并行验证，再切 DNS 或前置均衡。比较状态、关键头、证书及权限，观察错误率和尾延迟。切换前保留原端点、配置及证书，回滚后用相同请求复验。
3. 建立实际可用的 feature 清单和兼容目标，服务端接受固定源码版本、目标、feature 和产物类型。构建任务使用隔离环境，固定工具链与 lockfile，上传、签名权限分开。
4. 产物包含平台、配置版本、校验和、签名、SBOM 与来源信息。首发从可以真实启动和冒烟的目标开始，再增加 musl、容器以及 NAS 安装包。

### J 外围服务

Docker、终端、文件服务、定时任务和诊断工具先各自明确哪些操作需要访问宿主机、凭据或网络。每项独立设置授权、资源预算、日志与关闭路径。以单模块完成安装、撤销权限、崩溃、并发和卸载演练作为启用条件。对同一机器上的已有系统服务优先采用可独立关闭的适配方式。

## 8. 校验与性能验收

```bash
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --locked --release -p ferrumgate
git diff --check
```

Cargo 自动运行 Rust 集成测试。测试会在本机回环地址启动网关子进程和独立后端，并用 Rust 生成 TLS 测试证书。SIGHUP/SIGTERM 用例在 Unix 执行。

快速迭代可先运行 `cargo test --locked -p fg-gateway`，交付前跑整个 workspace。

有可选 feature 后，分别增加 `cargo check --workspace --locked --no-default-features` 与 `cargo check --workspace --locked --all-features`。构建平台分别从 Linux amd64/arm64、macOS 和 Windows 的原生或可执行测试开始。新平台先验证真实 bind、信号与文件替换语义，再记录为受支持。

性能对照在独立测试节点执行。选定相同规格的硬件、同一后端、连接复用和等价配置。至少覆盖 1 KiB、32 KiB、1 MiB 下载，POST、大流和慢客户端，逐级提高并发并记录错误率。对固定小响应可用下列命令作为单次采样。安装并固定 `oha` 的版本后再执行。

```bash
oha -z 30s -c 64 -H 'Host: app.test' http://127.0.0.1:8080/
```

预热后按 A1、B1、B2、A2 对照运行。本项目将 5% 的吞吐漂移、10% 的 p99 漂移作为首轮实验的暂停归因阈值，第一组稳定样本建立基线后再修订。记录 CPU/RSS、FD、二进制大小、错误率和原始输出。用流式大响应、慢连接和重载分别做资源上限验证。正式性能结论需要附全部环境与样本记录。

## 9. 当前交付记录

### WP-00 配置目录存储

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-core -p fg-config -p fg-testkit
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
git diff --check
```

2026-11-26 在 macOS arm64、Rust stable 1.100.0 上，上述检查通过。工作区默认套件通过 72 项，其中 9 项新增用例覆盖原始字节和 JSON 往返、相同内容保持 mtime、权限、非法名称、受保护目录、错误脱敏以及替换失败后的临时文件清理。9 项需本机 Pebble 的 ACME 测试单独运行并全部通过。Linux、Windows 和真实断电恢复留待对应环境验证。

### WP-01 模块框架与注册表

```bash
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway --all-features acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway --no-default-features modules
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --all-features --test gateway modules
git diff --check
```

2026-11-26 在 macOS arm64、Rust stable 1.100.0 上，默认套件通过 79 项，另有 9 项本机 Pebble ACME 用例全部通过。两种 Cargo feature 构建各通过 3 项模块回环用例，均包含当前三个核心模块。目录表在各次生成中的字节一致。Linux 和 Windows 留待对应环境验证。

现有回环用例覆盖 SIGHUP 的 Web/TLS 和 TCP/UDP 更新，以及 SIGTERM 的正常排空。WP-01 新用例执行 `fgate serve`，通过占用 TCP 端口验证预绑定失败与关闭转发的行为，发送 SIGHUP 验证开关变更要求重启，并用持续打开的回环连接验证 SIGINT 排空超时会回收连接。

### WP-02 配置历史、差异与回滚

```bash
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
git diff --check
```

2026-11-26 在 macOS arm64、Rust stable 1.100.0 上通过 93 项默认测试。新增 14 项覆盖版本保留、恢复后撤销、并发版本链、快照失败保留当前文件、敏感项排除、版本 ID 与链接校验、差异上限及回滚请求的原子领取。全量回归包含既有网关回环测试。Linux、Windows 和断电恢复尚待实测。CLI、管理 API 与重启接入由后续工作包验证。

### WP-16 事件总线

```bash
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
git diff --check
```

2026-11-26 在 macOS arm64、Rust stable 1.100.0 上通过 101 项默认测试与 9 项本机 Pebble ACME 测试。7 项事件总线测试覆盖 32 项目录、饱和行为、慢订阅者隔离、并发发布、panic 恢复和退订清理。附加的网关回环测试验证实际健康检查的故障与恢复事件。入口容量设为 1 时，10,000 次发布只构造了一次负载。Linux、Windows 与通知渠道接入留待对应验证。

### WP-09 运行日志基础链路

```bash
./target/release/fgate serve --config ferrumgate.example.toml --log-dir "$PWD/ferrumgate-logs"
```

在文件中查看系统的 `gately.log` 与对应模块日志。正常退出会刷新待写条目，重启后可在同一文件里核对序号是否接续。

```bash
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
git diff --check
```

在 macOS arm64、Rust stable 1.100.0 上，110 项默认测试和 9 项本机 Pebble ACME 测试通过。新增用例覆盖内存保留与字段筛选、写盘合批和轮转、不完整行恢复、目录单实例持有、stderr 饱和隔离及日志文件权限。真实网关用例验证回环请求、SIGINT 刷新、重启续号和拒绝发布日志目录，主动健康检查日志顺序也单独复验通过。后续覆盖跨文件查询、导出与访问归档。Linux 和 Windows 留待实测。

### WP-09 跨文件筛选与导出

`fg-logging` 提供 `Logs::query` 和 `Logs::export`。正条数查询从内存、待写批次、当前文件和轮转文件中按序号补足。零条数参数只查内存。导出支持 JSON Lines 和 CSV，文件扫描与输出都在快照锁外完成。

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-logging
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
git diff --check
```

在 macOS arm64、Rust stable 1.100.0 上通过 115 项默认测试及 9 项本机 Pebble ACME 测试。新增 5 项测试覆盖关键词与 IP 条件组合、跨文件和损坏长行、待写记录在内存淘汰后可读、快照跨轮转及追加保持一致、CSV 公式防护与多行转义。访问日志压缩归档、清空、目录热切换和管理端授权继续按计划接入。

### WP-09 Web 日志归档与清空

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-logging
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo tree --locked --offline -p fg-logging --depth 1
git diff --check
```

在 macOS arm64、Rust stable 1.100.0 上通过 120 项默认测试及 9 项本机 Pebble ACME 测试。五项新增测试覆盖跨日和按大小轮转、gzip 恢复与导出、按保留期限和总量淘汰、清空后拒绝旧批次及压缩结果。归档使用锁定的 `flate2 1.1.11`，Unix 分区容量通过 `rustix` 读取。当前由 Rust 库启用归档，Web 访问日志生产者与管理接口分别随 WP-28 和 WP-11 接入。

### WP-09 目录切换与归档时间裁剪

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-logging
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo tree --locked --offline -p fg-logging --depth 1
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 123 项默认测试及 9 项本机 Pebble ACME 测试。三项新增测试覆盖目标被占用时继续向旧目录写入、回到旧目录及恢复落盘、并发切换前后的序号连续，以及只读取头部即可排除时间不相交的 gzip。归档元数据覆盖顺序异常与亚秒边界，损坏或缺少元数据时回到逐条读取。WP-09 的 Rust 库阶段已完成，设置、管理接口和访问日志的接入随各自工作包验证。

### WP-11 管理 API 基础链路

```bash
./target/release/fgate api-docs ./admin-docs
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo tree --locked --offline -p fg-admin --depth 1
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 131 项默认测试和 9 项本机 Pebble ACME 测试。新增 8 项测试覆盖 808 个上游操作的权限推导、公开分类、回环 HTTP 鉴权和同源约束、请求体大小与读取时限、模块状态、集合提交及失败回滚、OpenAPI 与 `fgate api-docs`。回环鉴权使用测试身份，实际管理监听、会话认证和令牌接入随各自工作包实施。

### WP-11 集合复制与批量操作

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 133 项默认测试和 9 项本机 Pebble ACME 测试。两个新增回环用例通过真实 HTTP 验证候选启停校验、重复键去重、单次版本提交、失败不触发回调、排序、分组、删除前检查、复制位置、密钥掩码合并和写权限门禁。权限测试仍覆盖固定上游快照的 808 个操作。线上身份和监听仍随对应工作包接入。

### WP-11 管理响应脱敏与压缩

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo tree --locked --offline -p fg-admin --depth 1
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 136 项默认测试和 9 项本机 Pebble ACME 测试。新增回环用例验证压缩后的只读响应解压后仍已脱敏、写权限保留原值、超大和坏 JSON 返回受控错误、流式策略及已编码响应透传。容量测试验证饱和时拒绝未经脱敏的正文并允许可选压缩回退。线上身份和管理监听仍随对应工作包接入。

### WP-11 集合展示字段与响应本地化

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin compat::
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 138 项默认测试及 9 项本机 Pebble ACME 测试。新增两项回环用例覆盖空集合新增、展示结果整对象替换与复制、未知和重复可写键拒绝、语言标签及权重协商、错误翻译和翻译后的序列化安全。用例确认配置字段仍保持原文，译文中的 URL 凭据在 gzip 之前被掩码。真实词典由 WP-10 接入。

### WP-11 大文件上传与管理资源

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin transport::
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo tree --locked --offline -p fg-admin --depth 1
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 141 项默认测试及 9 项本机 Pebble ACME 测试。两个新增回环用例验证 5 MiB 分块上传、长度及累计超限、授权边界和 HTTP/1 未读完时关闭连接，以及静态首页前缀、gzip 原样发送和身份变体、HEAD、Range、缓存规则及 API 路径隔离。虚拟时间用例验证空闲超时、低速拒绝和合规上传超过 60 秒时能完整读取。生产管理监听和实际资源包仍随对应工作包接入。

### WP-11 通用日志与 OpenAPI 模型

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin logs::
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-logging --test reconfigure
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 143 项默认测试和 9 项本机 Pebble ACME 测试。新增回环用例覆盖历史查询、只读筛选和导出脱敏、JSON Lines 和 CSV、模块清空权限、模块状态与 OpenAPI 一致性，以及模型与实际 Serde 请求和响应结构一致。日志重配置用例验证管理句柄随目录切换，以及旧句柄在日志所有者退出后只能清理自身内存。接口通过路由器显式挂载，生产管理监听和正式身份解析待接入。

### WP-11 集合接口模型

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin collection
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 143 项默认测试和 9 项本机 Pebble ACME 测试。集合回环用例验证展示字段回传、嵌套配置的严格校验、删除计数字段、接口文档导出，以及只读身份读取的 OpenAPI 与静态定义一致。只读身份仍无法通过密钥接口读取实际值。

### WP-11 公开路由

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 147 项默认测试和 9 项本机 Pebble ACME 测试。新增用例覆盖公开路由与同路径受保护方法的鉴权隔离、模块凭据、同源校验、JSON 请求上限、禁用和未编译模块的状态，以及 OpenAPI 和 Markdown 的收录规则。808 个上游权限条目继续逐项通过。实际登录处理器和模块凭据由相应工作包接入。

### WP-12 账号存储与签名会话

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-auth
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 153 项工作区测试和 9 项本机 Pebble ACME 测试。六项认证测试覆盖随机初始化、单写者、Unix 文件权限和历史排除、签名篡改与过期、吊销跨重启、吊销容量触发纪元切换、写入失败时保持已发布状态，以及已配置 TOTP 或禁用密码登录时的拒绝行为。HTTP 登录和 Cookie 在后续步骤接入。

### WP-12 密码规则与改密

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-auth
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 156 项工作区测试和 9 项本机 Pebble ACME 测试。新增用例覆盖弱口令变形、原因码、Unicode 字符与 bcrypt 字节上限、长口令和并发改密。验证失败保持磁盘和会话状态，两个并发改密请求只有一次能提交，成功后旧密码及旧会话在重启后仍失效。HTTP 接口和登录限流由后续步骤接入。

### WP-12 登录限流与递增锁定

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-auth lockout
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 161 项工作区测试和 9 项本机 Pebble ACME 测试。五项新增用例验证来源锁定的递增与上限、并发预占和取消释放、IPv4 映射与 IPv6 子网归并、陌生来源预算与单次事件、来源表容量与过期清理，以及已知来源重启后仍可登录。HTTP 登录与 Cookie 由下一步骤接入。

### WP-12 HTTP 登录与会话

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin login::
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 163 项工作区测试和 9 项本机 Pebble ACME 测试。两项新增回环用例覆盖首次登录和强制改密、写入失败时保留旧会话、Cookie 路径和安全属性、同源校验、重复 Cookie 拒绝、可信连接地址、HTTP 429、单会话与全部会话吊销，以及 API 令牌的会话查询权限。生产管理监听和 TOTP 仍按计划接入。

### WP-12 TOTP 两步验证

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-auth totp
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin login::login_totp
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 167 项工作区测试和 9 项本机 Pebble ACME 测试。新增用例覆盖 RFC 6238 SHA-1 向量、验证码前导零与时钟偏差、写入失败时拒发会话、并发与跨重启防重放、缺少验证码时保留失败计数，以及绑定会话限制和启停后的旧会话失效。[RFC 6238 附录 B](https://www.rfc-editor.org/rfc/rfc6238#appendix-B)

### WP-12 管理员 Passkey

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-auth passkey
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin login::login_passkey
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 171 项工作区测试和 9 项本机 Pebble ACME 测试。四项新增用例验证 Origin 限制、挑战容量与过期、软件认证器注册、挑战重放、签名计数回退、重启恢复、独立登录限流，以及 HTTP 层的密码登录开关、最后一把 Passkey 保护和删除后会话失效。物理认证器和生产管理监听待实测，上游已有 Passkey 记录的迁移待实现。[WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/)

### WP-12 只读账号

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-auth --test readonly
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin login::login_readonly
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 174 项工作区测试和 9 项本机 Pebble ACME 测试。三项新增用例验证只读账号 CRUD、密码哈希持久化、会话角色与响应脱敏、敏感接口和写入拒绝、重置及删除后的会话失效、限流计数保留，以及吊销容量阈值下的会话隔离。

### WP-12 强制改密状态

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-auth
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin login::login_legacy_weak_password
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 176 项工作区测试和 9 项本机 Pebble ACME 测试。用例验证旧默认密码和弱密码识别、重启后改密状态、有效强密码登录无需写账号文件、TOTP 完成后提交以及提交失败时拒发会话。HTTP 回环验证改密豁免、普通令牌操作和安全配置拒绝、改密后旧会话失效。界面语言豁免使用测试路由验证，持久化由 WP-07 接入。

### WP-12 剩余链路与启动验收

第 10 步接入第三方登录，第 11 步接入账号恢复，第 12 步接入七项安全评分，第 13 步接入可选的管理监听。首次启动、登录、改密、登出及在线重置已通过真实进程和回环 HTTP 验证。macOS arm64、Rust stable 1.100.0 上通过 180 项工作区测试和 9 项 Pebble ACME 测试。Clippy、格式检查和差异检查通过。

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-auth --test reset
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin login_oidc
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway management_bootstrap
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

启用回环管理监听的示例：

```bash
fgate serve --config ferrumgate.example.toml \
  --admin-listen 127.0.0.1:8080 --admin-dir "$PWD/management"
```

如管理服务由受信代理对外提供，配置 `--admin-origin`，必要时同时配置 `--admin-prefix`。第三方登录配置在 `ferrumgate.json` 的 `thirdLogin` 字段，也可通过管理员设置接口保存。允许列表按提供方与稳定身份指定，例如 `github:<数字 ID>`、`qq:<OpenID>` 或 `oidc:<sub>`。将外部管理地址与前缀拼接 `/api/login/oauth/callback`，作为提供方登记的回调地址。全局字段缺失时，兼容使用 `--admin-origin` 和旧文件 `third-login.json`。

```json
{
  "thirdLogin": {
    "enable": true,
    "callbackBase": "https://admin.example.test",
    "providers": [
      {
        "key": "oidc",
        "name": "Organization login",
        "type": "oidc",
        "issuer": "https://identity.example.test",
        "clientId": "<client id>",
        "clientSecret": "<client secret>"
      }
    ],
    "allowed": ["oidc:<subject>"],
    "skipTotp": false
  }
}
```

`fgate reset-password --admin-dir <目录>` 交互式读取新密码，可用 `--disable-totp` 同时清除二次验证。`fgate reset-totp --admin-dir <目录>` 仅清除二次验证。两条命令需要输入 `yes`。运行中请求由管理服务轮询应用，离线时命令直接更新账号。

验收边界包括物理认证器、旧 Passkey 格式迁移、真实身份提供方，以及依赖 WP-07 的界面语言与全局设置、WP-08 的持久化审计和 WP-14 的可信代理、安全入口及飞牛统一网关。当前管理监听使用回环地址。[RFC 7636](https://www.rfc-editor.org/rfc/rfc7636) · [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)

### WP-13 令牌存储与认证核心

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-auth --test tokens
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 185 项工作区测试和 9 项本机 Pebble ACME 测试。令牌核心用例验证了明文一次性返回、私有文件权限与历史排除、摘要认证、停用与过期、轮换及删除、写入失败时保持有效凭据、旧记录加载、未编译权限保留，以及使用记录的节流与重启恢复。运行期刷盘调度和 HTTP 鉴权由后续步骤接入。

### WP-13 遗留令牌迁移与权限继承

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-auth --test tokens
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway admin::
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 189 项工作区测试和 9 项本机 Pebble ACME 测试。真实进程启动用例验证旧 `apiToken` 自动迁移、其他设置保留和迁移失败时初始密码仍可取用。令牌用例验证重复迁移、写入失败时保留旧字段、避免把明文写入历史快照，以及通配与目标域已有权限的继承规则。

### WP-13 令牌管理接口

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin tokens::
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 190 项工作区测试和 9 项本机 Pebble ACME 测试。回环 HTTP 用例覆盖八个管理接口、会话权限、明文只在签发和轮换时返回、轮换后旧值失效、排序校验与批量分组回退。真实进程用例验证管理员登录后可通过 `/api/tokens` 读取遗留令牌元数据。运行期 Bearer 鉴权和使用记录刷盘由第 5 步接入。

### WP-13 创建与使用 API 令牌

使用管理员会话向 `POST /api/tokens` 提交 `{"name":"collector","scopes":["logs:read"]}`。从响应保存一次性 `secret`，将其传给客户端的 `FGATE_API_TOKEN` 环境变量。以下示例假设管理监听地址为 `127.0.0.1:8080`。

```bash
curl --fail-with-body \
  --header "Authorization: Bearer ${FGATE_API_TOKEN:?}" \
  http://127.0.0.1:8080/api/logs/sources
```

同一令牌访问 `/api/session` 返回 `api-token:collector`，访问 `/api/tokens` 返回 403。若需轮换，通过管理员会话调用 `POST /api/tokens/{id}/regenerate`，保存响应中的新 `secret`。轮换提交后旧值立即失效。

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --bin fgate auth_maintenance_flushes_due_token_usage
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway admin::management_bootstrap_login_change_logout_and_online_reset
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 191 项工作区测试和 9 项本机 Pebble ACME 测试。真实进程用例覆盖签发后使用、权限不足返回 403、无效凭据返回 401、遗留令牌及会话 Bearer 兼容、以 TCP 对端记录来源，以及正常退出后恢复最近使用记录。维护用例验证达到刷盘间隔后，即使没有新请求也会写盘。本机 curl 演练确认日志来源接口返回 200、令牌管理接口返回 403、收到 SIGTERM 后保存最近使用记录。可信代理地址解析、持久化审计和备份分别随 WP-14、WP-08 和 WP-70 验收。

### WP-07 全局设置模型与规范化

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-core --test settings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 197 项工作区测试和 9 项本机 Pebble ACME 测试。六项模型用例覆盖空配置、上游 `442162e` 的 JSON 字段与 `null` 列表、旧字段省略、未知及重复字段拒绝、规范化幂等性与自定义状态码保留。字段校验和生效方式判定在步骤 3～4 接入，随后装配管理接口和进程启动路径。

### WP-07 字段校验与生效方式

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-core --test settings
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 203 项工作区测试和 9 项本机 Pebble ACME 测试。12 项设置测试覆盖监听地址、访问限制、数值边界、时区、DNS 与代理、日志路径、第三方登录配置和模块依赖。用例验证单次返回多个字段错误且不回显秘密，并核对设置生效方式与差异列表一致。依赖沿用锁定版本 `ipnet 2.12.2`、`url 2.5.9` 和 `jiff-tzdb 1.0.0`。真实管理 API、目录可写性与运行时更新在步骤 5～6 接入。[时区数据库](https://github.com/BurntSushi/jiff/tree/master/crates/jiff-tzdb)

### WP-07 设置管理 API 与持久化

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin settings::
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 204 项工作区测试和 9 项本机 Pebble ACME 测试。回环 HTTP 测试覆盖三个设置接口的管理员会话权限、响应脱敏和 `no-store`、完整表单往返、错误字段聚合、严格 JSON、日志目录探测和重启提示。校验失败与文件替换失败保留原快照，保存成功后订阅者收到新快照，重复保存相同设置不会重复通知。当前验证路径为独立管理路由，后续接入 `fgate serve`、会话时长写入和运行期消费者。

### WP-07 真实启动与运行时设置

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin settings::
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway admin::
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 205 项工作区测试和 9 项本机 Pebble ACME 测试。真实进程用例覆盖命令行覆盖保存地址、运行中切换日志级别、登录限流即时更新、保存后原模块继续服务、重启应用保存地址及模块开关、会话时长持久化和无效设置拒绝启动。回环 API 用例分别阻断设置文件和账号文件的写入，验证账号更新失败时可重试，已保存的全局设置与读回快照一致。

### WP-07 运行日志目录与保留参数

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-logging --test reconfigure
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway admin::management_switches_log_directories_and_keeps_memory_when_persistence_is_disabled
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 207 项工作区测试和 9 项本机 Pebble ACME 测试。真实进程用例覆盖默认落盘、拒绝静态根下的目标、占用期间保留原目标、释放后自动切换、停用后继续查询内存环与恢复后序号递增。日志库用例覆盖同目录更新内存行数和轮转上限，以及按天数和容量淘汰归档。Web 请求访问日志生产者由 WP-28 接入。

### WP-07 全局第三方登录

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway admin::management_switches_third_login_from_legacy_and_disables_pending_flows
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin login_oidc
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 208 项工作区测试和 9 项本机 Pebble ACME 测试。真实管理进程测试覆盖旧文件兼容、运行中切换到本机 OIDC、回调源校验、路径前缀与 PKCE、停用时拒绝已开始的回调，以及重启后保持停用。签名 OIDC 用例覆盖合法身份与浏览器绑定，设置用例覆盖密钥和代理凭据脱敏及还原。真实 GitHub、Google、QQ 和生产 OIDC 环境待验收。

### WP-08 审计日志

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --lib audit
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin audit::
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 221 项工作区测试和 9 项本机 Pebble ACME 测试。判定规则用例覆盖变更方法、只读 POST 跳过清单、敏感读取片段与备份列表豁免。审计库用例覆盖最新优先查询、类别与文本过滤、轮转保留三份且幸存记录为最新连续段、队列满丢弃计数、钩子按写入顺序逐条回调，以及冻结目录下轮转失败计数且条目继续追加。回环 HTTP 用例覆盖登录成功与失败的原因键、变更与敏感访问记录、请求体与凭据不入档、令牌操作者命名 `api-token:<名称>`、只读账号与令牌查询 `/api/audit` 被拒、非法查询参数返回 400，以及审计写失败不影响请求成功。管理进程把每条变更与访问记录经钩子发布为 `audit.change` / `audit.access` 事件。可信代理的 `via` 字段随 WP-14 验收。

### WP-03 重启与离线回滚请求

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway management_restart_reexeces_with_same_pid_and_listener
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway management_takes_offline_rollback_requests_while_running
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 223 项工作区测试和 9 项本机 Pebble ACME 测试。`POST /api/system/restart` 仅限管理员会话，响应写出 500 毫秒后触发重启；`bootstrap::serve` 以 `Outcome::Restart` 返回，主程序用标准库的安全 `exec` 封装以相同参数与环境重新执行自身，失败或不支持的平台以退出码 3 退出。端到端用例验证重启后 PID 不变、固定管理监听恢复、凭据可用且 SIGINT 仍能干净退出；用例等待第二次 `management ready` 日志行而不是抢先连接，避免把请求发给尚未被替换的旧镜像。管理进程启动时对配置存储启用历史（保留 30，跳过账号、令牌与登录来源），2 秒维护轮询在应用账号重置与令牌刷盘之外取走并应用 `rollback-request.state`，运行中写入请求文件的用例验证文件被取走且配置回退到上一版本。`fgate run` 子命令、`Boot`/`Clock` 与声明式目录应用随 WP-39 前的配置解析决策接入；Windows 路径（退出码 3 加外部拉起）待实机标注。

### WP-06 声明式配置

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-config --test apply
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway management_applies_declarative_directory_before_config_load
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 234 项工作区测试和 9 项本机 Pebble ACME 测试。`apply_config_dir` 用例覆盖首次写入与二次跳过、缺尾换行比较前补齐、被替换内容进入历史可回读、`account`/`tokens` 报错且此前无任何写入、非法 JSON 与非法配置名报错含文件名、子目录/隐藏文件/其他扩展名忽略、按名称排序处理、来源目录登记为受保护路径及目录缺失报错。端到端用例验证 `--apply` 在读取任何配置之前覆盖已保存设置、被替换内容可在历史回读，且第二次启动相同内容不再重写或产生新历史。环境变量 `FERRUMGATE_APPLY_DIR` 走 clap 的 env 装配，与 `--apply` 同一参数位。启动日志记录应用与跳过的数量及名称。git 仓库下发演练：把 `<名称>.json` 提交到仓库并以 `--apply` 指向检出目录，每次启动幂等应用；与本用例的二段启动验证等价。

### WP-10 国际化基础链路

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-i18n
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p xtask
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 253 项工作区测试和 9 项本机 Pebble ACME 测试。`fg-i18n` 用例覆盖规范化（大小写、分隔符、简繁与地区归并、未知标签）、`Accept-Language` 的 q 值与顺序、`*` 与未编译档位回退、服务端环境变量链、`tr` 源语言与空值键回退、`tr_args` 以键为模板渲染与占位符规则、`tr_deep`/`tr_fields` 的字段选择（用户字段不翻译）。`build.rs` 在编译期校验并压缩嵌入 9 个语言目录，运行时按语言惰性建表。`xtask` 的提取器识别第二参数为含中文字面量的 `tr!` 调用（含转义与嵌套括号）并跳过 `tests/` 目录；一致性检查作为 `cargo test -p xtask` 的一部分运行，覆盖键集合、占位符与译文等于键三类违规，删译文失败的用例以临时目录固定。管理进程把 `Localizer` 接入响应链，默认语言取规范化的设置 `language`、缺失时回退环境变量链，按请求 `Accept-Language` 协商。已核实上游快照不含服务端译文文件（由 `i18nsync` 生成、键值待翻译，仅界面目录随仓库分发），因此 9 个语言目录以空键集就绪，译文随各模块 `tr!` 键经 `cargo run -p xtask -- i18n-extract` 同步后补齐；新增文案流程已写入 `docs/AGENT.md`。界面目录（WP-80）与语言档位（WP-90）另行接入。

### WP-15 回滚命令

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test rollback
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 257 项工作区测试和 9 项本机 Pebble ACME 测试。`fgate rollback --admin-dir <目录>` 支持交互选择、`--last`、`--pending`、`--config`+`--version`、`--list` 与 `--yes`；执行前要求输入 `yes`，非交互且无 `--yes` 时取消并提示。命令先确认目录内存在全局设置或账号文件，外来目录直接拒绝且不写任何内容。回滚请求经 `write_request` 写入后，每 200 毫秒检查一次是否被运行实例取走（至多 6 秒，大于服务端 2 秒轮询），取走则提示「已交给运行中的实例处理」；超时则取回请求并离线 `apply_offline`，提示改写内容已入历史。Unix 上请求文件的属主对齐账号文件。端到端用例覆盖离线改写（文件内容回到上一版本且被替换内容入历史）、外来目录拒绝、缺确认取消（配置不变、无请求文件残留）与委托运行实例（真实 `fgate serve` 进程取走请求并完成回滚后 SIGINT 干净退出）。`ctl` 与 `mcp` 子命令随后续步骤接入。

### WP-15 ctl 与 MCP

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --bin fgate mcp
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test ctl
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test mcp
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 275 项工作区测试和 9 项本机 Pebble ACME 测试。`fgate ctl` 提供 `ls`/`get`/`post`/`put`/`delete`/`patch`/`login`：连接信息按内置默认（`http://127.0.0.1:16680`）→ 用户配置目录 `ferrumgate/ctl.json`（0700 目录内 0600 文件）→ `FERRUMGATE_URL`/`FERRUMGATE_TOKEN` → 命令行选项的顺序覆盖，`insecure` 一旦被任何一层启用即保持；路径必须以 `/api/` 开头，请求体接受 JSON 字面量、`@文件` 与 `-`（标准输入）且必须是合法 JSON；成功输出格式化 JSON（`--raw` 输出原文）并以 0 退出，接口非 2xx 输出 `错误: HTTP <状态>: <说明>` 以 1 退出，参数问题以 2 退出。`ls` 读取实例 OpenAPI 只列出 `x-token-allowed` 的操作并可按关键字过滤；`login` 先以 `/api/session` 验证令牌，无效令牌不落盘。HTTPS 经 webpki 根证书验证，`--insecure` 使用接受任意证书的校验器。单元用例覆盖覆盖顺序、文件 0600、路径校验与三种请求体来源；端到端用例（真实 `fgate serve` 实例与 `gtl_` 前缀 48 位十六进制令牌）覆盖退出码与格式化输出、`ls` 隐藏会话专属接口、`login` 拒绝无效令牌并持久化有效连接，以及配置文件在无命令行参数时供连接。

`fgate mcp` 通过标准输入输出提供 JSON-RPC 2.0 服务（每行一条消息）：`initialize` 返回协议版本 `2024-11-05` 与 `serverInfo`，`tools/list` 在首次请求时读取实例 OpenAPI 生成并缓存工具，`tools/call` 执行调用；通知与未知方法按 JSON-RPC 处理（前者不回复、后者返回 -32601）。工具名为方法加 `/api` 以下路径（转小写、非字母数字替换为 `_`、去掉花括号，最长 64 字符，重名追加序号）；路径参数成为必填字符串，GET 工具带可选 `query` 对象，带请求体的操作有 `body` 参数；描述包含摘要、方法路径与所需权限，标注 `readOnlyHint` 与 `destructiveHint`；结果超过 200000 个字符截断并说明。默认只读：仅暴露 GET/HEAD 工具且不含路径带 `secrets` 的接口，`--write` 后才提供写操作，令牌自身权限始终生效。单元用例覆盖只读默认与 secrets 隐藏、命名规则、长度上限、重名去重、截断、路径参数必填与 schema 结构；端到端用例经管道驱动子进程验证协议握手、默认列表仅 GET、隐藏工具不可调用、未知方法报错、工具调用含路径参数与 query 的实际转发，以及 `--write` 下写工具出现但只读令牌仍被实例以 403 拒绝。修复了日志归档目录尚未创建时查询返回 500 的问题：归档列表把目录缺失视为没有归档。MCP 客户端配置示例：以 `fgate mcp --url http://127.0.0.1:16680 --token <专用只读令牌>` 作为子进程接入 AI 客户端，验证流程后再按需换写令牌并加 `--write`。

### WP-17 系统接口与演示模式

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-core
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --lib
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test system
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway demo_mode
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 301 项工作区测试和 9 项本机 Pebble ACME 测试。基础层：`CheckResult` 只含 id/status/params 且空参数省略键（有 schema 派生），Prometheus 0.0.4 输出按族聚合 HELP/TYPE 各一次、标签按键排序并转义、整数压实并支持 NaN/±Inf 拼写，sysstat 在 Linux 解析 `/proc`（含命令名带空格的 stat），其他平台以无损缺省返回。状态路由返回模块三态矩阵与运行时字段，info 报告构建内容（集成测试用真实监听验证 webservice=enabled、ssl 由依赖恢复、portforward=disabled、ddns=absent）。公网地址：并发刷新共享一次查询（两族共 2 次调用）、10 秒窗口零新增出站、族失败进 `errors`、GET 不出站。probe：目标解析拒绝凭据与非 http(s)、错误映射七类稳定类别。自检：组网网卡上的 CGNAT 地址不计入、直连公网按网卡命名、时钟阈值 90s/600s 分级、`Date` 头偏差估算；端点仅限会话。存储统计按分类累加且符号链接永不跟随（顶层与分类两处都用 symlink_metadata），外部日志目录单独列出。指标端点输出 `ferrumgate_` 前缀的全局 gauge 并要求 `metrics:read`。onboarding：场景校验/去重、清单项编号模式与 32 项上限、dismiss 清除 `scenePending` 且 `done` 保留、全新安装判定不触碰已有部署（单元测试固定）。演示模式：`--demo`/`FERRUMGATE_DEMO=1` 开启，守卫在鉴权之外，端到端用例验证真实进程下管理员会话的写请求与敏感读取被 403「演示模式下不可用」拒绝而普通读取与登录放行。诊断包、GeoIP 查询与模块摘要/指标随对应工作包接入。

### WP-04 保存后确认与自动回滚

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-config --lib confirm
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test rollback unconfirmed_save
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 311 项工作区测试和 9 项本机 Pebble ACME 测试。状态文件字段名与上游一致且零值省略（waitRestart/rollback/hold 不出现），begin 合并进行中的登记保留第一次保存前内容并重设截止；recover 覆盖三种回滚结论——rollback 标记、截止已过、启动满 3 次——均恢复归档内容并删除状态，未到期时以 45 秒宽限为下限继续等待并计一次启动；部分恢复失败时启动拒绝继续且状态保留供重试；wait_restart 在下一次启动开始计时；discard 清除状态后确认返回 none；手动回滚要求存在待确认状态并记录错误。此处记录当时的组件测试。现行生产状态和 WebSocket 确认见后续回环确认验收。端到端用例构造已过期的待确认状态并启动真实 fgate serve：配置在监听就绪前恢复为保存前内容、状态文件消失、实例以 SIGINT 干净退出。保存登记的中间件与 X-Gately-Confirm 请求头链随 WP-05 的批量修改一起接入运行实例。

### WP-05 批量修改与访问路径识别

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-core --lib apply_hold
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-core --lib access_path
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test system
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 325 项工作区测试和 9 项本机 Pebble ACME 测试。ApplyHold 用例覆盖暂缓队列语义：begin 返回上一批遗留项并可并入本批；defer_action 同模块同键只保留最后一个动作且保持原位；release 按登记顺序执行且不持有队列锁、动作可重入；drop_all 丢弃并结束暂缓；apply 之后暂缓保持到确认或放弃。访问路径用例覆盖 HMAC-SHA256 签名路径头与常量时间比较、8 跳上限、无登记时回退本机端点跳、missing 标记已删规则。九种风险各一正一反：编辑忽略名称/分组/备注等纯显示字段且仅对带键规则生效；删除/停用命中路径上的规则；模块关闭在路径穿越该模块时报告；站点迁移对比已存监听；管理监听变更、仅内网与强制 HTTPS 依赖访客来源；改用的监听地址做本机绑定测试并附系统原因。六个仅限会话的端点经 SystemRoutes 挂载：changeset begin/check/apply/discard 与 access-path 视图、access-path/check。模块的 defer_action 接入与 L4/Web 服务的跳登记随 portforward、protoroute、webservice 工作包落地；演示模式下批量修改同样受守卫限制。

### WP-14 管理访问控制与统一网关

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-net
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --lib access
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --lib gateway
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test admin_access
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-admin --test gateway
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 386 项工作区测试和 9 项本机 Pebble ACME 测试。`fg-net` 的解析矩阵九例：不可信对端的转发头一律忽略、`X-Forwarded-For` 自右向左跳过可信代理取第一个不可信地址、双头不一致时公网优先（伪造内网地址不能绕过仅内网访问）、`verified`/`via` 语义、CGNAT 与 IPv6 ULA 的内网判定，以及 `trust_src` 登记表。accept 决策矩阵覆盖各拒绝方式与仅内网组合；256 连接上限与 64 KiB 丢弃上限用真实 socket 对实测——第 257 条挂起连接被直接断开、发送超过 64 KiB 后结束挂起、客户端放弃视为正常结束。安全入口标记 13 项：入口路径的合法与非法值、同密钥往返有效、伪造（篡改载荷与签名）、过期与换密钥后一律拒绝、Cookie 的安全属性与清除。五种响应方式集成测试：`notfound` 正文仿默认页且不含产品信息、`blank` 空体、`custom` 的可选状态码与沙箱 CSP（`default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; sandbox`）、默认方式的 403 不带 `Vary` 头、保存时清洗并报告移除内容。网关纯函数 8 项：前缀规范化、来源键与来源确认（仅管理员会话或管理员登录成功可确认，`same-site` 拒绝、无来源放行登录退出）、`gateway_origins.json` 的持久化与 16 项上限、网关客户端地址取 `X-Real-IP` 或最右 `X-Forwarded-For`、Cookie `Path` 与资源路径改写、`gately-base` 注入的 HTML 转义、按飞牛用户的限流键 `fnOS:<用户名>`；`listen_unix` 清理陈旧 Socket 并拒绝同名普通文件、权限 `0660`。

深度集成接线（386 项含新增）：管理监听改走自定义 accept 循环——accept 时经 `accept_action` 落实 `close`（直接断开）与 `drop`（共享 HoldSlots 池挂起，drain 即中止、in-flight 连接 3 秒窗口后取消），Serve 连接经 hyper-util auto builder 支持 WebSocket 升级与 h2 CONNECT 协议，每连接注入 `ConnectInfo`；`--gateway-socket`/`--gateway-prefix` 启用 0660 Unix Socket 的完整 serve 链——restore 以整体包裹方式生效（axum 0.8 的 layer 在路由匹配之后，前缀剥离必须包裹路由器，测试已钉住）、origin guard 确认并持久化来源、rewrite_response 改写 Location/Cookie/首页，网关路径跳过仅内网/安全入口/强制 HTTPS；`POST /api/login/fnos` 经 Socket 标记 + gatewaySSO + `X-Trim-*` 四条件签发管理员会话（已有会话保持、失败统一 403 不泄漏状态），`SessionCookies` 公开供二进制构建；访问入口路径时种植签名标记 Cookie，端到端验证「访问入口 → Cookie → 门禁开启 → 认证应答」全流程；真实进程冒烟覆盖双就绪日志、跨源 403、TCP 直连 `X-Trim-*` 一律拒绝。HTTPS 证书装配经 WP-31/WP-32 联调。诊断包（`GET /api/system/diagnostics`，仅会话）输出脱敏 JSON 预览：redactor 覆盖配置目录/主目录/主机名字面量、密钥键值对、认证头、bearer/basic 凭据、秘密命令行参数、MAC、长令牌与用户路径；地址折叠为方案/端口/IP 类别（CGNAT 单列），非公共域名替换为 `<domain>` 并保留公共服务白名单；配置 JSON 保留结构、枚举与时间键，动态键匿名化、数组截断至 100、其余字符串一律 `<redacted>`，账号与令牌文件永不读取（负向测试断言密钥、域名与真实地址不入档）。

### WP-36 L4 共用基础

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-net
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-gateway --lib l4::shared
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway tcp
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway udp
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p ferrumgate --test gateway acme::pebble -- --ignored
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 409 项工作区测试和 9 项本机 Pebble ACME 测试。`fg_net::ports` 的解析四例：混合写法保序展开（单端口、逗号列表、范围、全角分隔符）、非法输入区分空项/端口 0/越界/逆序范围（u32 先行解析使 0 与 65536 错误各异）、目标映射单目标复用与等长按位、collapse 去重排序合并连续区间。`quota` 五例：默认一半（第 6 条连接对同源 Full、另一来源仍成功）、豁免网段永不 Full、回环/内网/CGNAT/ULA 全豁免（复用 WP-14 的 is_internal 口径）、IPv6 按 /64 分组且 ::ffff: 映射与 V4 同组、许可 drop 释放与 10 秒告警节流。`openports` 两例：属主覆盖与空表撤销、快照读侧无锁（ArcSwap 旧代快照不随发布变化）。`source_rule` 五例：封禁 → 拒绝名单 → 白名单/黑名单 → 敲门的顺序（封禁胜过名单命中、敲门关闭时名单命中也拒绝）、实时注册表查询（同过滤器下清除封禁即放行，不重建）、mapped-V4 前缀缩减与聚合、逐清单错误命名、1024 项上限。`l4::shared` 七例（真实 socket 对）：半关闭保留（一端 EOF 后另一方向继续）、双方沉默时首次数据超时、任一方发言后不再受限、取消闭包排空返回 Killed、顺序拨号在第二监听器（静默但可连）成功、全部拒绝返回最后一个错误、PROXY v1 文本行与 v2 二进制布局（v4 28 字节/v6 52 字节）逐字段回读。

步骤 7 纯重构：tcp_forward 的私有故障转移循环、PROXY 头写入、CountWrites 与首数据 peek 全部替换为共用组件（stats 计数映射 bytes_out/bytes_in、FirstData::None 保持双侧等待语义、日志文案逐条复现）；forward_ports 的展开循环改为委托 `fg_net::ports::parse_ports`（SocketAddr 形 API 与 64 上限不变，既有单测不改地通过）；source_policy 删除 29 行重复的 `compile_networks` 改为重导出 `fg_net::source_rule::compile_networks`。三个消费文件净减 125 行，`tests/gateway/tcp` 12 项、`udp` 10 项、`fg-gateway` lib 18 项一个不改地通过。splice 式零拷贝记录为后续优化；订阅列表由 Web 服务写入 `fg_net` 注册表的句柄随 WP-26 接入。

### WP-34 端口转发对齐（模型与运行时基础）

```bash
RUSTUP_TOOLCHAIN=stable cargo test --locked --offline -p fg-gateway --lib portforward
RUSTUP_TOOLCHAIN=stable cargo test --workspace --locked --offline
RUSTUP_TOOLCHAIN=stable cargo clippy --workspace --locked --offline --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=stable cargo fmt --all --check
git diff --check
```

macOS arm64、Rust stable 1.100.0 上通过 439 项工作区测试和 9 项本机 Pebble ACME 测试。模型七例：零值设置规范化为上游默认（256/60/1024/5/60）、首数据超时 3600 钳制、缺失协议/监听/目标一次收集、目标端口数「1 复用或按位对应」、每来源默认零的契约、PROXY 拒绝 UDP 规则、重复 key 收集。编译五例：每来源默认推导链（规则 → 设置 → 一半下限 1）、跨规则错误一次收集、禁用规则跳过、按位目标映射（裸 IP 附加映射端口、固定 address:port 忽略）、空监听地址通配与空目标端口恒等映射。运行时两例：UDP 预算获取/释放、规则快照原子替换。routes 二十四例（完整 HTTP）：创建（客户端键保留、重复重生成）、无效创建 400 带问题清单且不持久化、复制后源插入、更新整体校验、单项与批量删除（缺失 404、空键 400）、排序（恒等跳过持久化）、启停计数、分组截断与 65 字符拒绝、设置 PUT 应用默认并钳制、未知字段 400、无效 JSON 400；提交顺序为 fg-admin 集合契约的镜像（持久化先行、内存快照随后、on_change 最后）。lucky 六例：三种安全模式的名单映射、自建规则按动作并入、不可导入项告警、键唯一性、camelCase 解析。

随后续增量：数据面 serve 循环接入 l4 Module（bind/accept/来源判定/拨号/管道）、WP-39 同批的 TOML 迁移映射与既有 tcp/udp/metrics 测试改生成新模型、Lucky 导入的路由接线。

数据面桥接与测试迁移（444 项工作区测试）：config::load 读取 TOML 旁的 portforward.json——parse FileConfig → 校验（问题以字段:原因清单失败）→ compile → 每条 CompiledRule 经其 serde 定义桥接为既有 TcpForward/UdpForward（监听主机+逗号端口表、逐监听目标行、上限与来源列表——既有 TOML 校验原样适用），追加到 TOML 转发之后并共用 MAX_LISTENERS/重复监听/UDP 会话数检查；serve、check 与 SIGHUP 重载同路径生效（重载仍拒绝监听/上限变更、放行来源策略更新）。tests/gateway/common.rs 增设 forwarding_json 助手（JSON 模型拒绝端口 0，:0 监听解析为预留的具体端口），tcp/udp/metrics 三套测试改由 portforward.json 构建转发、断言逐字节不变——唯二强制适配是秒级时间粒度（500ms → firstDataTimeout:1）与无 connection_lifetime 字段时主动 drop 客户端释放计数器；非法配置用例映射为 JSON 模型等价物（firstDataTimeout:4000、重复 key、目标端口命中自身监听、65 监听器超 64 上限）。

### 工作包状态核查与第三方登录评审

主方案和本地细化目录的状态已按运行入口及已有验收同步。运行日志、管理认证、令牌和全局设置有本地证据。进程装配、Web 数据面、证书和端口转发按现有实现标为部分实现或前置。上游配置模型、生产服务验收与跨包联调按各包记录跟踪。

- 已修正第三方登录密钥还原条件。更换客户端身份后提交旧遮蔽值会拒绝保存，原配置和提供方快照保留。
- 已修正 OAuth 配置切换中的登录记账。测试使用本地签名提供方，验证配置失效后的合法旧流程不会写入常用来源。
- WP-11 的 `fgate api-docs` 目前导出默认路由器，仅包含 `/api/openapi.json`。运行实例的目录由真实路由装配生成。CLI 目录对齐待处理。

本轮在 macOS arm64、Rust stable 1.100.0 上复跑并通过 208 项工作区测试、9 项本机 Pebble ACME 测试、工作区 Clippy、格式与 Git 差异检查。CLI 目录核查使用本机构建的 `fgate api-docs` 在临时目录生成并读回 OpenAPI 文件。

### 数据面交付记录

- 2026-11-25 在 macOS arm64、Rust stable 1.100.0 上通过格式检查、Clippy、4 项 Rust 单元测试、release 构建和 8 项 Rust 端到端用例。后者覆盖实际转发、路径与查询、逐跳头、连接复用、16 个并发客户端共 400 次成功请求、1 MiB 上传和分段下载、504、错误重载保留旧配置、排空、TLS SNI、上游证书校验与轮换。第 3 节的 curl TLS 验证也通过。
- 依赖已用注册表索引核对，当前 15 个直接 crate 均采用最新稳定版，传递依赖按兼容约束求解。重点版本为 Tokio 1.54.1、Hyper 1.13.0、rustls 0.23.46、Clap 4.6.10 和 TOML 1.2.3。rustls 0.24 当前发布的是开发预览，HTTP/TLS 适配器使用 0.23 系列。精确版本见 [Cargo.lock](../Cargo.lock)。
- Workspace 由 `ferrumgate` 和 `fg-gateway` 组成。C1 在 macOS arm64 上通过 workspace Clippy、5 项 Rust 单测、release 构建和 12 项 Rust 端到端测试。新增场景覆盖两跳握手校验、WebSocket over TLS、子协议、路由关闭后保留既有会话，以及连接名额、寿命和停机。
- C2 在 macOS arm64 通过 3 项独立 HTTP/2 端到端用例，覆盖两条并行 gRPC 流、双向数据、取消传播、请求与响应 trailers、TLS 上游、WebSocket 回落及 HTTP/1.1 普通后端。
- C3 在 macOS arm64 通过 workspace Clippy、6 项 Rust 单测、release 构建与 17 项 Rust 端到端测试。新增场景验证 2:1 权重、三次连接失败后的备用切换、冷却期边界及配置拒绝。
- 已接入主动 HTTP/TCP 健康检查。Web 服务已接入重定向、固定文本和静态文件。其余 C–J 功能、正式吞吐与尾延迟对照及 Linux/Windows 运行仍待验收。

- 本轮独立验证覆盖 HTTP/TCP 探测、固定文本、重定向、目录受限静态文件、通配域名/SNI 和 TCP 字节和 UDP 报文转发。

- 本轮 ACME 验证使用本机 Pebble 实际完成两次 HTTP-01 授权、签发及 HTTPS 握手。重启复用了账户与未过续期窗口的证书，临近到期的测试证书自动替换。公开 staging CA 与 DNS-01 分开验收。
- EAB 已通过要求绑定的本机 Pebble。首次注册并签发后，测试移除了 EAB 文件和配置，重启仍复用账户并成功续期。
- Cloudflare DNS-01 通过本机 Pebble 与 HTTPS API 模拟的端到端测试，覆盖通配证书签发、实际 TXT 查询、历史未确认记录清理、删除失败后的重启恢复，以及保留外部 TXT。公开 CA 和真实 Cloudflare 托管区分开验收。
- 证书档位通过本机 Pebble 验证。标准证书在档位变化时被重新签发为约六天的证书，保持档位重启后复用该证书。
- 本机 Pebble 验证 DNS-01 可经 CNAME 跨区签发。签发后改变 CNAME 再重启，网关依照持久化日志清理原 TXT，而新目标和其他记录保持原样。
- 已通过本机 Pebble 验证 CNAME 跨区后根据 SOA 阴性响应中的权威记录发现委托子区。HTTPS API 模拟确认只查询和使用该子区，重启清理不重新发现区域，旧显式日志仍可恢复。
- 本机 Pebble 通过 IPv4 与 IPv6 的真实 HTTP-01、短寿命 IP 证书签发、数值地址 HTTPS 握手及重启复用，同时覆盖 DNS 名与 IPv4 混合订单。公开 CA 的公网地址签发分开验收。
- 本机 Pebble 验证本地部署拒绝覆盖外部 current 文件、仍可使用已签发证书、重启部署、修复缺失链文件、私钥 0600 及续期发布新一代。

### WP-23 后端、负载均衡、健康检查与超时（大部分交付）

- 2026-11-27 交付三个增量（101fd2a、a830ed0、290a73d）：`web/upstream/` 模块（地址行 weight/backup、候选主→备→全主回退、被动摘除 3 次/30 秒、探测驱动恢复、加权轮询/随机/ip_hash/least_conn、至多 3 后端仅建连失败重试、主动检查参数对齐 1–3600/1–60/1–20/1–20 与 PROXY 协议强制 TCP 降级）与 `web/proxy/` 特性模块（后端/访客超时、头增删改、正则重写与重定向、CORS、身份头、按用户分流），全部纯逻辑 + 单元/性质测试。
- 管线接线：`Site` 新增 WP-23 全部字段，`ProxyRoute.options`（Box 聚合，TOML 路径 `Box::default()` 保持旧行为逐字节不变）承载按站点编译的身份头/重写/头改写/CORS/站点级响应头超时；`forward()` 先剥身份头（连字符/下划线双拼写防伪造），重写在转发前执行（重定向直答、内部重写保留 query），CORS 预检本地应答，Host 与转发头开关生效。9 组字段校验进入 `web/validate`。
- 与旧实现的默认值差异（迁移时需提示，建议采用新默认值）：现有连接超时 2 秒/响应头 30 秒（设置级）对应新模型的连接 10 秒/握手 10 秒/响应头不限（站点级可覆盖）；转发头当前为始终写（新模型 `forwardedHeaders` 可关）；`Host` 当前恒为目标地址（新模型 `useTargetHost=false` 保留访客 Host）。
- 测试：31 + 29 + 24 个新测试；fg-gateway 全量 188 lib + 3 集成；根 gateway e2e 68 通过（9 忽略）；Clippy 0 警告。
- 尚余（3b 增量）：建连失败重试接入 `forward()`（需小体积精确长度请求体缓冲重放；hyper `Incoming` 被 client 消费后不可重放，`Attempt`/`body_read` 标记逻辑已单测就绪）；四种负载策略替换 legacy 池选择（`Pool::from_site` 编译入口已就绪，尚未被 bridge 消费）；per-site TLS 客户端（`insecureSkipVerify`/`upstreamSniFromHost` 需按站点客户端，`disableKeepAlives` 需空闲池归零客户端组）；`sendProxyProtocol` 发送；访客读写空闲超时进服务循环；身份头写入（等 WP-24 Visitor）与按用户分流分派进 `dispatch`。

### WP-31 证书条目模型与多种来源（步骤 1-9 交付）

- 2026-11-28 交付三个增量（a3be4ac、2b25eeb、c04bf5d）。a3be4ac（步骤 1-3）：`ssl.json` 模型（`settings`、`certs[]`、`accounts{}`，条目含 key、remark、group、enable、source、acme、certFile/keyFile、fnosDomain、certPem/keyPem/issuerPem、mapping/deploys 占位、updatedAt、issuedProfile）与规范化校验（0 值取默认 30 天/24 小时、`shortLivedRenewHours` 钳 80、备注字符集 `^[A-Za-z0-9*_.@-]+$`、文件来源必填双路径、上传来源解析加密钥配对、ACME `keyType` 四值、空键与重复键回填 12 位小写十六进制），以及证书信息解析（DNS/IP SAN、签发者 CN 带 DN 回退、有效期、SHA-256 指纹）和 SNI 索引（精确表、一层通配按父域为键、IP 默认取到期最晚、名称归一化含大小写/尾点/IPv4 映射与方括号 IPv6）。
- 2b25eeb（步骤 4、6、7、9）：四种来源——acme/upload 读条目内 PEM（链中只有叶子时拼入 `issuerPem`）、file 按 FNV-1a 内容指纹做变化检测重读（内容不变沿用旧 `Arc`）、fnos 跟随 `/usr/trim/etc/network_cert_all.conf`（4 MiB 截断、域名小写去尾点、目录取 privkey+fullchain 或 privkey+cert、域名被删除后保留最后加载的证书并记为错误）；`CertProvider` 整体换索引并递增 `watch` 版本，热路径单次只读快照零分配；`SslState` 加载语义（ssl.json 缺失按默认、解析失败整个模块初始化失败、单条目失败不阻塞其他）；续期调度 30 秒首查、30 分钟一轮、失败 6 小时退避（三个时长可注入），`needs_renewal` 六类理由，`enable=false` 不签发不停服务，WP-32 签发钩子已标记；`CertSummary` 分类与 `ferrumgate_cert_days_remaining`、`ferrumgate_cert_expiry_timestamp_seconds` 两个指标。
- c04bf5d（步骤 5 接线）：TLS 解析器先查 ssl.json 证书池再回退 TOML/ACME（不装配证书池时行为逐字节不变，无 SNI 仍禁用会话恢复）；`config::load` 从 TOML 旁读取 ssl.json 并把证书池交给 TLS 装配；进程级续期调度器每轮取当前代证书状态、随 drain 关闭——重启/停机 e2e 曾抓到调度器悬挂导致排空等待，改为挂到 drain 后修复。
- 接口摩擦：rustls 0.23 的 `CertifiedKey::from_der` 内建密钥匹配，配不上的私钥在装配一步即报「证书与私钥无法装配」，`keys_match` 退为二次确认；索引测试夹具不能用伪造链——`from_der` 需解析叶子证书提取公钥，假链被证书校验拒绝，最终内嵌真实自签证书与配对私钥（`fixture_key.pem`）；fnos 登记表格式没有上游 `fnos.go` 快照可核对，按宽松假设解析并在源码逐条注明，待上游快照核对。
- 测试规模：certs 模块 46 个测试；fg-gateway 全量 245 lib + 3 集成；根 gateway e2e 68 通过（9 忽略）；Clippy 0 警告。
- 尚余：步骤 8 集合与设置接口（`/api/ssl/*`，权限域 `ssl`）与步骤 11 收尾；WP-32 在 `needs_renewal` 命中点接入真实签发流程；WP-33 证书映射与部署目标；自检缺失清单接线（`cert.ok`/`expiring`/`expired` 分类已有，按实际访问域名逐个判断站点覆盖待接运行时）。

### WP-90 定制构建（步骤 1-4 交付）

- 2026-11-28 交付 f582f1e + 1f64639。`features.toml` 成为模块清单唯一来源：27 个模块（核心 3 + 可选 24）、6 分组、requires（backup→storage、webservice→ssl+waf）、三语 title/desc、3 个语言档位（all 10 语言、cjk-en、zh）、3 个预设（minimal/router/nas）、19 个发布目标。`cargo xtask modules gen` 从它确定性生成三产物——根 Cargo.toml 的 `[features]` 段与可选模块依赖、`crates/fg-core/src/features.rs` 编译期常量、上游同格式 `modules.json`——连跑两次字节一致；`modules resolve` 补齐 requires 多级依赖、输出 Cargo 参数与 sha256 组合键（金标准向量已固定）；`modules check` 校验清单 ↔ 生成产物 ↔ 根 features ↔ 已实现 crate 四者一致。
- 已定偏差（写回 WP-90 §8 注记）：gen 只为 workspace 中实际存在的 crate 生成 `mod-<id>` feature（当前实现 guard、cron 两个），check 把清单中有、crate 不存在的模块报 planned 而非错误；resolve 在选择集含未实现模块时直接报错。fg-core 的 build.rs 最小声明新顶层小节使清单继续可解析；每个 mod-*/lang-* feature 转发 `fg-core/...`，`features::built()` 因此观察最终构建配置（str 匹配非 const 稳定，门控为普通函数；生成数组带 `#[rustfmt::skip]` 保持再生成幂等）。
- 测试规模：xtask 26 项（manifest 6、resolve 8、gen 6、check 3 等）；fg-core 全量回归通过；Clippy 0 警告、fmt 干净。
- 尚余（P6）：语言档位裁剪嵌入文案与 fg-ui 清单、运行时 absentModules 行为、六种构建矩阵验收、size-baseline、fg-gateway 拆分。

### WP-37 自动放行防火墙（库实现交付）

- 2026-11-28 交付 0a55ca1。`fg_net::fwopen` 单文件承载上游 internal/fwopen 的职责拆分：实例标识（配置目录 SHA-256 短哈希，文件内自实现避免引入 sha2）与启动清理、`Group` 按 key 登记期望放行（后台线程按登记顺序串行写、与在途写互斥的 `clear_all`）、`for_listen` 端口计算（双栈/v4/v6、绑定地址限定 daddr、回环不放行、HTTP/3 同号 UDP、区间合并、规则带 `ferrumgate-open:` 注释）、30 秒对账严格照上游 diff 算法（他实例规则只标记不动、legacy 旧注释迁移、空闲链不增删）。Linux 后端探测 nft/iptables/ip6tables（含 iptables-nft 识别与内核无 nf_tables 时的 legacy 专用链回退、群晖 PRIMITIVE_INPUT、iptables-save 解析），命令以参数数组 + 10 秒超时执行；非 Linux 编译为显式 unsupported 空实现。
- 测试规模：35 个单元 + 5 个集成（全部 `{主题}_{行为}_{预期}`）；另以 `--target x86_64-unknown-linux-gnu` 交叉 clippy/check 验证 Linux-only 路径并修复 9 个仅 Linux 可见的编译错误。fg-net 仅新增 `serde_json` workspace 引用（解析 `nft -j` 输出）。
- 尚余：步骤 8 监听接线（web/pf/protoroute 各持 Group，监听成功后 `want`、停止时 `clear_all`，`Deps.fw_open` 注入）、步骤 9 Linux 网络命名空间真机验证、DESIGN/EXECUTION 的模块章节、与 WP-51 的命令执行封装共用。

### WP-50 统一封禁表（核心与 fg-guard 交付）

- 2026-11-28 交付 512477a。`fg_net::banlist`：`BanKey`（裸 IPv6 聚合 /64、v4-mapped 还原、显式 CIDR 保留）、递增封禁（30 天窗口内翻倍至策略上限；默认 3600 秒、默认上限 7 天、可配最大 365 天）、32768 上限淘汰（先到期后最早临时自动；永久与手动不淘汰）、白名单与内网忽略（默认含回环/链路本地/100.64/10/ULA）、登录免封（仅免 trap/scan，24 小时、1024 上限）、手动封禁拒绝回环目标、ArcSwap 无锁 `is_banned` 热路径、`guard/bans.json` 持久化（0600、tmp+rename、2 秒合并延迟保存；fg-net 不引 serde_json，手写编解码器）、RFC 3339 手写模块。设计稿的 EventBus/anyhow 依赖改为 `BanHooks` 回调与 `io::Result`（fg-net 依赖边界不可扩，语义不变）。
- `fg-guard`：guard.json 设置（enable/firewall 占位〔WP-51〕/时长参数/ignorePrivate/ignoreList）、`GuardService` 门面（`guard.banned` 事件、`table()` 共享句柄）、`/api/guard` bans/settings/status 集合契约路由、容量自检（>90% 警告）、`fg_core::module::Module` 入口（ID=guard，drain 后 flush）。
- 测试规模：fg-net 16 单测 + 6 集成、fg-guard 8 单测 + 7 集成，共 102 项相关用例全绿；Clippy -D warnings、fmt 干净。
- 尚余：根进程接线（REGISTRY/管理路由/自检/登录免封/本机 /64 收集/`Deps` 注入）、WP-51 nftables 集合同步（settings.firewall 占位）、WP-52/53 的 trap/scan/jail 生产者、WP-26 调用点切换；`is_banned` 的 CIDR 兜底线性扫描与上游一致，必要时 WP-51 后加前缀索引。

### WP-62 计划任务（完整模块交付）

- 2026-11-28 交付 cfe06a0。`fg-cron`：cron.json 模型（上游无 settings）、调度引擎（5 段、6 段含秒、`@every`/`@daily` 等描述符、dom/dow 双受限 OR、位掩码推进、周日 0/7 别名、中文 describe）、运行时（每启用任务一个独立 CancellationToken 循环、重叠触发记「已跳过」、错过的触发不补偿〔上游语义〕、generation watch 重载循环、drain 后 30 秒期限等在途）、命令执行（`sh -c`、env 注入 `FERRUMGATE_TASKNAME`、600 秒保护超时〔上游无字段，FerrumGate 自有常量〕、输出截 4000 字符）、HTTP 任务（reqwest，2xx 且 successContent 命中、insecureSkipVerify、超时默认 30 秒上限 600 秒）、每任务 20 条内存历史、`/api/cron` 12 个操作按集合契约（run 同步等待、失败回 500 输出摘要）。
- 测试规模：40 项（lib 27 + exec 8 + runtime 5）；外部命令替身用 rustc 现场编译的 Rust 小可执行文件夹具（约定禁 shell 脚本）；Clippy -D warnings、fmt 干净。
- 尚余：REGISTRY/bootstrap 接线、fg-logging 补 `Cron` 来源变体（当前 tracing 目标落到 System）、HTTP 出站换接 `Deps.http`（WP-14 的 OutboundHttp）、全局时区注入（WP-07）、Windows `.bat` 分支按文档实现未本机验证。

### WP-41 DNS 提供商适配（步骤 1-6 交付）

- 2026-11-28 交付 d542b19。fg-dns 核心机制：`DnsProvider` trait + 能力一致性注册宏（声明 ACME 能力必须提供 `TxtRecords` 实现，编译期保证）、`UpsertAction` 与上游语义一致、八类 `ProviderError`（含 i18n 键与密钥脱敏）、`OutboundHttp`（hyper-util + webpki 根、20 秒默认超时、4 MiB 响应上限、不跟随重定向、日志只记 method/host/path/status）、七类错误经本地假服务器逐一验证、删除流程纯函数（A/AAAA 地址折叠含 v4-mapped、TXT 去引号、CNAME 尾点）、TXT_TTL=600、Go 兼容转义的 simple 骨架、35 个内置多级后缀的拆分表（未收录后缀回退最后两段，可在配置显式指定主域名）、自定义回调渲染器。
- 第一批 9 个适配项全部带契约测试（方法/路径/认证头/请求体逐字段对照上游测试样例，55 项契约断言）：cloudflare、dnspod/dnspodcom、duckdns、dynv6、porkbun、callback、gandi、bunny。
- 已核实偏差（写回 WP-41 文档注记）：文档「37 项」与契约表实际 36 行不符，`ALL_NAMES` 按契约表 36 个名称收录；cloudflare/dnspod/dnspodcom/porkbun/dynv6 的能力标记按上游源码为准（均支持 TXT 增删），与 §3.3「Cloudflare/DNSPod 的 ACME DNS-01 即可用」一致。
- 测试规模：116 项（单元 61 + 契约 55）；Clippy -D warnings（含 no-default-features）、fmt 干净；每提供商一个 `dns-*` feature，default 为空、测试自依赖启用全部。
- 尚余：步骤 7 签名工具（SigV4/TC3-HMAC-SHA256/阿里云 RPC/华为云 AK/SK/OVH 三步）、第二三批 28 项、与 WP-40/WP-32 的联调（`Deps.http` 换接 fg-net 出站策略）、`credentials_extra_masked_for_readonly` 随 WP-11 脱敏约定。

### WP-91 持续集成（第一梯队交付）

- 2026-11-28 交付 1e7377b。`.github/workflows/ci.yml` 四个 job（fmt / clippy / test / modules-check）全部经 `cargo xtask ci <job>` 单一代码路径（本地与 CI 同命令）；最小权限（contents: read、persist-credentials: false）、按 job 超时、分支级并发取消、按 Cargo.lock 键控的依赖缓存、actionlint 以固定 SHA 安装。dependabot 周更 cargo 与 actions（docker 待 WP-92 有 Dockerfile 后启用）。xtask 新增 ci 规划器：job 目录与外部环境要求、八变体构建矩阵（六种构建 + 两个语言档位，预设经 modules resolve 展开）输出 workflow-ready JSON、Pebble/网络测试等后续 job 的环境探测。40 项 xtask 测试（含工作流内容断言）；本地已跑 actionlint 与 YAML 校验，runner 实际行为待首跑验证。其余 job（supply-chain、msrv、cross、ui/e2e/pebble）随 WP-92/32/80 接线。

### WP-42 STUN 穿透（第一梯队交付）

- 2026-11-28 交付 3d8ddde（另 d990517 修复 7c38e40 引入的重复 BootOnly match 臂，恢复工作区 -D warnings 门）。fg-stun：RFC 5389 binding 编解码（XOR-MAPPED 优先、MAPPED 回退、双地址族、RFC 5769 线格式向量、TCP 自定界帧、2048 上限）、客户端（窗口内一次重传、按序服务器回退、同 socket NAT 一致性判定）、映射保持运行时（每规则独立 CancellationToken、ArcSwap 只读快照输出面、`ferrumgate_stun_*` 指标、`stun.changed` 事件、autoFirewall 经 fwopen Group 放行、drain 30 秒期限含 clear_all）、18 个操作口径的管理接口。45 项测试全部走本地假 STUN 服务器（UDP+TCP）。UPnP/NAT-PMP、内置转发、webhook/脚本通知、selfcheck 与 Lucky 导入随后续梯队。

### WP-41 DNS 提供商适配（步骤 7-8 交付）

- 2026-11-28 交付 b77de59。`src/sign/` 五套请求签名：AWS SigV4（官方 get-vanilla 套件向量）、腾讯云 TC3（官方文档哈希链 + 交叉验证签名）、阿里云 RPC HMAC-SHA1（官方示例向量）、华为云 SDK-HMAC-SHA256、OVH 三步签名，另有 BCE（百度云）签名随提供商实现；全部纯函数、时间戳由调用方注入。第二批 12 家提供商带契约测试（假服务器端按同算法重算比对签名）：tencentcloud、huaweicloud、alidns、route53（SigV4+XML）、edgeone、aliesa、baiducloud、trafficroute、dnsla、gcore、desec、vercel；能力标记与上游注册表一致（route53 仅 TXT 无删除），注册宏编译期断言。fg-dns 全量 190 项测试（74 新增）、双 clippy 口径零警告。第三批 16 项（含 ovh 提供商本体）随后续梯队。

### WP-40 动态域名（完整模块交付）

- 2026-11-28 交付 bf7a5ad（根注册与 lock 随对方会话的 WP-39 提交先行入库）。fg-ddns：ddns.json 模型、IP 来源（URL 按请求地址族钉住拨号、网卡地址、命令来源带超时与截断、停用地址替换表）、`{ipv4Addr}/{ipv6Addr}/{STUN_规则_IP|PORT|ADDR}` 变量展开、webhook 通知（URL 位置变量编码、successContent）、远端记录映射（Cloudflare proxied TTL 1、备注长度上限、删除语义复用 fg-dns pick_targets）、调度器（300 秒检查 / 3600 秒强推 / 失败退避封顶任务周期、RateLimited 取 Retry-After、stun.changed 即时同步）、批量添加解析（按行号报错、去重）、21 个管理操作、match/mismatch/unresolved 自检。66 项测试走本地假服务器与假提供商。根进程接线、指标与 OutboundHttp 迁移（ip_source/webhook 获得自定义 DNS 与更新代理）随后续接线批次；`Deps::delete_remote` 建议由 fg-dns 暴露顶层便捷函数后简化。

### WP-51 防火墙同步（核心交付）

- 2026-11-28 交付 cc19fa0。fg-guard/src/firewall 把 BanTable 镜像进系统防火墙：nftables `table inet gately`（ban4/ban6 带内核超时集合，IPv6 自动封禁按 /64 网络地址入集并以掩码 saddr 匹配；deny4/deny6 interval 集合吸收重叠手动网段；prerouting 链按文档顺序放行 lo/回复流量后注释计数 drop）+ 内核无 nf_tables 时的 iptables legacy + ipset 回退（mangle GATELY_PRE 链、hash:ip/net 集合、restore -exist 批量写）。引擎增量对账：banned 钩子毫秒级唤醒、10 秒轮询、到期前 10 分钟重推、结构检查缺失即全量重写并折叠计数器基线、连续 3 次写失败降级为应用层封禁并 300 秒退避重试、停机有界等待内先清空集合。状态经 `/api/guard/status#firewallSync` 与 `GET /api/guard/firewall/rules` 暴露，自检增 guard.firewall 项。40 项新增测试（fg-guard+fg-net 全量 142 无回归）；clippy -D warnings、fmt 干净。**未在真实防火墙验证**（按 §7 要求标注）：建议在带 NET_ADMIN 的网络命名空间按 §8 顺序验证并先确认带外恢复手段。WP-53 的 redir/trap 集与 WP-54 的 knock 表随后续包扩展同一张表。

### WP-68 通知中心（完整模块交付）

- 2026-11-28 交付 7934208（并发会话已暂存的 WP-39 增量 src/lib.rs、migrate_toml、tests/gateway/common.rs 因共享 index 一并入库，已验证自洽可构建）。fg-notify：14 种渠道（webhook/telegram/bark/ntfy/gotify/pushover/discord/slack/serverchan/pushplus/wecom/dingtalk/feishu/email，业务返回码逐一检查，钉钉/飞书 HMAC-SHA256 签名以 RFC 4231 向量校验）、规则分发（事件通配与级别过滤、静默窗口去重、模板渲染含 URL 位置变量编码）、重试时间线 10s/30s/60s 后每 60s（默认 3 次上限 10）、耗尽入 `notify/pending.json` 补推队列（每渠道 100 条、0600 原子写、默认 24h 保留）倍增退避补发、全局+渠道级代理（follow/direct/updateProxy/custom；http CONNECT 与 socks5；SMTP 走同隧道，错误中密码一律脱敏）、28 个管理操作 + 测试发送 + 历史与待补推视图。74 项测试走本地假服务器（自签 TLS/假代理/假 SMTP）；clippy -D warnings、fmt 干净。渠道请求格式按各服务公开 API 实现（仓库内无上游快照对照，文件头已注明来源）；SMTP 仅 AUTH PLAIN。文档 §4「rules 各有 secrets」与总数 32 冲突，按 32 实现（rules 不带 secrets）并已在 routes.rs 注明。根进程接线与 `Deps.update_proxy`/`server_language` 注入随后续接线批次。

### WP-43 托管程序基础设施（核心交付）

- 2026-11-28 交付 a8e58de（根注册 fg-notify/fg-proc 成员、mod-notify feature、tar/zip 依赖、lock 与 gen 产物同笔落地）。fg-proc：`Proc::open` 维护 `<config>/bin`（0700、fsperm 保护）；安装器按规格解析发布 → 512 MiB 上限带进度下载（HttpGetter 注入，fg-net OutboundHttp 就绪后接自定义 DNS 与更新代理）→ SHA-256 校验（摘要文件或告警）→ 安全解包（穿越/绝对路径/符号链接/条目数/总量上限负向用例齐全）→ 运行确认 → 原子替换失败还原、保留 3 个旧版本；AutoChecker 每 12 小时发 `program.update`。监督器 SIGTERM→5 秒→SIGKILL（rustix，保持 forbid(unsafe_code)）、1s→60s 退避（稳定 30 秒重置）、输出清洗分级（frp/cloudflared 级别、URL 打码）、进程登记表不含参数与环境。45 项测试（rustc 现场编译夹具 + 本地假 HTTP 服务器真实 tar.gz 字节流）；clippy -D warnings、fmt 干净。Tailscale 等静态包清单 URL 与资产命名待各托管模块（WP-44/45/46/66）接入时对照上游发布页复核；fg-logging 进程日志来源变体与 CPU/RSS（WP-69）随后续接入。

### WP-41 DNS 提供商适配（步骤 9 交付，全量 36 项）

- 2026-11-28 交付 ba572e1。第三批 15 家（批次表实际 15 项，9+12+15=36 与契约表一致）：ovh（三步签名 + 时钟注入消除跨秒抖动、写入后强制 refresh）、ns1、cloudns、namecom、namesilo（XML reply.code、key 泄露防护）、spaceship（整域 PUT 按类型决定 force）、rainyun（线路代码）、nowcn/eranet/tnethk 三家共用 HMAC-SHA1 客户端（假服务器端重算签名比对）、hipmdnsmgr、godaddy、dynadot/namecheap/dyndns2（仅更新）。ovh 与 godaddy 的能力标记按上游注册表核对为 TXT+DEL（契约表原标注较保守，已在文件头注明）；能力断言扩至全部 36 家。fg-dns 全量 236 项测试（连跑 4 次稳定）、双 clippy 口径零警告。**WP-41 实现层收尾**：尚余步骤 10（与 WP-40/WP-32 的根进程接线联调，届时核对 dyndns2 的 UA 覆盖）与 DESIGN/EXECUTION 的提供商清单章节。

### WP-39 迁移现有 TOML 配置（步骤 1-9 交付，2026-11-28）

- `fgate migrate --config <toml> --dir <dir> [--force] [--report]` 端到端可用：读取（仅 schema_version = 1）→ 纯函数转换 → 写入（目标目录须全新/空，--force 先备份，ssl.json 0600）→ 模型级自检 → 失败回滚；源文件永不改动。
- 转换覆盖：server 段 → 监听器（保护值固化 5s/30s，显式超时保留、未配置按新默认并在报告说明）；[[routes]] → 站点（backends 权重/备援行、health 一一对应、response 三型、文本 statusCode）；[[certificates]]/​[acme] → ssl.json（file 来源 + acme 的 camelCase 参数、小时→天向上取整、DNS-01 → challenge/credentials）；TCP/UDP 转发 → portforward 规则（dial 取最大、UDP 会话求和）；ferrumgate.json 携带 disabledModules/shutdownTimeoutMs/upstreamCaFile。
- 运行时双形态：serve/check 接受 TOML 文件或配置目录（dir_config 装配器：首个启用监听器、webservice.settings.enable 开关、ssl.json 证书池直供 TLS 解析、legacy 保护值固化、connection_lifetime 保留 300s）。
- 测试切换：integration 套件经迁移目录运行（断言零改动）——11 个 migrate 单测 + 根 e2e 68 全绿。5 个场景显式留在 legacy 路径（replace+reload、websocket=false 拒绝、SIGINT 截止期、模块停用开关、证书轮换重读——均为 legacy 运行时专属语义，待 locations/身份头/WP-32 落地后迁移）。
- 迁移套件抓出的真缺陷：connection_lifetime=0 使连接瞬时过期、webservice.settings.enable 被无视、TCP 健康检查误带 path、Site Default 与 serde 语义分叉（enable/forwardedHeaders）、文本 statusCode 缺失、桥接 WS 恒禁、tls::load 守卫误拒目录形态、ferrumgate.json 空对象丢全局。
- 剩余：locations（前缀路由）落地后迁移剩余 5 个场景并移除 TOML 路径（serve --config 保留提示语一个版本）；README/样例更新随移除一起交付。

### WP-42 STUN 穿透（后续梯队交付，模块收尾）

- 2026-11-28 交付 707b26e。UPnP IGD：SSDP 发现（upnpGateway 单播 + 组播、设备描述 XML 按服务优先级解析、controlURL 强制指向网关本机否则拒绝〔§8 安全要求〕）、SOAP Add/Get/Delete 映射（错误 725 自动回退永久租期、删除前经 GetSpecificPortMappingEntry 校验归属、强制 no_proxy）、多层 NAT 判定（网关 WAN IP ≠ STUN 公网 IP 时只映射通道端口）；NAT-PMP 按 RFC 6886（250ms 起倍增重传、7200 秒建议租期半租期刷新）；运行时自动维护映射（端点变化跟随、停止规则删除映射、5 秒优雅清理）；通知按文档语义（webhook 每次成功或仅变化、脚本 30 秒上限 + 环境变量、事件仅变化/首次）；selfcheck 三项（module/rules/network，CGNAT 检测排除 tun/wg/utun 等虚拟网卡）。fg-stun 全量 70 项测试（+25）、fg-net 87 项无回归。UPnP/NAT-PMP 位置按文档 §3.1 放 fg-stun/src/upnp/（fg-net 零改动）。**跳过项**：内置转发（步骤 9）待 L4 数据面落地后在 channel socket 上接管（record_connection 计数钩子已预留）；SSDP 组播收包与真实 NAT 穿透按 §8 留待真实 LAN 验证。**WP-42 实现层收尾**：尚余 DESIGN/EXECUTION 模块章节与转发接线。

### WP-46 Cloudflare Tunnel（完整模块交付）

- 2026-11-28 交付 5e8f7f5。fg-cloudflared：token/quick 双模式隧道经 fg-proc 监督运行（`TUNNEL_TOKEN` 只进环境变量、quick 模式从进程输出解析 trycloudflare 地址、退出即重启、drain 有界停止）；ingress 编辑器经注入的 FetchFn 读写远端隧道配置（最长后缀 zone 限定本账号、proxied CNAME 同步、8 MiB 响应帽、版本并发核对 409、local 源需 force、只替换 ingress 键保留其他远端字段）；安装管理（check/rollback/backups）、settings 携带二进制与版本、reset 停全部隧道保留程序。23 个操作按集合契约；token 四种 base64 变体解析与脱敏。66 项测试（rustc 编译的 cloudflared 夹具 + 假 Cloudflare API 服务器）；clippy -D warnings、fmt 干净。**已定偏差**：crate 零网络直连（骨架中的 fg-net 依赖移除），Cloudflare 出站经注入通道在装配层包装——若改为 CfClient 直持 OutboundHttp 需同步更新 WP-46 §3.1；ingress 版本用 JSON 数字（对齐 Cloudflare API 线格式）；`/api/cloudflared/settings` 的 session-only 由 fg-admin 接线层执行；真实 trycloudflare 隧道未验证（§7 允许标注）。根进程接线与 fg-logging 日志来源替换随后续接线批次。

### WP-54 单包授权与放行（核心交付）

- 2026-11-28 交付 40e2508（aes、md-5 加入 workspace 依赖）。fg-knock：fwknop 兼容 SPA 解码流水线（prefilter → 全密钥集 HMAC → AES-256-CBC 解密〔手写 CBC、EVP_BytesToKey MD5 派生、Salted__ 框架〕→ 字段解析），密码学路径用 OpenSSL 4.1 实测生成的固定向量端到端锚定（并绕过 OpenSSL 4 不再输出 Salted__ 标记的行为）；纵深防御：每 /24、/64 令牌桶 + 全局 HMAC 单位预算、（凭据指纹，随机数，时间戳）重放缓存且拒绝早于进程启动的报文、被封禁来源直接丢弃而命中来源经 trust_login 盾护。授权登记表 ArcSwap 无锁 admitted、single_addr 撤销、规则编辑撤销范围表、容量上限；knock.opened/knock.failed 事件（失败仅 TCP 通道、5 秒节流）；开窗/关窗经注入钩子（每规则 CancellationToken+定时器、重复敲门重排）；16 个操作（规则集合、secrets 明文、授权撤销、防火墙视图、status）与四项自检。85 项测试（UDP/TCP 套接字直发 + 真实 HTTP）；clippy -D warnings、fmt 干净。**遗留**：真实 fwknop 客户端互操作夹具待 brew 安装后补；防火墙拦截本体（gately_knock 集合）属 WP-51 扩展；网页登录授权（GrantSource::Web）随 WP-26 与 fg-core knockgate 提升（fg-knock/src/grants.rs 已按可搬迁语义实现）。

### WP-45 Tailscale、NetBird 与 EasyTier（完整交付）

- 2026-11-28 交付 5f07085。三个结构对照的托管模块（各 lib/model/validate/args/status/runtime/routes）：实例按指纹（分组/备注/enable 不参与）只重启受影响者、冲突实例「排后者不启动并显示原因」、drain 15 秒有界停止、reset 停全部→注销→恢复默认配置（保留已装程序）；**密钥一律走环境变量**（TS_AUTHKEY/NB_SETUP_KEY/ET_NETWORK_SECRET，快照断言）；状态解析字段白名单（nodekey/网络密钥不读不转发，有「输出不含密钥」断言）。NetBird 附加外部内核实例检查、<0.75 的 SOCKS5 告警与登录链接刷新；Tailscale 内核模式遇 nf_tables 主机注入 TS_DEBUG_FIREWALL_MODE=nftables；EasyTier rpc portal 钉在回环 + 白名单、拒绝 extra args 里的网络密钥。操作数对齐上游（28/28/27 含通用日志）；安装接 fg-proc Installer，装毕经 on_installed 自动重启运行中实例。79 项测试（rustc 现场编译的多调用替身二进制，auth 标记/状态 canned JSON 内含密钥样串验证不泄露）；clippy -D warnings、fmt 干净。**移交项**：settings 的 session-only 由 fg-admin authorize 层落实；真实二进制联调（记录版本与结果）待实机；字段名对照上游 config.go 无快照可读，按文档形态 + 官方程序接口设计。

### WP-91 持续集成（步骤 5 交付：supply-chain job）

- 2026-11-28 交付 3780eae。deny.toml 按实测许可证清单逐项列出（每条注明覆盖的 crate 族）：Apache-2.0/MIT/ISC/BSD 三档/BSL-1.0/0BSD/Unlicense/Zlib/Unicode-3.0，另加 webpki-roots 的 CDLA-Permissive-2.0、webauthn 族的 MPL-2.0、UEFI 目标 r-efi 的 LGPL-2.1-or-later、cap-std Windows 栈的 Apache-2.0 WITH LLVM-exception；来源限定 crates.io；重复依赖保持信息性（与 `cargo tree --duplicates` 并行）；yanked 直接拒绝。xtask supply-chain job 依次跑 cargo-deny（--locked 为全局旗标）与 cargo-audit，工具缺失时说明跳过（CI 固定安装 cargo-deny 0.22.2 与 cargo-audit 0.23.0 并缓存 advisory 数据库）。licenses/bans/sources 三项已用真实工具本地验证通过；advisories 因本机 GitHub 不可达留待 CI 首跑验证。41 项 xtask 测试（新增工作流内容断言）。剩余 job：msrv（仓库未声明最低工具链）、matrix/each-feature 的 CI 接线、cross/x86/ui/e2e/pebble/openwrt（分别随 WP-92/65/80/32）。

### WP-24 站点认证：基本认证、网页认证与共享用户（大部分交付，2026-11-28）

- 三批交付（2721137、d8004ab、454119f）：`web/auth/` 十个模块——站点用户（明文→bcrypt、掩码按位置/用户名沿用、72 字节上限）、共享用户（不可变 id、SSO 域点分边界最长匹配与嵌套拒绝、常量时序校验含未命中占位、凭据指纹 HMAC 密码+TOTP）、签名会话（`gately_site_<sha256[:6]>` 绑定监听器/站点、`base64url+HMAC`、7 天、Site/Sso 作用域、一次性令牌防重放）、校验预留（每来源 8 并发/64 排队先于 bcrypt、15 分钟 10 次锁死、IPv6 /64 归一）、基本认证（三级判定）、TOTP 步（RFC 6238 向量）、自助改密（8–128 字符、60s 冷却、改密即失效会话）、登录页（全上限校验 + 默认样式渲染快照 + HTML/CSS 转义）。
- 管线接线：`/__gately_auth` 保留路径在任何站点路径下由认证器应答（登录页/登录提交/两步验证/退出）；web 会话先行、Basic 兜底；未认证浏览器 302 登录页、非浏览器 401；同源表单校验与 safeNext 防开放重定向；跨站 Cookie 按站点 key 绑定天然隔离。
- 模型：settings 增 authSecret/authUsers/ssoDomains/autoBanSeconds，站点增 basicAuth/webAuth/users/sharedUsers/loginStyle；桥接校验「基本认证至少一个用户」「网页认证需用户或共享用户」。
- 测试：auth 模块 54 单元 + 6 管线集成（basic 允许/拒绝、登录全流程含跨域拒绝、safe_next_only、跨站 Cookie 隔离、TOTP 步含令牌重放拒绝、保留路径旁路路径规则），fg-gateway 全量 309 lib + 68 e2e，clippy 0。
- 尚余：dir_config 装配生产 Authenticator（with_authenticator 已就绪）；bcrypt 校验移入阻塞线程池；站点用户凭据指纹；SSO 父域 Cookie（Authenticator 需 ssoDomains 输入，随 WP-25）；auth.banned 事件接 WP-26 封禁表；登录页其余 9 种样式资产（WP-86）。

### WP-55 WAF 实例与站点集成（引擎层第一梯队交付）

- 2026-11-28 交付 9909249。fg-waf-engine（纯引擎，无 tokio、全借用零拷贝）：请求模型（headers 切片引用 + 主体摘要，默认送检 12.5 MiB 可钳制）、规则集 JSON（camelCase、四种互斥匹配形态：单条件〔negate/大小写不敏感〕与 all/any/not 嵌套）、8 字段 × 6 运算符（regex/contains/equals/prefix/suffix/ipIn〔仅 clientIp，IP/CIDR 列表〕）、allow/deny/count 动作（首 deny 生效、allow 短路、count 继续计数）。compile() 校验全部启用规则并收集所有错误（停用规则整体跳过便于 UI 保存）、预编译正则与 IP 集、上限集中（512 规则/深度 8/4096 字符/1 MiB 编译体积/1024 条目）；不可变 Compiled 经 ArcSwap 发布，每请求一次快照、命中前零分配；热重载失败保留旧快照。事件复用既有 `waf.blocked` Kind（fg-core 零改动），经集成层钩子发布；`ferrumgate_waf_*` 指标含总量/每规则命中/编译错误。63 项测试（UTF-8 截断不 panic、Unicode 折叠、IPv6 前缀等）；clippy -D warnings、fmt 干净。**后续梯队**：SecLang/CRS 解析、五阶段事务与异常评分、请求体解析器、libinjection、正则预过滤（E1-E11）；站点管道接线与管理接口（fg-waf 模块 crate）随集成层交付。

### WP-52 日志规则与 jails（完整交付）

- 2026-11-28 交付 7d99852。fg-guard 的 jail 引擎：七类来源（文件 tail 带轮转/copytruncate/删除重建处理、journalctl -f、命令带退避重启、docker 留 DockerFollow trait 待 WP-60、事件总线订阅、web 路径、TLS 握手失败）× 17 个预设模板（全部可编译并过校验）；`<HOST>` 命名捕获（IPv4/方括号 IPv6/裸 IPv6/::ffff: 映射形）；滑窗计数按 /32 与 /64 聚合、50000 上限按活跃序淘汰；达阈值即 `ban_auto`（来源 `jail:<key>`）→ 经既有钩子直入 WP-51 防火墙镜像；白名单/ignorePrivate/已封禁不计。web 探测（正则或分段通配、默认 404/403/444、trusted_user 不计）与 TLS 八类失败经 ProbeSink 供 WP-21/28 在请求结束/握手失败时调用。12 个管理操作 + jails 汇总进 /api/guard/status。122 项测试（67 新增、零回归）；clippy -D warnings、fmt 干净。**已核实偏差**：预设数量文档三处矛盾（16/18/17），按 §3.3 表 17 个实现并断言 ≥17；8 个非 Gately 预设的 filter 按 fail2ban 惯例 RE2 写成，待上游快照核对。**接线点**：`ProbeHub::new(engine)` 交 WP-21/28；docker 源保存即 400 直到 WP-60 调 `engine.set_docker`。

### WP-44 frp（完整模块交付）

- 2026-11-28 交付 772cfc0。fg-frp：frpc/frps 实例经 fg-proc 监督运行，配置渲染为 frp 0.52+ TOML（字段逐项对照 frp 源码 pkg/config/v1；QUIC 调优默认与上限集中）；reconcile 只重启渲染配置变化的实例、drain 15 秒有界停止、0600 配置落盘、密钥输出脱敏。frps 登录检查端点实现 frp server-plugin 协议（拒绝名单 → 常量时间 token → 黑白名单含订阅 IP 集），已登录 frpc 来源登记为 10 分钟可信并学习远端端口为开放端口（4096 上限）；代理地址按类型映射（http/https 回退 frps vhost）。INI 与 TOML 导入上报被忽略字段、新实例默认停用。45 个操作按集合契约；自检报告冲突与重复。51 项测试（rustc 编译的 frpc/frps 夹具 + 假上游安装）；clippy -D warnings、fmt 干净。fg-proc 的 FRPC/FRPS 规格与上游命名核对无差异。真实 frp 联调与根进程接线（fwopen Group、OpenPorts、可信来源消费）随后续。

### WP-55 WAF 引擎层第一梯队交付

（见前文 9909249 条目。）

### WP-66 File Browser（完整模块交付）

- 2026-11-28 主会话接手交付 e99968a（原 agent 三次模型流拥堵）。fg-filebrowser 托管 FileBrowser **Quantum**（gtsteffaniak/filebrowser；fg-proc 的 FILEBROWSER 规格一并修正为该分支，资产模式对照 v2.1.0-stable 发布核实——裸二进制 `{os}-{arch}-filebrowser`，Windows 裸 `filebrowser.exe` 单模式无法表达、显式不匹配并注明待 WP-92 扩展；校验取 GitHub 资产摘要）。Quantum 配置 schema 直接对照其 v2.1.0-stable 的 settings 结构体核实后渲染：http.listen/port/baseURL/externalUrl/disableWebDAV/trustProxyHeaders、auth.tokenExpirationHours + methods.{proxy.header,noauth}、server.sources[].config.readOnly。管理员密码只走环境变量（配置文件写 `${FILEBROWSER_ADMIN_PASSWORD}` 引用，Quantum 的 admin-password 启动重置语义每次启动同步 Gately 设置）；配置文件 0600 落实例数据目录；共享目录必须绝对路径且与配置目录三种重叠（相等/在内/包含）全部拒绝；proxy 认证非回环监听出警告；缺失来源或程序不启动并在卡片显示原因。21 个操作（实例集合 + secrets 明文 + 安装 check/rollback/backups + reset 保程序；安装完成自动重启启用实例）。19 项测试（rustc 编译夹具绑定所配端口）；clippy -D warnings、fmt 干净。真实 Quantum 联调按文档标注未验证。

### WP-71 网络诊断（完整模块交付）

- 2026-11-28 交付 808ee46（根注册 mod-nettools、socket2 依赖、lock 与 gen 产物同笔闭环）。fg-nettools 六类诊断任务经共享 JobRegistry（并发上限 429、5 分钟超时可取消、历史 500 行）：ICMP ping 无特权 dgram 套接字（socket2 + AsyncFd、自研 RFC 792/4443 报文、macOS 回包剥 IP 头、不可用时给明确原因〔net.ipv4.ping_group_range/NET_RAW〕并建议端口探测——按 D13 不试原始套接字）、traceroute 走平台命令（参数数组、流式输出）、TCP 端口探测（1024 端口、256 并发、服务名映射）、DNS 查询（hickory-resolver 七类型 + 自研 RFC 8484 DoH：hickory-proto wire 消息 + base64url + hyper GET，绕开 workspace resolver 无 https 构建的限制）、下载测速（4 路分段 Range 并行）、局域网扫描（if-addrs 推断网段、> /24 钳到 /24）。7 个操作按集合契约；问题返回 400 problems、写操作记审计。55 项测试（rustc 编译 traceroute 夹具、假 UDP/DoH 服务器、macOS 本机实跑 ping 通过）；clippy -D warnings、fmt 干净。WP-07 自定义 DNS 经 Deps.dns_servers 注入；ARP/MAC 厂商为文档确认的后续项。

### WP-53 诱饵端口、端口扫描检测与 IPv6 严格模式（完整交付，主会话收割）

- 2026-11-28 交付 7491239（agent 撞周/月配额于测试编写阶段中断，主会话接手收割）。fg-guard 新增：trap 设置（enable/ports/banSeconds）与 scan 设置（enable/threshold/excludePorts/banSeconds/ipv6Strict）进 guard.json；端口区间纯函数（解析/合并/相减/计数，take_ports 的 cap=0 返回空）；nftables 表扩展 redir 链与 trap/sus 集（legacy iptables 对应物），由 WP-51 引擎对账；内核无 nf_tables 时用户态诱饵端口自行绑定，完成握手即 `on_trap` 立即封禁。扫描检测：非开放端口上的完成握手按滑窗计数——IPv4 /32（v4-mapped 归并）、IPv6 /64 聚合（修复 IpNet 需显式 trunc 否则同前缀两地址不成同键）；白名单/ignorePrivate/登录信任/frpc 可信来源/16 秒启动宽限五重误报防护；IPv6 严格模式在 /proc 可读时首个非开放端口命中即封。fg-net openports 扩展启动屏障与 Hold 引用计数。设置块、guard 状态快照含 userTrapPorts、自有只读 `/api/guard/ports`（与上游差异已注明）。**测试收割修复**：handshake 测试补 tokio runtime（EventBus::new 需 Handle）、GuardService 增加时钟接缝（`open_memory_with_clock`，查询面 `is_banned`/`trust_login` 同源评估）、scan 计数测试按实现语义重写（阈值 N = 窗口内第 N 个端口触发并列出全部端口）、proc_net 合并区间期望、coalesce 测试按唤醒语义重写、trust_src 全局注册测试补 clear。254 项测试跨 fg-guard/fg-net（零回归）、三轮稳定；clippy -D warnings、fmt 干净。真实防火墙验证与根进程接线随 CI/接线批次。

### WP-03 配置目录启动

`fgate run -c DIR` 和省略子命令的启动方式共享同一目录装配。优先读取命令行目录，再读 `FERRUMGATE_CONFIG_DIR`，最后使用 `./data`。可用 `--admin-listen 127.0.0.1:0` 让系统分配回环管理端口。已有 Passkey 或第三方登录配置时，通过 `--admin-origin` 提供外部管理地址。首次启动设置缺失时使用默认值，Web 配置缺失时关闭业务 HTTP。用 `fgate check --dir DIR` 校验已有目录。Unix 回归用例使用真实子进程登录并发送 SIGINT，检查进程和监听均已退出。

### WP-29 导航站点

目录模式在 `webservice.json` 中配置 `panels[]`，再以 `siteType: "panel"` 和 `panel` 字段引用面板条目的标识。面板沿用站点认证和访问规则。LAN 与外网链接根据业务监听器的 TCP 对端选择，受信代理的访客来源还待接入。SIGHUP 加载新配置代，失败时继续使用旧配置。未设置 `authSecret` 时，每次加载生成新密钥，热重载后站点会话需要重新登录。面板管理接口和 STUN 动态变量仍待接入。

### WP-30 Nginx 配置导入

管理与业务共用配置目录时，向 `POST /api/webservice/import/nginx` 提交 `{"config":"…","apply":false,"enable":false}` 预览。该路由使用 `webservice:write` 权限。显式填写 `apply:true` 保存配置，默认保持导入项停用。配置在导入期间被更新时返回 409，操作者可基于新配置重新预览。启用导入时需满足当前单业务监听器限制，无法映射的站点记录在报告中。Unix 站点变更可通过 SIGHUP 加载，监听拓扑变更需要重启。Nginx Proxy Manager、Lucky、保存确认和批量操作待接入。

### WP-62 计划任务运行入口

默认构建包含 `mod-cron`。在配置目录中创建 `cron.json`，可从 `{"tasks":[]}` 开始，再启动 `fgate`。有配置且全局设置未禁用时，实例提供 `/api/cron/*`，使用 `cron:read` 和 `cron:write` 权限。计划任务默认停用，手动运行需要写权限。调度随进程排空停止。启用 `restrictOutbound` 时，计划任务 HTTP 执行会返回受限错误，统一出站策略和时区集成待接入。

### WP-86 服务端页面响应

管理安全入口与网关错误页渲染器共用 `fg-page` 的 HTML 响应契约。保留原状态码、内容长度和安全响应头。网关渲染器处理 HEAD 和 Accept 协商，仍待接入代理错误拦截。管理入口保持匿名 404。

### WP-93 离线产物签名与校验

```bash
cargo run --locked -p xtask -- sign verify \
  --checksums checksums.txt --signature checksums.txt.minisig \
  --public-key fgate.pub --artifact release.tar.gz
```

验证命令先校验清单的 minisign 签名，再以产物文件名定位受签名保护的 SHA-256 并流式读取产物。验证使用从可信渠道取得的公钥。

`xtask sign keygen --dir DIR --password-file FILE` 生成 `fgate.key` 和 `fgate.pub`。`xtask sign checksums --output checksums.txt ARTIFACT...` 生成排序后的清单。`xtask sign sign --checksums checksums.txt --key DIR/fgate.key --password-file FILE --trusted-comment TEXT` 写入分离签名。密钥生成和签名使用 Unix 权限受限的普通文件，签名产物拒绝覆盖。供应链证明、发布流水线和外部 minisign 互验仍待接入。

### WP-95 Unix 服务管理

`fgate service install -c DIR --listen 127.0.0.1:16680` 注册服务，`--no-start` 只注册。macOS 可加 `--user` 管理当前用户的 LaunchAgent。用 `fgate service status` 查看状态，通过 `start`、`stop`、`restart` 控制，`uninstall` 保留配置目录。重复安装 systemd 单元后重启服务应用新参数。Linux 使用 systemd 日志，macOS 使用配置目录下的 `launchd.log`。自动测试使用模拟管理器，Linux 和 macOS 实机注册、Windows SCM 及安装脚本仍待验收。

### WP-95 Windows 服务运行

Windows 的 `fgate service install --no-start -c DIR` 注册独立进程服务，可用 `fgate service start` 启动、`fgate service stop` 停止，并通过 `fgate service status --json` 检查运行状态。原生 SCM 分派使用注册命令行的配置目录和监听参数。业务监听及管理入口就绪后报告 `running`。SCM 停止或系统关机请求触发 `stop-pending`，经网关排空、令牌使用记录和日志收尾后报告 `stopped`。启动失败以服务专用错误码向 SCM 报告。管理面请求重启时使用已配置的 SCM 故障恢复策略。直接从终端执行 `fgate run` 继续使用控制台生命周期。

### 2026-11-29 模块接线验收

macOS arm64、Rust stable 1.100.0。工作区测试通过 2763 项，默认跳过 22 项。用本机 Pebble 补跑了其中 9 项 ACME 测试，全部通过。另 13 项为文档中的 `ignore` 示例。最小构建、全功能构建、模块清单、格式和 Git 差异检查通过。

```bash
RUST_TEST_THREADS=2 cargo test --locked --offline --workspace --no-fail-fast
cargo test --locked --offline -p ferrumgate --test gateway pebble_ -- --ignored --test-threads=1
cargo check --locked --offline -p ferrumgate --no-default-features
cargo check --locked --offline -p ferrumgate --all-features
cargo run --locked --offline -p xtask -- modules check
```

本轮验证涵盖真实回环请求、重载、排空和本机测试 CA。工作区严格 Clippy 仍受既有告警影响，包括 `fg-wol` 的嵌套分支、`web/access` 的参数数量和 `web/obs` 的手动 `Default`。吞吐、延迟对照及真实系统服务和局域网设备仍待实测。

### WP-20 Web 监听器管理

管理与业务共用配置目录时，`/api/webservice/listeners` 支持读取、创建、替换、删除、复制、排序及批量启停或删除。读写分别要求 `webservice:read` 与 `webservice:write`。接口返回监听器元数据，更新时保留已有站点。复制创建一个独立的监听器配置。站点配置与配置中的凭据继续由配置文件管理。

写入先校验配置和可编译的站点，随后在共享存储内按原始版本提交，并保留历史。配置发生并发变化时返回 409。已保存的响应带 `X-Ferrumgate-Activation: reload-or-restart`，可热重载的修改通过 Unix SIGHUP 应用，监听地址等拓扑变更需要重启。当前仍要求启用了 Web 服务的配置恰有一个启用的监听器。

### WP-27 与 WP-86 代理错误页

在目录配置的站点项加入 `"errorPage":{"style":"terminal","intercept":"404,5xx"}` 启用内置错误页。`intercept` 为空时只处理网关生成的错误。拦截尊重访客的 Accept，保留错误状态、CORS 以及适用的上游非正文头。HEAD 返回相同的表示头。普通代理响应继续流式转发。自定义模板管理、压缩、缓存及限流待接入。

### WP-31 证书管理只读接口

管理与业务共用配置目录时，`GET /api/ssl/certs` 和 `GET /api/ssl/settings` 通过 `ssl:read` 读取存储快照。证书和 ACME 凭据按明确字段生成脱敏视图，内嵌证书可解析 SAN 和到期时间。读取最多并发 2 次。文件来源的运行态信息、写入和 TLS 索引协调待接。

### WP-68 通知中心运行入口

默认构建的 `mod-notify` 随显式 `notify.json` 启用，使用运行实例的事件总线。通知 API 支持脱敏的渠道、规则、事件类型、设置、历史、待推队列、清空和显式测试投递。读写分别使用 `notify:read` 和 `notify:write`。演示模式或限制出站开启时停止投递，普通投递、手动测试和重试共享并发预算并随进程排空。回环验证使用临时 HTTP 接收器。真实提供商及配置管理写入待接。

### WP-69 性能监控运行入口

默认构建的 `mod-perf` 随显式 `perf.json` 启用，可从 `{"rules":[]}` 开始。使用 `perf:read` 查看概览、站点、托管进程、规则、告警及 Prometheus 指标。Linux 和 macOS 采集本进程 CPU 和 RSS，采样周期 5 秒。缺少数据来源的指标保持空值。站点、托管进程采集和在线规则编辑待接。

### WP-17 本地诊断包

管理员会话可访问 `GET /api/system/diagnostics` 或 `?preview=1` 预览，`?preview=0` 下载 ZIP。两个格式使用同一组固定文件，包含说明、进程与构建摘要、模块状态。内容上限 16 KiB，ZIP 上限 32 KiB。生成只使用明确选择的状态信息，无配置目录扫描、环境变量、账号凭据或日志读取。保留管理审计及演示模式限制。

### WP-34 端口转发查询与分组

管理与业务共用配置目录时，可用 `portforward:read` 读取 `/api/portforward/rules` 和 `/api/portforward/settings`。损坏的已保存配置报告读取失败。用 `portforward:write` 调用 `PUT /api/portforward/rules-group` 可批量设置分组。保存校验原始快照并保留历史。分组只修改元数据，已建立连接和监听保持运行。转发目标或监听地址修改、全量规则操作与防火墙集成待接。

### 2026-11-29 管理、通知与观测接线验收

macOS arm64、Rust stable 1.100.0。用 `cargo test --workspace --locked --offline --no-run --message-format=json` 编译后，按产物清单以两个测试线程运行 183 个测试二进制，2769 项通过。默认跳过的 9 项回环 Pebble ACME 测试单独运行并全部通过。文档测试命令通过，13 个文档示例标为忽略。

新用例验证配置写入和重载、脱敏权限、Web 错误页与流式转发、诊断 ZIP、通知投递、macOS 进程内存采样和分组期间保持 TCP 连接。最小与全功能构建、模块清单、格式和 Git 差异检查通过。工作区严格 Clippy 仍报告 `fg-wol` 和 `fg-gateway` 的既有 lint。吞吐和延迟对照及真实供应商联调待验收。

### WP-28 站点请求统计

在 `webservice.json` 的 `settings` 中将 `statsEnabled` 设为 `true` 并重启。目录模式最多统计 64 个启用站点。`GET /api/webservice/stats` 需要 `webservice:read`，可按 `listener`、`site` 与 `range` 查询。统计包含匹配站点的请求次数、响应状态及响应头延迟。别名共用同一站点，身份和展示信息未变时可跨 SIGHUP 延续。访问者地址、查询串和正文不进入统计。字节数、实时连接、访客审计和性能监控的站点数据待接。

### WP-40 DDNS 运行入口

默认构建支持 `mod-ddns`。启动时读取显式 `ddns.json`，可通过全局 `disabledModules` 停用。任务、设置、提供商及默认值通过 `ddns:read` 查询。输出隐藏 DNS 记录值、凭据、探测命令和 Webhook 信息。本模块连接事件总线并编译 36 个提供商。演示和限制出站暂停任务，策略收紧会取消本地运行中的同步。外部提供商、自定义 DNS 和在线配置写入仍待联调。

### WP-63 WebDAV 运行入口

显式 `webdav.json` 启用管理入口，`enable: true` 启动业务监听，可按配置复用 `fileusers.json` 的共享用户。HTTP Basic 服务只绑定回环，缺省 `listenIp` 使用 `127.0.0.1`，默认端口 18800。打开的共享目录受保护域检查，相应凭据在 `/api/webdav/settings` 和 `/api/fileusers` 中脱敏。运行状态见 `/api/webdav/status`。连接上限 256 个，认证与目录操作的阻塞工作上限 16 个。排空时停止接入。TLS 和共享证书接线待完成。

### WP-66 File Browser 运行入口

显式 `filebrowser.json` 及绝对 `settings.binPath` 可启动操作员指定的 File Browser 程序。默认实例监听回环，`proxy` 和 `noauth` 模式限定为回环，配置目录和共享目录须隔离。`filebrowser:read` 可查询实例和设置，响应遮蔽管理员密码。演示模式停用该模块。

Linux 和 macOS 的 `mod-filebrowser` 构建可用本地程序文件和独立信任的 SHA-256 准备新候选。`--output` 使用现有私有部署目录中的新路径。

```sh
fgate prepare-file-browser --source ./filebrowser-local --sha256 "$FILEBROWSER_SHA256" \
  --output ./private-bin/filebrowser
```

命令流式复制至多 128 MiB，按复制后的文件核对摘要，并以 `0700` 权限原子发布。成功后打印候选文件字节数以及可写入 `filebrowser.json` 的 `settings.binPath` 和 `settings.binSha256`。保存配置并按部署流程重启后，实例从再次核对摘要的私有副本运行。自动下载与真实 Quantum 联调待完成。

### WP-94 更新缓存状态

`GET /api/system/update/state` 以 `status:read` 读取启动时取得的 `update-check.json` 快照。文件上限 1 MiB，损坏或超限时显示空状态。响应只提供版本、时间和归一化的发布及公告信息。接口开放时 `autoCheck` 和 `selfUpgrade.supported` 均为 false。主动获取发布信息、在线升级和信任密钥配置待接。

### 2026-11-29 可选模块与站点统计验收

macOS arm64、Rust stable 1.100.0。通过 Cargo 离线编译并运行 187 个测试二进制，2781 项通过，9 项 Pebble ACME 按默认配置跳过。回环用例覆盖 DDNS 脱敏查询、WebDAV 共享用户和关停、File Browser 本地夹具启动和关停、站点统计和热重载、更新缓存只读权限。最小构建、全功能构建、文档测试命令、模块清单、格式和差异检查通过。

修正 Linux 文件描述符统计的路径参数类型，并通过 `cargo check --locked --offline -p fg-core --target x86_64-unknown-linux-gnu`。畸形点分 IPv4 在本地校验时拒绝，避免交给系统 DNS。工作区严格 Clippy 仍有 `fg-wol` 和 `fg-gateway` 的既有告警。真实 DNS 提供商、Quantum、Linux 工作区运行及性能对照仍待验收。

### WP-27 固定文本 gzip

目录站点 `siteType: "text"` 可用 `compression: {"enabled": true}` 启用 gzip。加载时为符合类型且长度在 256 字节至 64 KiB 的普通 200 响应预计算 gzip，只有表示变小时才保存。域名别名共用预计算结果。GET 和 HEAD 根据 `Accept-Encoding` 协商并返回对应长度，带 Range、Cookie 或授权信息时使用原始正文。流式代理与静态文件压缩待接。

### WP-35 协议分流运行入口

显式 `protoroute.json` 配置启用模块，并使用 `protoroute:read` 查询规则与设置。启用的 TCP 监听使用现有协议识别和操作员配置的目标，在启动前校验配置。连接名额在创建处理任务前获取，关停最多等待两秒。依赖防火墙、敲门或 SPA 的选项暂不接受。回环验收覆盖字节转发、命中计数和信号排空。

### WP-64 FTP 运行入口

显式 `ftp.json` 提供管理入口，`enable: true` 启动回环被动 FTP，可复用 `fileusers.json` 定义。被动数据连接需匹配控制连接的对端地址。目录隔离复用文件服务能力，管理设置通过 `ftp:read` 查询并遮蔽凭据。控制连接上限 512，阻塞认证上限 16，监听排空期限两秒。当前的共享证书接线见 [回环 FTPS](#wp-64-回环-ftps)。

### WP-67 本地存储挂载

显式 `storage.json` 启用挂载查询。清单使用 `storage:read`，文件查询和下载沿用现有 `storage:write` 保护。配置支持展示本地与远程挂载类型，运行入口只提供本地目录查询及流式下载。远程文件操作返回未实现。读取并发上限 8，目录扫描按配置和 10000 个条目上限取较小者，超过上限返回错误。Unix 文件打开检查只接受普通文件，并拒绝在检查后改指的路径组件。

### WP-70 本地配置备份

在存储模块有显式配置时，`backup.json` 可启用本地备份。用 `backup:read` 查看脱敏设置、状态和备份元数据，用 `backup:write` 调用 `POST /api/backup/run` 创建归档。配置的定时任务按 UTC 调度。单次任务最多读取 256 个文件、128 MiB 源数据，写入同名归档时保留原归档，Unix 归档权限为 0600。生产下载、恢复和远程目标待接。

### WP-03 与 WP-17 启动与引导

`fgate run` 及默认目录启动入口接受 `--gateway-socket <路径>` 与 `--gateway-prefix <前缀>`。外部路径前缀由统一网关剥离后转交 Unix socket。配置目录启动时先恢复待确认变更，再应用声明式配置，然后在仍无 JSON 配置的目录写入引导标记。已有配置沿用原有引导状态。递归权限调整需要保留托管程序所需的执行权限，跨平台重启和完整启动顺序仍待验收。

### WP-08 可信代理审计

管理 API 中间件仅使用已验证的代理解析结果记录原始来访地址与代理节点。直接连接仍以套接字地址为来源。登录、退出和令牌最近使用另有记录链路，待统一。

### WP-16 管理与网关事件总线

管理和目录网关共用进程内事件总线，通知模块可订阅后台健康状态变化。单独启动的网关持有自己的事件总线。其他模块的事件覆盖按对应工作包验收。

### WP-20 站点集合管理

`GET /api/webservice/listeners/{key}/sites` 以 `webservice:read` 返回站点的 key、名称、状态、分组、域名和类型摘要。`PUT` 以 `webservice:write` 提交完整站点集合，按稳定 key 保留原有内联凭据。凭据使用配置文件或相应认证入口维护。写入走候选编译与原始版本比对，校验失败或冲突不覆盖配置。保存后可用 Unix SIGHUP 应用站点变更。原有监听器路径保留其元数据读取和更新语义。

### WP-22 目录模式重定向变量

目录站点的 `redirectTo` 可在 HTTP(S) 目标中引用站点域名、请求路径和查询、来源地址、时间及通配捕获。`keepPath: true` 在目标尚未引用请求路径时拼接原路径，目标自带的查询优先。配置加载时校验模板，发送 `Location` 前再次校验展开结果，长度限制为 16 KiB。旧 TOML 的 `keep_path` 随迁移保留。STUN 变量等待生产数据来源。

### WP-28 响应字节统计

`GET /api/webservice/stats` 的 `summary.bytesOut` 与每分钟统计包含交给 HTTP 发送层的正文数据。固定长度和分块响应均按实际数据帧累计，HEAD、无正文状态、协议开销和 trailers 不计。关闭时将已累计字节写入响应开始所在的分钟槽，原槽已经回绕时丢弃。每个有正文的已匹配响应在结束时最多合并一次。该统计沿用 `statsEnabled` 和站点上限，不记录请求内容或来源。

### WP-34 端口转发规则与设置管理

目录运行中的管理 API 允许以 `portforward:write` 新建、复制、更新、删除、排序、分组、启停规则，并更新设置。读路径使用 `portforward:read`。运行变更保存前会校验候选及监听预算，每协议最多 64 个启用监听。提交比较原始配置版本并写入历史，失败或冲突不覆盖配置。有效运行变更返回 `X-Ferrumgate-Activation: restart`，管理路由不会代用户重启进程。排序和分组只影响元数据。

### WP-39 目录模式迁移验收

HTTP 重载与长请求排空、模块停用与重启、监听冲突回退、SIGINT 截止期限已在迁移生成的配置目录验证。保留依赖旧模型的兼容场景，包括显式 WebSocket 禁用、证书与私钥不匹配时对整个重载的拒绝，以及部分路径和指标行为。

### WP-62 Cron 时区

日历调度使用全局 `timeZone`，保存后正在等待的日历任务会重新计算下一次触发。空值使用系统时区，无法识别系统时区时用 UTC。换季缺失的本地时间跳过，重复时间可以对应两次触发。`@every` 按经过时间运行，执行记录仍使用 UTC。演示实例不启动计划任务。

### WP-91 生成式 CI 矩阵

工作区测试覆盖默认构建。GitHub Actions 从 `cargo run --locked -p xtask -- ci matrix --json` 获取七个额外构建组合，并用 `ci matrix --variant <id>` 运行单个组合。替代语言档位显式选择默认模块集合和一个语言特性。`ci each-feature` 分别检查每个可选 feature 单独启用和叠加到默认构建。交叉目标计划复用打包目标表。此变更只在本地验证，GitHub Actions 未运行。

### 2026-11-29 协议分流、文件服务和备份验收

macOS arm64、Rust stable 1.100.0。工作区离线编译后运行 191 个测试二进制，2790 项通过，9 项 Pebble ACME 按默认配置跳过。回环验收覆盖分流、被动 FTP、WebDAV、存储 Range 下载、受保护目录隐藏、备份权限和固定文本 gzip。隔离快照通过 Linux x86_64 全工作区 `--all-targets` 编译检查、最小和全功能构建、文档测试命令、模块清单与格式检查。严格 Clippy 仍有 `fg-wol` 和 `fg-gateway` 的既有告警。

Linux 修复包括防火墙后端的探测与错误分类、系统统计的内存字段读取和 IPv6 地址解析。Linux 实机防火墙和文件服务、真实远程存储及性能对照仍待验收。

### 2026-11-29 工作包核查与回环验收

macOS arm64、Rust stable 1.100.0。`cargo test --workspace --locked --offline --no-fail-fast -- --test-threads=2` 通过 2,800 项，默认跳过 9 项 Pebble 用例和 13 个示例。用 `cargo test --locked --offline -p ferrumgate --test gateway pebble -- --ignored --test-threads=1` 单独运行 9 项 Pebble 用例，全部通过。上传夹具先发送请求头，独立核验权限和声明长度拒绝；流式用例继续验证超限与连接关闭行为。

生成矩阵的最小组合通过 145 项测试，其余六个非默认组合编译通过。24 个可选 feature 单独启用和叠加到默认构建均通过。额外的默认构建验收包括 53 项定向测试和 98 项 `xtask` 测试。工作区严格 Clippy、格式、模块清单一致性、`actionlint` 和 Git 差异检查通过，Cargo 仍报告部分尚未装配的可选依赖警告。

站点响应统计使用同一 debug 构建做本机 HTTP/1.1 A1/B1/B2/A2 采样。A 关闭统计，B 开启统计。固定正文 1 KiB，32 条复用连接，每轮预热 9,600 次后记录 96,000 次 HTTP 200。吞吐依次为 86,192、87,845、86,961、88,615 请求/秒，p95 依次为 475、473、474、460 微秒。两次 A 的吞吐相差 2.8%，A/B 均值约 87,400 请求/秒，四轮均无错误。这组短时本地数据覆盖固定响应统计开销，发布构建、上游大流与生产吞吐仍待测量。

### WP-42 UDP STUN 运行入口

显式 `stun.json` 启用管理接口。生产装配接入 UDP 绑定探测，启用规则须显式配置绑定地址、数字单播对端、`disableForward` 和 `disableCheck`。`stun:read` 可读取 `/api/stun/settings` 和 `/api/stun/rules`。限制出站时停止探测，解除限制后恢复。自动映射、防火墙更改和转发依赖对应能力接线。

### WP-60 Docker 只读清单

显式启用的 `docker.json` 指定本地 Unix socket。`docker:read` 可按需读取 `/api/docker/info` 和 `/api/docker/containers`。查询最多并发 4 个，期限 3 秒，信息与列表响应体分别限于 256 KiB 和 4 MiB。管理响应遮蔽容器命令，省略标签和守护进程标识。生产写入、执行和真实 Docker 联调待接。

### WP-61 Web 终端清单

显式 `webterminal.json` 启用 `webterminal:read` 的连接、凭据预设、设置及状态查询。启动读取接受最多 1 MiB 的配置，连接和预设各限 500 条。响应仅保留允许的标识、名称、主机和认证类型等元数据。会话、本地终端、SSH 和 SFTP 均待接入。

### WP-65 回环 Samba 装配

显式 `smb.json` 可启动回环 Samba。管理装配要求操作员指定受信任的绝对 `smbdPath`。启用共享用户时，使用同目录或明确指定的可信 `smbpasswdPath`，通过标准输入交付预置口令。演示模式停用模块。此入口拒绝 mDNS 和非回环监听，用 `smb:read` 查看脱敏设置与运行状态。真实 Samba 和网络发现仍待验收。

### WP-71 DNS 诊断入口

`nettools.json` 的 `settings.dnsServer` 指定数字地址的 UDP 解析器，受权请求通过 `POST /api/nettools/run` 提交一次 `dns` 查询，然后轮询或取消任务。如 `{"tool":"dns","name":"fixture.example.test","record":"A"}`。查询期限 8 秒，响应数据报上限 4096 字节。禁用出站时拒绝新查询并取消在途任务。其他诊断工具的生产接线待后续。

### 2026-11-29 STUN、Docker、Web 终端、Samba 与 DNS 验收

macOS arm64、Rust stable 1.100.0。隔离副本离线编译后运行 196 个测试二进制，2800 项通过。默认跳过 9 项 Pebble ACME。新增用例验证 STUN 出站策略切换、DNS 单次查询与取消、模拟 Docker socket 的只读请求、Web 终端脱敏与 Samba 进程监督。Linux x86_64 全工作区 `--all-targets` 交叉检查通过。真实 NAT、Samba 客户端、Docker 守护进程和性能对照待验收。最小构建、全功能构建、模块清单、文档测试命令和格式检查通过。合回并行编辑后，根包 `cargo check` 通过。隔离副本的严格 Clippy 仍有 `fg-wol` 和 `fg-gateway` 的既有告警。

### WP-03 启动配置权限

Unix 启动在打开配置存储后、恢复待确认变更前收紧进程自有的顶层配置文件、确认和回滚状态文件及历史目录权限。通过文件描述符校验后变更模式，保留所有者权限。符号链接、硬链接、可执行文件和业务子目录保持原有模式。非 Unix 平台沿用原有行为。

### WP-20 与 WP-31 运行设置管理

`PUT /api/webservice/settings` 要求 `webservice:write`，支持 `enable`、`statsEnabled` 和从 1 到 300000 毫秒的 `responseHeaderTimeoutMs`。接受脱敏的设置往返，认证字段由原入口维护。变更经候选校验和版本比对后保存，响应指示重启。重复提交相同设置不创建历史。

`PUT /api/ssl/settings` 要求 `ssl:write`。续签策略采用条件写入并保留历史，调度器下一轮读取设置。已有证书和账号内容保持原样，旧策略仍在保存失败后生效。

### WP-28 与 WP-69 站点指标

开启 `webservice.json` 的 `statsEnabled` 后，`webservice:read` 可获取 `GET /api/webservice/metrics` 的 Prometheus 文本。暴露请求与错误总数、按状态类别的响应数、实际响应正文字节和响应头延迟直方图，以站点配置键标识。数据面更新累计值使用松弛原子操作。

同时启用 `perf.json` 时，`perf:read` 可通过 `GET /api/perf/sites` 获取每 5 秒采样的请求率、5xx 比例和响应头延迟 P95。按启用的最多 64 个站点计算，单站最多保留 13 次快照。首个样本或计数器换代后的窗口显示未采集，活动请求和后端数据待接。

### WP-30 Nginx 内存配置包

`POST /api/webservice/import/nginx` 接受内存配置包，例如 `{"bundle":{"entry":"nginx.conf","files":{"nginx.conf":"include conf.d/*.conf;","conf.d/site.conf":"server { listen 8080; server_name demo.test; return 200 ok; }"}}}`。通配符及嵌套 `include` 仅在提交的虚拟文件集合展开，保留转换来源。提交与展开各限 1 MiB，最多 65 个文件、64 次展开和 8 层嵌套。路径重复、引用循环和配置无效均拒绝，预览不落盘。应用继续使用版本校验和现有的 Unix 热重载路径。

### WP-68 通知规则在线修改

`notify:write` 可新建、替换、复制、删除、排序、分组和启停通知规则。单个写入任务完成版本比对、历史保存和运行快照发布，即使客户端断开也会完成已接受的提交。配置冲突返回 409，已有写入时返回 503。渠道凭据和设置保留。

### WP-70 本地备份归档下载

Unix 的 `GET /api/backup/local/{name}` 使用可写管理员会话，最多两条并发流，单文件至多 129 MiB。通过同一个文件描述符校验并流式读取进程自有的本地归档，拒绝符号链接、硬链接和非普通文件。响应不可缓存，访问记入审计。

### WP-10 与 WP-90 语言档位

`features.toml` 同时生成 Cargo 档位转发和 `fg-i18n` 的档位定义。默认构建编译 10 种语言，`lang-cjk-en` 编译简中、繁中和英语，`lang-zh-cn` 或无档位构建仅保留简中。多个档位使用覆盖较广的档位。管理与通知会跳过未编译的语言，`/api/system/info` 返回实际的 `locales`。

### WP-92 与 WP-95 容器和服务装配

容器构建使用 Rust 1.100.0 与 Alpine 3.23 构建环境。省略 `FERRUMGATE_FEATURES` 时使用 Cargo 默认模块，显式选择时使用解析结果定制。真实三平台镜像链接、启动和发布待验。

`fgate service install --dry-run` 在 Linux 打印 systemd unit，在 macOS 打印 launchd plist。路径及回环监听使用安装时的规则校验。预览不会创建目录、写入描述文件或调用服务管理器。

### 2026-11-29 配置管理、站点观测与发布验收

macOS arm64、Rust stable 1.100.0。默认特性工作区离线通过 2,852 项测试，22 项按配置跳过。另行运行 9 项 Pebble 回环用例，全部通过。实际 `fgate` 回环用例覆盖权限收紧、续签与 Web 设置、Nginx 配置包、通知写入与投递、站点指标与热重载、备份下载和服务安装预览。全功能编译通过，无默认特性的构建在 `FERRUMGATE_LANG=ja_JP.UTF-8` 下通过实际启动。6 种语言特性组合各有 18 项测试通过，4 种管理构建验证了所报告的档位和语言列表。

变更范围的严格 Clippy、格式、工作流语法及差异检查通过。整工作区格式和严格 Clippy 仍受正在并行修改的升级测试与服务测试影响。容器需另行验证三个目标平台的构建和启动，未发布镜像。

续用同一 debug 构建和前述 HTTP/1.1 固定 1 KiB 负载。首轮两次关闭统计的基线吞吐相差 13.2%，舍弃该组比较。延长预热后，每轮测量 288,000 次请求，A1/B1/B2/A2 吞吐依次为 90,067、87,714、84,993、87,954 请求/秒，p95 依次为 450、456、463、452 微秒。基线漂移为 2.3%，开启统计的平均吞吐较关闭低约 3.0%，平均 p95 高约 1.9%。1,152,000 次测量请求均返回 200。结论限于本机固定响应负载。

### WP-08 登录与退出审计

密码、Passkey、OAuth 登录与退出复用管理路由的已验证客户端地址及代理节点。直接连接记录套接字对端地址。登录限流、挑战绑定和身份校验继续使用既有输入。

### WP-17 配置目录存储与诊断

诊断预览与 ZIP 加入请求时进程内存、可用的线程和文件描述符统计、编译语言和模块启停计数。至多并行生成两个有界诊断包。`GET /api/system/storage` 从配置目录统计类别，启动设置显式声明独立日志目录时单列日志大小。统计在一个阻塞任务槽执行，只返回聚合大小。

### WP-22 目录模式按路径分流

目录模式代理站点的 `locations` 在站点鉴权和重写后按路径段最长匹配。可继承站点池或使用独立后端，可选择剥离规则前缀并拼接后端基础路径，查询串保留。每站最多 32 条路径规则和 128 个路径后端，独立池沿用现有健康检查。路径规则支持经校验的头部覆盖。

### WP-30 Nginx Proxy Manager 导入

`POST /api/webservice/import/npm` 以 `webservice:write` 接受 `config` 字符串中的 JSON 对象或代理主机数组。数据最多 1 MiB 和 500 个主机，可指定协议相符的现有监听器。预览不保存，导入站点默认停用。写入沿用候选校验、版本比对和历史，重复导入无操作。不支持的访问列表、原始高级指令和自定义路径标为需手工处理。

### WP-31 证书上传与分组

`POST /api/ssl/certs` 以 `ssl:write` 提交上传来源的 PEM 链和密钥，单个 PEM 字段最多 1 MiB。保存前复用 TLS 加载校验证书链、有效期和密钥匹配，按原始版本比对并保留历史。成功建档后通过 Unix SIGHUP 或重启应用，重复提交相同材料可复用条目。`PUT /api/ssl/certs-group` 可原子调整最多 500 个现有条目的展示分组。

### WP-63 与 WP-66 文件服务暂存设置

`PUT /api/webdav/settings` 以 `webdav:write` 暂存开关、回环地址和端口，沿用正常启动校验并保留账户、TLS 与信任设置。`PUT /api/filebrowser/instances/{key}/enable` 以 `filebrowser:write` 暂存实例启停，启用时校验既有受信程序配置。两条路径都按版本保存和保留历史，变更后重启生效。

### WP-68 与 WP-69 在线运维配置

`PUT /api/notify/settings` 以 `notify:write` 在线替换全局设置，支持脱敏代理值往返并保留已有渠道、凭据和规则。已接入的 9 个性能告警规则写操作使用 `perf:write`，规则上限为 200。两套接口经版本比对后写入历史，随后发布运行态，冲突返回 409。

### WP-70 本地备份计划暂存

`PUT /api/backup/settings` 以 `backup:write` 暂存启停、计划、保留份数与天数。通过版本比对保存，保留加密凭据和目标设置。设置查询返回保存状态，运行状态与下载依照当前启动配置，重启应用改动。

### WP-91 本机 Pebble 验收入口

`cargo run --locked --offline -p xtask -- ci pebble` 检查已有的 Pebble 和 challtestsrv 可执行文件，按单线程执行指定的回环 ACME 测试。可用 `FGATE_PEBBLE` 和 `FGATE_PEBBLE_DNS` 显式指定文件，也支持原验收环境变量和 PATH。命令使用锁定依赖和离线 Cargo，GitHub 工作流仍按原配置执行。

### 2026-11-29 路径分流、证书与运维管理验收

macOS arm64、Rust stable 1.100.0，默认工作区离线通过 2,892 项测试，22 项按配置跳过。使用新增 `xtask ci pebble` 入口单独执行 9 项 ACME 回环测试，全部通过。最小与全特性编译、模块清单、工作流静态检查、变更范围严格 Clippy 和格式检查、Git 差异检查通过。

真实入口用例覆盖站点认证后的路径分流、有效证书上传后的热切换、NPM 预览与保存后的后端请求、登录审计、配置根扫描、通知设置生效、告警规则与历史，以及备份和文件服务在重启后应用。整工作区严格 Clippy 仍报告现有升级测试的未使用导入及类型复杂度，整工作区格式检查仍受并行编辑的升级与服务文件影响。

### WP-17 管理存储扫描上限

`GET /api/system/storage` 在单个阻塞任务槽中统计配置目录与已配置的独立日志目录。两者共用 100,000 个目录条目额度，目录深度上限 64。超限或扫描槽占用返回 503，避免返回不完整的大小。

### WP-27 静态文件流式 gzip

目录模式可为无站点认证的静态站点配置 `compression: {"enabled": true}`。满足 MIME、正文大小和请求协商时，从原来通过目录限制检查的文件描述符流式压缩。最多同时保留 16 个压缩响应，每条响应最多排队两个压缩块，满载时发送原文件。HEAD 返回表示头，Range、Cookie、授权请求和拒绝 gzip 的客户端沿用原响应。

### WP-28 站点响应日志

站点 `accessLog: true` 独立于站点统计开关，可经 SIGHUP 更新。匹配请求在响应头就绪时生成 INFO 日志，内容为配置中的监听器和站点标识、状态码与响应头延迟。应用有效日志级别后进入既有 Web 日志缓冲和持久化。可在 `/api/webservice/logs?source=web%3A%3Aaccess` 读取。记录省略访客 IP、路径、正文、查询和头部。

### WP-29 面板清单与启停

`GET /api/webservice/panels` 和 `GET /api/webservice/panels/icons` 需要 `webservice:read`，分别返回脱敏面板元数据和内置图标。`PUT /api/webservice/panels/{key}/enable` 需要 `webservice:write`，校验候选配置、按版本保存并记录历史。保留面板链接和站点引用，通过 SIGHUP 或重启应用。

### WP-30 站点批量分组

`POST /api/webservice/sites/batch` 以 `webservice:write` 接受 `setOptions` 的分组变更。一次提交最多 200 个由监听器与站点键标识的唯一引用。缺失、重复或歧义引用整批拒绝。保存只变更展示分组，沿用配置版本校验与历史，无需重载。

### WP-31 上传证书轮换

`PUT /api/ssl/certs/{key}` 以 `ssl:write` 轮换现有上传条目的 PEM。空密钥或脱敏值保留当前密钥，未提交单独签发者链时以本次证书内容为准。整组材料通过 TLS 加载校验后按版本保存。条目身份与元数据保留，同材料重试不重复保存。SIGHUP 或重启后切换证书。

### WP-40 DDNS 设置暂存

`PUT /api/ddns/settings` 以 `ddns:write` 暂存启停和远端删除默认选项，按版本比对保存及保留历史。任务、凭据、代理和全局出站策略保留。设置查询显示已保存值，运行调度在重启后应用。

### WP-62 Cron 执行结果日志

计划任务的执行结果进入受 `logs:read` 保护的 `fg_core::cron` 系统日志来源。记录任务类型、触发方式、结果和耗时，失败记 WARN，常规调度成功或跳过记 DEBUG。日志排除命令、URL、工具输出与凭据。

### WP-67 本地挂载创建目录

Unix 的 `POST /api/storage/files/{key}/mkdir` 需要 `storage:write`，最多 4 个阻塞任务槽，路径最多 4096 字节。在可写本地挂载中逐级打开父目录文件描述符，以不替换模式创建单个目录。拒绝受保护路径和符号链接，目标已存在返回 409。远程挂载仍返回未实现。

### WP-68 通知渠道启停

以 `notify:write` 调用单渠道启停或批量启停，可按版本保存启用标志并保留历史。原渠道格式与凭据保持原样。禁用会清理对应持久化待推条目，新投递和重试读取当前启用状态。已在途投递可按原结果结束。

### WP-93 发布产物批量离线校验

`cargo run --locked --offline -p xtask -- sign verify-all --checksums <清单> --signature <签名> --public-key <公钥> --artifacts <产物>...` 先验证校验和清单的 minisign 签名，再按文件名精确匹配显式提供的产物并逐个流式计算 SHA-256。缺失、多余或重复文件、签名不符、摘要不符都会拒绝。全部检查完成后才输出成功结果。发布工作流、独立工具互验和来源证明待验。

### 2026-11-29 压缩、证书轮换与管理配置验收

macOS arm64、Rust stable 1.100.0，默认工作区离线通过 2,905 项测试，22 项按配置跳过。另用 `xtask ci pebble` 验证 9 项 ACME 回环用例，全部通过。无默认特性和全特性编译、生成模块清单、工作区严格 Clippy、格式、工作流语法与 Git 差异检查通过。现有升级测试的告警通过清理未使用导入和采用编译器类型推断解决。

真实回环覆盖静态文件 gzip 协商、解压、HEAD 与 Range、站点日志权限及热重载、面板启停、批量分组、证书轮换后切换 TLS 证书、DDNS 设置暂存、Cron 结果日志、通知渠道启停、存储创建目录及管理扫描超限。签名 CLI 用临时密钥验证整清单校验和失败路径。远端发布流水线与独立签名工具互验仍待验。

### WP-44至46 隧道与组网清单

显式配置 `frp.json`、`tailscale.json`、`netbird.json`、`easytier.json` 或 `cloudflared.json` 启用各自受保护的只读查询。授权使用对应模块的 `:read` 范围。FRP 展示客户端、服务端和代理元数据，组网模块与 Cloudflare Tunnel 展示实例或隧道清单和状态。输出只包含允许的元数据，排除授权令牌、密钥、端点凭据和程序路径。清单表明运行时不可用。程序托管、注册、真实组网和隧道验收仍待接入。

### WP-50 与 WP-52 管理登录防护状态

`guard.json` 配置开启后，防护规则可接收管理登录失败事件。最多启用 8 条规则，封禁结果记入有上限的内存表。使用 `guard:read` 查询设置、状态、规则及分页封禁记录。此入口的观察结果尚未用于阻断流量，持久化、系统防火墙和其他事件来源待接。

### WP-54 单包授权清单

显式 `knock.json` 启用规则、设置和状态查询。接口使用 `knock:read`，只展示配置元数据或数量，密钥和绑定身份信息省略。SPA 接收和授权放行尚待接入。

### WP-55 WAF 只读入口

显式 `waf.json` 启用 `waf:read` 的实例、状态与 CRS 清单查询，配置实例的执行状态显示未启用。清单能力不会被视为 Web 服务的可用运行依赖，因此独立停用清单不影响 Web 服务。规则源码和外部检测器地址不进入管理响应，站点请求检查和外部检测仍待接入。

### WP-72 手动单播唤醒

`wol.json` 中的预配置设备可通过受保护的 API 查询。已启用并通过校验的单播设备允许 `wol:write` 调用 `POST /api/wol/devices/{key}/wake`。全局最多一个请求并发发送，发送期限 2 秒，启用限制出站会取消发送。当前支持预先声明的数字单播目标，设备扫描、关机和 SSH 未接入。

### WP-27 站点请求速率限制

目录站点可配置 `"rateLimit":{"enable":true,"rate":1,"burst":2}`。按 TCP 对端在各站点采用令牌桶，域名别名共用同一站点预算。每站点最多保留 10000 个来源，超出预算或来源表上限返回 429。键和策略相同的站点在 SIGHUP 保留预算。未启用的站点不建立令牌桶。并发限制和提供商接入仍待完成。

### 2026-11-29 可选模块清单、防护状态、唤醒与限流验收

macOS arm64、Rust stable 1.100.0。隔离副本使用受控测试 PATH 和 Cargo 离线编译，运行 205 个测试二进制，2828 项通过，9 项 Pebble ACME 默认跳过。新增回环用例验证九个模块入口的权限、脱敏、出站策略，以及站点限流的对端识别与重载。Linux x86_64 全工作区 `--all-targets` 交叉检查通过。已修正 Linux `/proc` CPU 计数夹具，定向用例通过。

默认构建的 27 个模块均有显式的管理或运行装配路径。隧道、组网、SPA 和 WAF 此轮为只读入口。真实组网、请求防护、系统防火墙和性能对照待验收。

### WP-44 FRP 离线导入预览

`POST /api/frp/import` 接受 `{"content":"…"}`，需要 `frp:write`。接口使用已有 INI 和 TOML 解析器，单个解析工作槽接收最多 1 MiB 请求体和 128 KiB 解码文本。响应只展示协议、端口、代理类型及已忽略字段计数。配置预览不启动程序，应用请求由独立操作处理。

### WP-60 Docker 脱敏详情

在本地 Unix socket 的 Docker 模块中，`GET /api/docker/containers/{id}` 需要 `docker:read`。标识限定为 12 至 64 个十六进制字符，返回结果必须与请求标识匹配。请求使用已有并发和超时预算，响应最多读取 4 MiB，仅展示身份、状态、健康状态及数值资源限制等元数据。命令、环境、挂载路径与标签不进入管理响应。

### WP-64 FTP 监听设置暂存

`PUT /api/ftp/settings` 允许修改启用、端口及监听地址，验证使用与启动一致的回环、文件用户和 TLS 能力规则。保存比对原始配置并记录历史。有效修改通过 `x-ferrumgate-activation: restart` 指示重启应用，设置读取展示脱敏的已保存值，状态保持实际运行值。

### WP-65 Samba 用户备注

`PUT /api/smb/users/{name}/remark` 仅修改本地用户的展示备注，需要 `smb:write`。按现有用户名语义匹配本地条目，备注最多 256 字符。写盘使用条件保存，冲突返回 409。展示备注无需重启 Samba。设置读取展示脱敏后的已保存值，监督状态保持运行值。

### WP-72 WOL 批量展示分组

`PUT /api/wol/devices-group` 需要 `wol:write`。接口校验整批标识并去重，只修改设备的展示分组。提交使用原始配置字节作条件，冲突返回 409。有效修改保留设备凭据与启用状态，并指示重启应用。

### WP-96 离线构建计划

```bash
printf '%s\n' '{"modules":["backup"],"lang":"cjk-en","targets":["linux-arm64","fnos-arm"]}' | cargo run --locked -p xtask -- build-plan
```

命令最多接受 16 KiB JSON。沿用模块依赖、语言与目标矩阵，返回组合键、Cargo features、语言及目标打包元数据。模块支持直接选项或预设。体积估计等测量基准，站点界面与构建派发仍待实现。

### 2026-11-30 工作包复核与独立功能验收

已读取 `docs` 顶层九份文档及工作包索引，对照生产入口、测试和基线 `ec2e3a4` 核对 79 个工作包的编号、依赖与状态。基线中 7 项已完成，49 项部分实现，9 项有注明范围的回环验收，7 项有本地组件验收，1 项有前置能力，6 项未开始。主计划修正了配置、协议与运维页面的分段依赖。上述六个工作包按实际交付入口更新状态，WP-96 进入部分实现。

WP-04 仍需接入生产保存登记、独立连接确认和运行中回退。WP-80 已有资源服务组件，Rust/WASM 管理端及 WP-81～WP-85 页面仍待交付。外部服务、系统能力及性能对照按各工作包的验收条件继续跟踪。

macOS arm64 使用 Rust stable 1.100.1。六个功能以管理请求或命令行入口验证，Docker 使用模拟 Unix socket，Samba 和 FRP 使用本机夹具。通过格式、差异、模块清单、最小构建及 macOS arm64 与 Linux x86_64 全工作区严格 Clippy 检查。管理预览和读取使用既有的请求大小、并发与超时限制，配置写入使用有界工作槽和原始版本比对。

### 2026-11-30 工作包与 CI 复核

以 `ec2e3a4` 为基线，对照主计划、本地细化索引及验收记录。WP-09 已接 WP-28 的站点响应日志。WP-86 的站点登录皮肤与面板渲染已有组件，运行装配和浏览器验收待接。WP-93 的镜像工作流已配置 SBOM 和来源证明，发布和独立工具互验待验。

- WP-11 的离线导出仍仅包含 `/api/openapi.json`，实际装配后的 OpenAPI 通过运行实例提供。WP-13 令牌最近使用地址仍取 TCP 对端。已验证代理地址的登录审计链路见 WP-08。
- GitHub Actions 的测试、格式、模块清单、独立特性和构建矩阵通过。Linux Clippy 因非 Linux 测试使用的导入暴露给 Linux 构建而失败，已将导入移回对应测试，Linux x86_64 目标严格 Clippy 通过。远端运行记录对应修正前的提交。[GitHub Actions](https://github.com/houseme/ferrumgate/actions/runs/46280380115)
- 发布工作流的版本值改用环境变量传给 shell，并在打包和镜像构建前校验版本字符。工作流语法检查通过，发布任务未触发。[GitHub 工作流安全参考](https://docs.github.com/en/actions/reference/security/secure-use#use-an-intermediate-environment-variable)
- 供应链检查仍待解决 `RUSTSEC-2023-0071`。`fg-auth` 的 `openidconnect 4.1.0` 依赖 `rsa ^0.9.2`，当前锁定 `0.9.10`，公告的修复范围为 `>=0.10.0`。所查管理登录路径使用公开密钥验证 ID Token。此次保持依赖锁定和审计门禁，等待兼容升级。基线 `Cargo.lock` SHA-256 为 `c62f44e7a2684bcdd70da440308430fe98125abea5d536b658ff3a5016e13fd3`。[RustSec 公告](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) · [OpenID Connect 发布记录](https://github.com/ramosbugs/openidconnect-rs/releases)

本轮在 macOS arm64、Rust stable 1.100.0 上通过 2,905 项工作区测试，22 项按配置跳过。单独通过 9 项 Pebble 测试、模块清单、工作区严格 Clippy、格式、`actionlint` 和 Git 差异检查。Linux x86_64 验证使用 `cargo clippy --locked --offline -p fg-guard --all-targets --target x86_64-unknown-linux-gnu -- -D warnings` 交叉检查。

### 2026-11-30 生产装配差异复核

本轮按 79 份工作包细化文档、索引和顶层设计及执行文档复核 `ec2e3a4` 的生产装配。早期“完整交付”段落记录当时组件验收。当前已接入口和运行限制以进度表为准。历史译稿仍按文件首部保留历史标记。

- WP-04 的待确认状态存储与启动恢复已有验证。生产写入登记、运行中回退、用户确认和撤销的调用链仍待接通。WP-05 的六个变更集与访问路径接口可用，生产模块的暂缓动作和转发跳登记仍需接入。
- WP-07 的管理访问策略在启动装配时取快照。该基线的 WP-17 演示模式限制管理写入并抑制部分可选模块，核心网关当时仍沿用启动配置。当前行为见 [演示核心数据面隔离](#wp-17-演示核心数据面隔离)。时钟偏差仍待实际采样。
- WP-36 的共用端口展开、配额和转发基础已被生产代码消费。跨 Web、转发、分流与 STUN 的订阅来源共用尚未完成。WP-39 的迁移后文件校验与整个目录数据面验收分开记录。
- Windows 服务命令和控制器可用夹具验证，`fgate` 启动入口仍待接原生 SCM 分派。管理 Web 资源框架和访客页面组件已有源码，管理 SPA 与页面交付仍按 P5 排期。

### WP-04 待确认设置状态

可写管理员会话可通过 `GET /api/system/confirm` 获取待确认状态。单个阻塞任务有界读取状态文件，响应仅提供阶段、截止时间、剩余时间及允许的模块名称。归档配置、确认凭据及内部错误不会进入响应。生产确认和回滚入口仍待接线。

### WP-11 核心目录 API 离线导出

`fgate api-docs <目录>` 通过与运行实例相同的路由注册导出 Web、证书和端口转发目录接口的 OpenAPI 与 Markdown。使用临时存储构造处理器，不启动监听或读取配置环境变量指向的部署。系统、会话和按配置启用的可选模块仍由运行实例的 OpenAPI 提供。

### WP-13 令牌使用地址归因

通过鉴权的令牌使用记录复用现有审计地址解析。已验证代理记录原始客户端地址，直接访问记录 TCP 对端地址。使用时间、限制和落盘节奏保持原接口语义。

### WP-27 静态 gzip 满载协商

压缩槽满载时，符合条件的 HEAD 仍按请求协商返回 gzip 和 `Vary`，不获取编码槽或启动正文任务。GET 可回退发送原字节并返回 `Cache-Control: no-store`，使临时满载结果不进入缓存。

### WP-30 站点批量启停

`POST /api/webservice/sites/batch` 可在原 `setOptions` 请求中设置站点启用状态、分组或两者。实际启停变更先校验完整候选，再按版本保存并保留历史，返回重载或重启提示。仅变更分组时沿用展示元数据路径。

### WP-35 协议分流规则启停

`PUT /api/protoroute/rules/{key}/enable` 需要 `protoroute:write`，按原始版本比较提交并保留历史。启用规则复用生产启动校验，特别是当前未接入的防火墙与授权选项。查询继续反映活跃配置，保存的变更下次重启生效。

### WP-40 DDNS 任务启停

`PUT /api/ddns/tasks/{key}/enable` 需要 `ddns:write`，通过版本比较保存指定任务的启用标志。任务其余配置与凭据保留。实际变更重启后生效，任务清单继续反映当前运行配置。

### WP-62 已排程触发时间

计划任务列表的 `nextRun` 显示当前已经启动的等待计时器对应的 UTC RFC 3339 时间。停用、尚未就绪、排空或表达式已变更的任务返回空值。读取沿用运行时快照。

### WP-67 打开文件后的后缀范围计算

Unix 本地挂载为后缀 Range 使用同一个已打开文件描述符计算总长和起始位置并流式读取，文件并发替换时避免混用两份文件的大小和正文。非本地后端仍按其现有接口。

### WP-68 通知渠道元数据

`PUT /api/notify/channels/{key}/metadata` 以 `notify:write` 校验并保存渠道名称、备注。响应只包含这两个字段。保留端点、凭据、分组和启用状态，保存使用既有版本比较和历史。

### WP-93 跨平台清单文件名

生成与验证 SHA-256 清单共用可移植 ASCII 基名校验，拒绝相对路径、保留设备名和大小写碰撞。支持包含 SemVer `+build` 的产物名。签名真实性和内容摘要仍按已有接口分开验证。

### 2026-11-30 管理状态与配置操作验收

macOS arm64、Rust stable 1.100.0。默认工作区以锁定依赖离线运行，初跑 2,913 项通过，22 项按配置跳过。唯一失败为新增令牌回环断言误用 `lastUsedIp`，现有 JSON 字段为 `lastUsedIP`。修正断言后单独复跑完整网关套件，79 项全部通过。另通过 9 项 Pebble ACME 回环、无默认特性与全特性编译、模块清单、严格 Clippy、格式、工作流语法和 Git 差异检查。Linux x86_64 的 Guard 严格 Clippy 交叉检查通过。

真实入口验证核心目录离线导出、待确认状态脱敏、令牌代理归因和落盘、批量站点启停候选校验、协议分流与 DDNS 暂存、Cron 计时器、存储后缀 Range 和通知渠道元数据。静态 gzip 通过 16 个编码槽满载的确定性测试，验证 HEAD 无需申请槽位和 GET 临时回退不可缓存。清单验证使用本地测试密钥和文件。

上轮 `ec2e3a4` 的远端 CI 已结束，Clippy 和供应链任务失败。当前工作区的本地检查见上段，远端重跑和既有 RSA 兼容依赖告警仍待处理。[远端 CI](https://github.com/houseme/ferrumgate/actions/runs/46280380115)

### WP-04 确认状态的期限与暂停

`GET /api/system/confirm` 在等待状态到达期限时返回 `expired`，保留原截止时间。暂停、待重启和回滚中不显示运行中的倒计时。查询只读。主动确认仍待接入可信的连接接入时间和统一的状态写入锁。

### WP-11 离线管理 API 目录

`fgate api-docs <目录>` 复用生产注册导出核心目录、系统、账户、令牌和日志的 OpenAPI 与 Markdown。临时存储与本地日志句柄只供注册使用，无需监听或出站查询。审计查询在生成目录前完成注册，运行中的 OpenAPI 也包含该端点。可选模块和依部署启用的路由以实例公开的 OpenAPI 为准。

### WP-17 实时进程内存与本地 IPv6 自检

Linux 的 `GET /api/status` 以两个阻塞槽读取当前 `/proc/self/status` 的 VmRSS 数值，满载返回 503，无法采样时采用原有回退值。IPv6 自检在判定直连公网时排除内部、多播、IPv4 映射及组网接口地址。结论来源为本机接口，不代表外部连通性。

### WP-23 与 WP-28 后端健康读出

启用站点统计后，已有的 `webservice:read` 统计响应可返回当前后端资格、权重、主备和在途尝试数。每个站点限 256 行并标记截断，用域名、路径池和后端的序号引用，省略实际地址和路径文本。数据来自现有后端池原子状态，读取不新增探测。从发起尝试到响应头返回、失败或取消期间计为在途。

### WP-29 面板展示元数据

`PUT /api/webservice/panels/{key}` 允许 `webservice:write` 仅修改名称、备注或两者。保留访问设置、私有链接和站点引用。名称变更校验整个候选并提示重载，备注变更只保存元数据。数据通过版本比对和历史记录提交。

### WP-31 上传证书备注

`PUT /api/ssl/certs/{key}` 可提交单独的 `remark`，仅接受现有上传条目。备注使用原有文件名字符和 128 字节限制。按原始版本保存历史，同值重复提交不会写入。操作不重载 TLS。

### WP-40 与 WP-68 批量展示分组

`PUT /api/ddns/tasks-group` 与 `PUT /api/notify/channels-group` 适用各自模块写权限，整批校验后按版本保存，仅更新所选条目的展示分组。查询读到新分组，无需重启，也不触发任务或投递。

### WP-63 共享文件用户备注

`PUT /api/fileusers/{name}/remark` 需要 `fileusers:write`，校验并暂存已存在共享用户的备注。保留用户名、凭据和目录授权，使用原始版本比对和历史。重启后活跃用户清单显示该备注。

### WP-70 本地备份保留预览

Unix 的 `GET /api/backup/retention-preview` 需要 `backup:read`。使用当前生效的本地保留策略，按最旧优先列出候选归档基名。通过已打开的私有目录文件描述符扫描最多 4096 条元数据，拒绝超限，不读取归档内容或更改文件。预览针对已有归档。

### WP-92 本地归档原子发布

`xtask package tar` 先用签名清单的可移植基名规则校验产物名，再在目标文件系统独立暂存。打包成功后以同卷重命名发布最终文件。各调用拥有独立暂存目录，失败不会覆盖已有成品。

### 2026-11-30 管理目录、后端观测与打包验收

macOS arm64、Rust stable 1.100.0。默认工作区离线运行，2,924 项通过，22 项按配置跳过。唯一失败为 NetBird 夹具超时，串行复跑该套件的 12 项全部通过。新增真实入口用例覆盖目录导出、确认阶段、后端健康、面板和证书备注、DDNS 与通知分组、共享用户备注及保留预览。

9 项 Pebble ACME 回环通过，最小与全特性编译、模块清单、严格 Clippy、格式、工作流语法和 Git 差异检查通过。Linux x86_64 的 `fg-core` 和 `fg-admin` 通过交叉编译，后者使用 Zig 提供依赖的目标 C 编译器。Linux 实机采样和发布流水线仍待验。

### WP-04 管理 TCP 接入时间

管理 TCP 监听接受连接时记录一次可信的服务器时间，同一连接上的请求共享该时间。请求头无法设置该字段。Unix 网关通道不附带 TCP 接入时间。该字段是将来校验独立新连接的前置能力，确认与回滚入口仍按现有状态接线。

### WP-17 演示核心数据面隔离

`--demo` 或 `FERRUMGATE_DEMO=1` 启动只承载管理面的核心进程。管理目录为必需，Web 业务、端口转发、证书任务和核心数据面配置加载均从启动路径移除。停止信号排空管理面，SIGHUP 在演示模式下不会装配数据面。后台 OAuth 发现也暂停，基础管理查询继续可用。

### WP-22 目录静态站点选项

目录模式的静态站点可显式设置 `cleanUrls` 与站点根内的相对 `notFoundPage`。保存按既有流程校验，SIGHUP 生效。静态文件保持既有 gzip、范围读取和 HEAD 语义。独立数据面启动及目录校验也会先保护实际配置目录，拒绝与静态根重叠。

### WP-28 与 WP-69 站点活跃 HTTP 请求

`statsEnabled` 开启时，站点匹配后计入活跃 HTTP 计数。正常完成、正文丢弃和请求取消会释放计数。`/api/perf/sites` 采样同一计数，`/api/webservice/metrics` 可即时读取。WebSocket 升级后的隧道不纳入 HTTP 响应期计数。配置换代时使用对应的站点计数，旧代活跃请求在旧代完成。

### WP-29 面板展示排序

`PUT /api/webservice/panels-order` 以 `webservice:write` 接受现有面板键的完整排列。缺失、重复或未知键会拒绝整次写入。版本比对后保留历史，管理清单即时反映新顺序，访客站点仍按面板键查找。

### WP-31 证书顺序与 TLS 选择

`PUT /api/ssl/certs-order` 以 `ssl:write` 按提交顺序前置最多 500 个现有条目，其余条目保持相对顺序。使用实际证书索引比较排序前后的精确域名、通配域名和默认 IP 选择，并保留活跃动态来源的顺序约束。无法证明选择兼容时返回 409。通过检查后按版本保留历史。

### WP-34 转发来源规则激活提示

Unix 上仅修改生效来源 allow/deny 策略时，管理写入可返回 `reload-or-restart`。SIGHUP 使用已有的启动兼容性校验。监听器保持原有绑定，已有 TCP 连接可继续，新接入和同一 UDP 会话的后续数据报使用新策略。其他运行拓扑仍需重启。

### WP-40 DDNS 强制同步间隔

缺省 `forceInterval` 仍为 3600 秒，显式为 0 时关闭周期性强制写入。正常探测、记录值变化后的同步及失败退避继续运行。

### WP-63 独立共享用户管理

编译了 `mod-webdav` 且显式存在常规 `fileusers.json` 时，共享用户管理可独立挂载。清单与备注仍使用 `fileusers:read` 和 `fileusers:write`，独立清单遮蔽密码并省略根和挂载路径。备注暂存后重启生效。

### WP-70 本地归档恢复预检

Unix 的 `GET /api/backup/local/{name}/preflight` 仅供管理员会话使用。预检打开私有本地归档文件描述符，复用 64 MiB 上限及恢复解析规则，返回条目数量及是否含账户条目。加密归档返回 422。预检不返回归档内容，也不写入配置。

### WP-91 离线 API 目录门禁

`cargo run --locked --offline -p xtask -- ci api-docs` 使用正常的 `fgate` CLI 测试离线导出。在独立目录各生成一份 JSON 和 Markdown，逐字节比较并检查关键权限。跨版本完整快照仍待接入。

### 2026-11-30 演示隔离、运行观测与本地预检验收

macOS arm64、Rust stable 1.100.0。默认工作区离线通过 2,936 项测试，22 项按配置跳过。另通过 9 项 Pebble 回环测试、离线 API 目录门禁、无默认特性与全特性编译、模块清单、严格 Clippy、格式、工作流语法和 Git 差异检查。回环验证包含演示时业务端口被占用仍可启动管理面、TCP 接入时间复用、静态选项、活跃请求完成与断开、面板排序、证书选择、TCP/UDP 来源策略热重载、独立共享用户及备份预检。

同一 debug 构建以 32 条持久 HTTP/1.1 回环连接请求 1 KiB 固定正文，统计关闭/开启/开启/关闭各记录 288,000 次 HTTP 200。吞吐依次为 105,733、105,920、102,389、103,628 请求/秒，p95 依次为 382、377、393、391 微秒。开启统计的平均吞吐低约 0.5%，两轮关闭统计的漂移约 2.0%。该结果覆盖当前固定响应下的统计开关成本，生产流量和发布构建仍待实测。

### WP-23 每站上游建连超时

目录站点的 `timeoutsConnectSecs` 在 1 至 300 秒之间时覆盖全局 TCP 建连截止时间，0 继承全局。相同超时的站点在同代配置中共用上游客户端和池。每站的客户端在编译时选定，请求路径无需按超时搜索或创建客户端。管理保存与目录编译共用建连及响应头超时校验。

### WP-04 待确认状态原子比对

确认组件在私有目录锁内核对状态文件的原始版本、配置目录、状态阶段、生效后接入的服务器 TCP 时间及期限，再一次清理已确认状态。过期、暂停、待重启、未匹配或无可信接入时间均保持原文件。生产保存登记、主动确认与回滚仍待接线。

### WP-29 停用面板草稿

`POST /api/webservice/panels` 要求 `webservice:write`，追加停用面板。输入限基础元数据与普通 HTTP(S) 链接。管理响应只给摘要，写入使用模型和候选校验、版本比较及历史。指定同一键及相同内容时可重试。访客展示继续由独立启停和重载决定。

### WP-32 目录 ACME 预检

`fgate check --dir` 检查启用的发行者、挑战类型、安全的签发目录 URL，以及 HTTP-01 的名称和监听前置条件。诊断省略凭据和原始 URL。启动和重载执行同样的诊断，保留已加载的证书。目录签发仍需接通订单、账户持久化及续期交接。

### WP-39 静态站点迁移对齐

`fgate migrate` 将旧静态响应的 `clean_urls` 与 `not_found` 转为 `cleanUrls` 与 `notFoundPage`。转换使用目录模式的同一静态选项验证，迁移报告记录字段映射。目录运行用例验证扩展名回退和自定义 404，源 TOML 文件保持原样。

### WP-63 WebDAV 不绑定预检

`POST /api/webdav/settings/check` 要求 `webdav:write`，校验拟用监听地址、端口及 TLS 名称，并以固定问题代码报告当前共享证书提供方的接入状态。检查只处理给定元数据，不打开证书、连接网络、绑定端口或保存配置。

### WP-66 File Browser 实例备注

`PUT /api/filebrowser/instances/{key}/remark` 要求 `filebrowser:write`。通过受控运行配置校验后只暂存备注，按原字节版本保存和记录历史。重复提交无需写入。活跃查询和监督使用本次启动配置，备注在下一次启动后可见。

### WP-68 通知渠道排序

`PUT /api/notify/channels-order` 以 `notify:write` 接受渠道键的完整排列。校验整批键后按版本保存及保留历史，移动原有配置值。端点、请求头、凭据和启用配置保留，列表即时读到新顺序。

### WP-70 加密归档只读预检

Unix 的 `POST /api/backup/local/{name}/preflight` 仅向管理员会话开放。接受上限 4 KiB 的 JSON 和最多 512 字节的口令，使用已打开的私有本地归档及单任务限制。认证解密和 ZIP 校验沿用现有解析，另限制归档大小与 scrypt 成本。响应只给条目计数及账户条目存在标志，失败返回固定错误。

### WP-80 显式挂载管理界面资源

Unix 管理实例可通过 `--admin-ui-dir <构建目录>` 加载部署方提供的 `index.html` 和静态构建资源。启动使用不跟随符号链接的逐层文件描述符读取，拒绝配置或日志目录重叠。启动快照最多 1024 个静态资源，单文件 16 MiB，整体 64 MiB。TCP 与受信 Unix 网关各使用预构建的对应前缀。现有管理入口和 API 权限仍适用于实例。Rust/WASM 管理应用及浏览器端界面验收待交付。

### WP-91 API 目录工作流门禁

GitHub Actions 的现有 `test` job 在工作区测试后执行 `xtask ci api-docs`。该命令使用相同工作区特性图并仅选择离线目录验收夹具，复用同一作业的编译缓存。工作流配置已变更，待下次远端执行。

### 2026-11-30 管理资源、上游超时与预检验收

主方案与工作包索引的 79 条状态一致。本次复核时，6 项已完成，54 项部分实现，6 项通过本地实现与回环验收，7 项通过组件实现与本地验收，6 项待开始。

macOS arm64、Rust stable 1.100.0。锁定依赖的离线工作区测试通过 2,951 项，失败 0 项，默认跳过 22 项。另用本次工作区编译的网关测试二进制，通过 9 项 Pebble 回环测试。格式、Git 差异、严格 Clippy、无默认特性与全特性编译、模块清单、API 目录门禁和 `actionlint` 均已通过。回环用例验证管理资源挂载及隔离、上游超时覆盖、面板草稿、静态迁移、保留既有证书的 ACME 预检、WebDAV 预检、File Browser 备注、通知排序和加密备份预检。

同一 debug 构建用 32 条持久 HTTP/1.1 回环连接请求 1 KiB 上游固定响应。依次采用继承全局建连超时、覆盖为 5 秒、覆盖为 5 秒、继承全局。每轮预热 38,400 次并记录 128,000 次 HTTP 200，吞吐依次为 32,677、32,060、33,280、31,433 请求/秒，p95 依次为 452、450、436、481 微秒。覆盖组平均吞吐高约 1.9%，幅度小于两轮继承组约 3.8% 的漂移。此轮未检出可区分的吞吐差异，生产流量及建连失败场景的性能仍待实测。

### 2026-11-30 确认恢复、迁移与管理操作

复核了 `docs` 的 90 份 Markdown 文档、主方案和细化索引的 79 条状态，以及模块清单的 27 个 ID。合并同一分支同期交付后，6 项已完成、55 项部分实现、6 项通过本地回环验收、7 项通过组件验收、5 项未开始。

macOS arm64、Rust stable 1.100.1。合并同期提交后，锁定依赖的离线工作区单元和集成测试通过 2,967 项，默认跳过 9 项。一个既有 NetBird 用例在并行运行时超时，单独复跑通过，完整 NetBird 测试二进制串行复跑 12 项全部通过。另跑 9 项 Pebble 回环测试并全部通过。文档测试独立执行通过，按配置跳过 13 项。严格 Clippy、无默认特性与全特性编译、格式、差异检查、模块清单、离线 API 目录门禁与 `actionlint` 通过。

上次远端 CI 的 Linux Clippy 未使用导入已在对应测试中收紧作用域。供应链门禁仍跟踪 `openidconnect` 引入的 `rsa 0.9.10` 的 `RUSTSEC-2023-0071`，等待上游提供使用已修复版本的兼容依赖。[上次 CI](https://github.com/houseme/ferrumgate/actions/runs/46280380115)

复测每站建连超时时，同一 debug 构建用 32 条持久回环连接请求 1 KiB 响应，两个 ABBA 序列每轮各获得 128,000 次 HTTP 200。启用 5 秒覆盖的平均吞吐分别比继承组低 4.4% 和 2.4%，两轮继承基线各自漂移约 3.5% 和 1.8%。覆盖组的 p95 分别为 434/451 和 459/445 微秒，继承组为 414/453 和 436/475 微秒。该对照覆盖同一构建的配置差异，发布构建、生产流量和建连失败场景仍待测量。

### WP-04 待确认时限与归档恢复

启动恢复在同一状态锁内记录启动并为待重启或批量暂缓的配置开始完整登记时限。已开始的未过期时限至少保留 45 秒。显式回退请求和启动次数上限优先。应用前校验所有归档名称，逐文件原子恢复并同步配置目录后才清理待确认状态。恢复失败保留状态供重试。工作包仍需接入生产保存登记、主动确认和运行中回退。

### WP-17 未采样时钟状态

`POST /api/system/selfcheck` 对未采样的时钟报告 `time.unavailable` 和 `info`，不附时钟偏差值。接口继续执行已有本机网络检查。可信时钟采样仍待接入。

### WP-31 上传证书的停用副本

`POST /api/ssl/certs/{key}/copy` 要求 `ssl:write`。现有上传 PEM 和输入元数据通过校验后，在源条目后插入停用副本。副本排除部署与签发状态，响应只含新条目键。保存使用精确版本比对并记录历史，进入下次重载时保持现有证书选择。

### WP-39 迁移边界与超时取整

`fgate migrate` 对尚无法等价表达的非根代理前缀在写入前报错。即使指定 `--force`，遇到该配置也保留现有目标。上游建连和响应头超时先按旧格式的毫秒范围校验，再向上取整为目录配置的秒值。

### WP-40 DDNS 任务排序

`PUT /api/ddns/tasks-order` 要求 `ddns:write`，接受所有任务键的完整排列。线性检查后移动原任务行，按精确版本保存并记录历史。原有任务字段、凭据及调度使用中的快照保留，新顺序在下次启动时应用。

### WP-66 File Browser 实例分组

`PUT /api/filebrowser/instances-group` 要求 `filebrowser:write`，每次最多接收 500 个实例键。分组名修剪后最多 64 个字符。未知键拒绝整批，重复提交不写历史。管理查询和受监督程序继续使用本次启动的快照，下次启动读到新分组。

### WP-67 下载文件名

本地流式下载对需转义的名称返回安全的 ASCII 回退名和 UTF-8 `filename*`，普通 ASCII 文件名保持原响应格式。响应头使用已选文件名，复用已打开文件和现有范围读取，没有额外磁盘读取。

### WP-70 拟用保留策略预览

Unix 管理员会话可用 `POST /api/backup/retention-preview` 提交最多 1 KiB 的保留份数和天数配置。复用有界私有目录扫描和现有清理候选计算，只返回候选归档基名。预览不打开归档、不保存策略或删除文件。原 GET 仍需 `backup:read`，使用已保存的策略。

### 2026-11-30 配置保真与管理入口验收

逐项核对 90 份 Markdown 文档、79 个工作包及 27 个运行模块的装配入口。状态基于实际 `fgate` 入口、已实现组件和执行证据。工作区并发改动期间，用 `ce8bae8` 基线和本轮文件构建独立副本，验收范围以该副本为准。

macOS arm64 与 Rust stable 1.100.1。隔离工作区的离线全量单元和集成测试通过 2,976 项，失败 0 项。另跑 9 项 Pebble 回环测试全部通过，文档测试执行成功并跳过 13 项预标记的示例。全量测试使用首次解析的锁文件。最终锁文件进一步保留 `tempfile` 原有的传递依赖，只提交 `curve25519-dalek` 变更。用最终锁文件复跑 57 项定向测试全部通过，另通过严格 Clippy、无默认特性与全特性编译和模块清单检查。工作区格式、差异及 `actionlint` 检查通过。

上一轮远端 CI 的测试（含离线 API 目录）、Linux Clippy、可选功能检查及构建矩阵均通过。供应链失败包含 `RUSTSEC-2026-0620` 和 `RUSTSEC-2023-0071`。本轮的 `Cargo.lock` 只更新 `curve25519-dalek` 到 5.1.0，在同一份本地告警库中重跑 `cargo audit --no-fetch` 后第一项消失。`openidconnect` 仍解析到受告警的 `rsa 0.9.10`，门禁继续报告该项。[上一轮 CI](https://github.com/houseme/ferrumgate/actions/runs/46431802296) · [RustSec 公告](https://rustsec.org/advisories/RUSTSEC-2026-0620.html)

### WP-04 超时回滚的重试

启动恢复先持久化超时回滚决定，再写入第一个还原文件。部分还原失败后即使系统时钟回拨，下一次启动仍继续回滚。完整状态读取复用有界普通文件读取逻辑。

### WP-11 核心 API 契约快照

现有 `xtask ci api-docs` 检查核心离线目录的 Markdown 路由全文及规范化 OpenAPI JSON 的 SHA-256。运行方式仍会在隔离目录重复导出并对比内容。改动核心路由或模型后，用 `FERRUMGATE_UPDATE_API_SNAPSHOT=1 cargo test --workspace --locked --test admin_docs` 有意刷新快照。可选模块的配置相关运行目录继续由各模块入口验收。

### WP-31 停用上传证书清理

`DELETE /api/ssl/certs/{key}` 需要 `ssl:write`，仅接受键唯一、已停用且无部署目标的上传条目。按照原配置版本保存并记录历史，保留其余条目的原有顺序。已加载证书继续按当前运行配置选择。

### WP-39 全局设置迁移

`fgate migrate` 写入包含关停时限、停用模块及自定义上游 CA 的 `ferrumgate.json`。相对 CA 转为以旧 TOML 所在目录为基准的绝对路径，保留用于轮换的符号链接。全局值与报告路径在发布文档前校验。强制迁移将既有配置文件移入独立备份目录，再发布已暂存的文件。

### WP-40 DDNS 任务元数据

`PUT /api/ddns/tasks/{key}/metadata` 需要 `ddns:write`，只接受名称和备注。读取原始任务行并按版本比对写入，重复提交不增加历史。运行中调度继续沿用启动配置，新元数据随下次启动应用。

### WP-66 File Browser 实例排序

`PUT /api/filebrowser/instances-order` 需要 `filebrowser:write`，接受最多 64 个实例键的完整排列。校验后线性重排原始配置行，按版本记录历史。下次启动按新顺序读取实例。

### WP-67 本地条目元数据

Unix 的 `GET /api/storage/files/{key}/stat?path=…` 是 FerrumGate 本地扩展，受 `storage:write` 权限保护。它复用 8 个并行读取名额，路径最多 4,096 字节。逐目录打开描述符，读取普通文件或目录元数据，拒绝受保护路径与符号链接。文件正文和目录列表无需读取。

### WP-70 即时配置归档导出

Unix 的本地备份模块可通过管理员会话访问 `GET /api/system/backup`。它在已打开的配置目录中读取当前私有根部 JSON，使用现有条目及大小限制生成 ZIP。打包复用备份工作锁，占用的下载名额随响应体释放。归档不发布到磁盘或记录为备份历史。文件按捕获过程逐项读取。

### WP-80 管理静态资源预压缩

`--admin-ui-dir` 支持普通资源旁的 `.gz` 文件，两种表示共用数量和字节预算。启动时流式解码验证伴随文件与原始内容一致。请求按现有内容协商返回缓存中的表示，范围请求使用原始字节。gzip 解码只在启动校验时执行。

### WP-96 构建计划选项目录

`cargo run --locked -p xtask -- build-plan --options` 展示模块分组、依赖、语言、预设与目标元数据，复用清单和打包规划。该查询无需输入，构建计划仍使用原有 JSON 请求。

### 2026-11-30 主线整合与并行交付

对照主线 `088182e` 与功能分支 `20845ff` 复核顶层资料、计划索引和 79 个工作包。131 条显式依赖可解析且无环。6 项已完成、55 项部分实现、6 项有回环验收、7 项有组件验收、5 项未开始。主线的配置保真、离线契约快照、管理资源预压缩和其他已有运维能力继续记录在各自小节。

### WP-04 回环确认与持久恢复

`GET /api/system/confirm/connect` 只接收无外部代理 Origin 的实际回环管理监听连接。要求可写管理员 Cookie 与匹配监听地址的 Host 和 Origin。确认文本限定 32 字节，单个占用名额使用 10 秒接入窗口。提交在状态锁内核对 TCP 生效时间、会话、阶段和待确认版本。启动超时回滚沿用写入首个还原文件前持久化回滚决定的实现。保存登记与运行中回退仍待接入。

### WP-64 被动端口和超时暂存

`PUT /api/ftp/settings` 新增 `passiveStart`、`passiveEnd`、`idleTimeout` 和 `connectionTimeout` 的暂存。复用启动校验和精确版本写入，重启后被动连接使用新配置。

### WP-69 有界后端采样

`/api/perf/sites` 使用同一运行配置代的匿名后端快照。每 5 秒复用已有计数器，单站最多读取 256 行。达到上限时标记截断。`backendConns` 从后端尝试开始计数。流式响应在收到响应头后继续计数，已接纳的 HTTP/1 WebSocket 按隧道生命周期计数。对应转发完成、失败、断开或排空时释放计数。数据进入已有历史与告警。

### WP-70 即时导出名额与排空

`GET /api/system/backup` 沿用主线 Unix 私有根部 JSON 的固定目录描述符和大小边界。成品 ZIP 占单独的响应名额，压缩使用既有执行锁。打包前后检查排空，慢下载期间可以继续流式归档下载和落盘备份。

### WP-86 站点登录皮肤与预览

站点 `loginStyle` 使用内置静态皮肤，并复用原密码和两步验证码表单。`POST /api/webservice/loginpage/preview` 要求 `webservice:write`，输入最多 4 KiB，允许样式、标题、说明和页脚选项。输出是转义后的 HTML，禁用脚本、外部资源及表单提交。预览不写配置，适用于界面的 `srcdoc`。

### WP-91 严格文档与契约门禁

CI 在离线目录快照检查之后执行 `xtask ci docs`，按警告即错误生成全工作区 Rustdoc。使用真实 `fgate api-docs` 更新确认与皮肤预览的 Markdown 和 OpenAPI 指纹。基线 `088182e` 的远端测试、Clippy、独立特性和构建矩阵通过，供应链 job 仍报告已知 RSA 依赖公告。上轮独立分支的最小矩阵演示进程退出用例曾失败，当前隔离快照的 macOS 最小特性定向回环通过。[主线 CI](https://github.com/houseme/ferrumgate/actions/runs/46442771832) · [独立分支 CI](https://github.com/houseme/ferrumgate/actions/runs/46443164242)

### WP-94 主动发布检查

`POST /api/system/update` 使用 `status:write` 和同源检查。活动请求合并执行，触发间隔至少 30 秒，总期限 60 秒。固定访问官方 GitHub HTTPS 发布与公告端点，限制出站、代理配置或排空阻止直连。读路径继续返回脱敏缓存，检查失败保留上次成功结果。演示模式只挂载缓存状态。

### WP-62 计划任务备注

`PUT /api/cron/tasks/{key}/remark` 要求 `cron:write`，接受修剪后最多 512 字符的备注。修改通过已有事务式写入保存，仅更新展示元数据，保留已安排的计时器。相同备注重复提交不会写盘。

### WP-69 Linux 托管进程

性能采样在 Linux 的既有 5 秒循环内读取最多 64 条排序后的托管进程登记。采用同一条 `/proc/<pid>/stat` 记录验证直接父进程、启动时间、CPU 计数和 RSS，遇 PID 复用时重建基线。已离开快照的登记当轮回收。管理接口沿用已有脱敏进程视图，其他平台仍按各自运行入口验收。

在 macOS arm64、Rust stable 1.100.1 上运行锁定依赖的离线全工作区测试。首轮 2,982 项通过，22 项忽略，1 项预览用例因夹具缺少启用的监听器而失败。补齐回环监听后，Web 管理的 14 项测试和离线契约快照复跑通过，合计覆盖 2,983 项。格式、差异、模块清单、`actionlint` 与本机和 Linux x86_64 的严格 Clippy、Rustdoc 检查通过。Linux 实际子进程的集成用例已通过目标编译，运行结果以 Linux CI 为准。生产负载性能和真实外部更新通路仍待实测。

### 2026-11-30 配置安全与资源再验证

从 `088182e` 开始复核 90 份 Markdown 文档、79 个工作包和 27 个运行模块的装配入口。本轮改动合入 `3109f4b`，保留同期 11 个远端提交并同步两份进度表。当前 6 项已完成，55 项部分实现，6 项通过本地回环验收，7 项通过组件验收，5 项未开始。`088182e` 的 GitHub CI 测试、Linux Clippy、特性隔离和构建矩阵通过。供应链检查仍报告 `rsa 0.9.10` 的 `RUSTSEC-2023-0071`。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46442771832)

合并候选在 macOS arm64、Rust stable 1.100.1 上通过 2,991 项锁定依赖的离线单元和集成测试，失败 0 项。默认跳过的 9 项 ACME 用例使用本机已有的 Pebble 构建单独跑通。文档测试按配置跳过 13 项。严格 Rustdoc、严格 Clippy、无默认特性和全特性构建、模块清单、核心离线 API 快照、格式、差异及 `actionlint` 均通过。固定 Linux 发布资产的首次 CI 运行待验。

同一台 macOS arm64 主机、Rust stable 1.100.1 的 debug 构建，用 32 条持久 HTTP/1.1 回环连接请求 1 KiB 上游响应。`3109f4b` 基线与合并后的候选使用相同的默认建连超时，按 ABBA 运行，每轮预热 38,400 次并获得 128,000 次 HTTP 200。吞吐依次为 31,759、30,831、31,831、30,917 请求/秒，p95 依次为 449、497、450、486 微秒。候选平均吞吐低 0.02%，两轮基线漂移 2.65%。这组本地负载未检出可区分的吞吐变化，发布构建及生产负载仍待测量。

### WP-04 待确认状态防覆盖

启动恢复、登记和回滚更新严格读取已有待确认状态。损坏状态会保留原文件并报告解析位置。重复登记沿用首份归档、启动次数及待重启状态。回滚已锁定时拒绝新的登记。

### WP-31 上传证书启停暂存

`PUT /api/ssl/certs/{key}/enable` 要求 `ssl:write`。自动续期关闭时，可暂存有唯一键且无部署目标的上传证书启停。候选配置须保留已保存配置中的 SNI 和 IP 回退选择，允许补充原来没有证书覆盖的名称。改动通过版本比对保存，重载后生效。核心 API 目录已更新对应路由。

### WP-39 相对证书路径迁移

迁移保留以旧 TOML 所在目录为基准的证书和私钥路径，以及轮换使用的符号链接。发布前校验源文件，并拒绝报告、配置输出和静态站点根目录与受保护输入重叠。

### WP-40 DDNS 记录排序与分组

`PUT /api/ddns/tasks/{key}/records-layout` 要求 `ddns:write`，接受同一任务内最多 1,000 条记录键的完整排列和可选分组。变更在新版本中移动原始行，保留未改字段和凭据，下次启动生效。

### WP-62 计划触发预检

`POST /api/cron/parse` 接受最多 4 KiB 的请求体。提供 RFC 3339 `after` 时复用活动调度时区，返回严格晚于该时刻的 UTC `nextRun`。无可计算时刻时返回空值。预检不会执行任务或写入配置。

### WP-66 File Browser 实例名称

`PUT /api/filebrowser/instances/{key}/name` 要求 `filebrowser:write`，提交经修剪的 1 至 128 字符名称。原实例键和已保存字段保留，下次启动读取新名称。冲突和重复提交分别按已有冲突与幂等路径处理。

### WP-68 通知规则匹配预览

`POST /api/notify/rules/{key}/preview` 要求 `notify:write`，接受最多 1 KiB 的注册事件及可选级别。返回匹配结果，复用启用状态、事件条件和级别门槛。预览不会投递通知或写入配置与去重状态。

### WP-72 WOL 设备名称

`PUT /api/wol/devices/{key}/name` 要求 `wol:write`。名称修剪后须为 1 至 128 字符，通过版本比对保存并记入历史。下次启动读取新名称，发送地址、设备 MAC 及凭据保留。

### WP-80 管理静态资源再验证

原始资源、gzip 表示和渲染后的各入口首页在启动时计算各自的强 ETag。GET 或 HEAD 命中 `If-None-Match` 时返回 304。范围续传使用原始表示的强 `If-Range`。请求复用启动快照中的标签与资源。兼容网关在传输阶段改写的首页不携带标签。[HTTP 语义](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.2)

### WP-91 远端 Pebble 验收

GitHub Actions 在现有 Ubuntu 测试作业下载官方 Pebble 与挑战服务 v2.10.3，校验各自的固定 SHA-256 后提取二进制。`xtask ci pebble` 使用明确的临时路径，复用工作区默认特性构建，离线串行运行 ACME 回环用例。首次远端运行待验。[官方发布资产](https://github.com/letsencrypt/pebble/releases/expanded_assets/v2.10.3)

### 2026-12-01 保存确认与运行能力验收

以 `41fb343` 的生产入口复核 `docs` 的九份顶层文档与细化索引。79 个工作包和 131 条显式依赖均已核对，依赖图无环。6 项已完成、55 项部分实现、6 项有回环验收、7 项有组件验收、5 项未开始。基线的固定版本 Pebble 下载校验、ACME 回环、离线核心快照、Rustdoc、独立特性和构建矩阵均通过，供应链检查仍有既有依赖告警。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46453546320)

### WP-04 生产设置的写前确认

具备写权限的管理员从实际回环管理 TCP 监听访问 `PUT /api/system/settings`，可以用 `X-Gately-Confirm: 1` 暂存 `disabledModules` 变更。登记复用确认 WebSocket 的 Host、Origin 和来源校验。在设置写入前先将原稿和候选版本同步到待确认状态。持锁的精确版本写入与确认、恢复使用同一锁序。候选配置尚未发布或随后被普通写入替代时，恢复和确认保护磁盘上的新版本。有效候选重启后进入确认窗口。普通 PUT 延用原有保存契约。

### WP-63 WebDAV 回环 TLS

目录模式的 `webdav.json` 显式设置 `tls: true` 后，回环监听使用同一配置目录网关的证书索引。SSL 模块须启用。每次握手按 DNS SNI 在当代索引选择证书，索引热加载后新握手使用新证书。缺少证书提供能力时不绑定。未知 SNI、缺少 DNS 名和明文连接均被拒绝。仍复用原共享用户认证、受限文件根和有界连接处理。

### WP-70 恢复差异预检

管理员对本地普通或加密归档发起原预检请求时，响应新增 `changes`。只返回新增、替换、相同和保留账户四类的安全配置基名。比较从固定配置目录描述符读取普通私有文件，使用 8 KiB 比较缓冲并复用备份执行锁。请求取消和排空可结束比较。预检不写盘，也不输出配置内容、绝对路径或摘要。

### WP-80 Rust/WASM 网关烟测

用 Trunk 0.22.2 与 wasm-bindgen 0.2.130 构建独立烟测。关闭 Trunk 的内联挂载脚本，改用同源外部模块加载 WASM，沿用现有 CSP。Chrome 经实际 `fgate` 的 Unix 网关前缀启动，三个独立浏览器上下文均通过 WASM 挂载、哈希导航及守卫。fetch 和 XHR 向正确前缀发送测试请求头，WebSocket 到达相同前缀后按未授权拒绝。烟测 WASM 为 73,712 字节，gzip 为 20,892 字节。三次管理直连的 WASM 响应结束时间为 33.7～38.0 毫秒，网关前缀三次为 37.7～41.9 毫秒。两组使用独立浏览器上下文，只覆盖这个本机烟测。独立的 Leptos 0.8.23 CSR 探针使用锁定依赖完成离线 release 构建，直连和前缀各通过三个浏览器上下文。WASM 为 176,311 字节，浏览器接收 46,895 字节 gzip。前缀 WASM 响应结束为 45.6～52.8 毫秒，首屏绘制为 72～80 毫秒。探针使用独立的 Rust 哈希门控。产品管理壳、产物嵌入及完整鉴权联调仍待验收。

### WP-86 站点登录品牌

现有站点配置 API 保存可选 `loginBranding.title` 和 `loginBranding.description`，分别最多 60 和 160 字符。渲染按纯文本转义，空文字使用原默认文案。继续沿用 `loginStyle`、登录表单和 CSP，条件保存及重载后对访客生效。

### WP-94 显式自动发布检查

部署端使用 `FERRUMGATE_AUTO_UPDATE_CHECK=1` 开启自动检查，并继续受 `disableUpdateCheck`、限制出站、配置代理、环境代理、演示模式和排空约束。复用原检查时限、退避及手动检查的单任务机制。调度器由管理实例持有，手动刷新后重新计算下一次检查。状态只报告有效策略。发布检查不会安装二进制。

macOS arm64 使用 Rust stable 1.100.1。锁定依赖的离线全工作区首轮通过 2,999 项，忽略 22 项。WebDAV TLS 用例因合成上传证书缺少必填备注未能启动。补齐备注后，WebDAV 三项回归全部通过，覆盖认证、明文与错误 SNI 拒绝、热换证和排空。结合复验共覆盖 3,000 项。离线核心 API 快照对比通过，格式、差异、工作流以及 macOS arm64 和 Linux x86_64 的严格 Clippy 与 Rustdoc 均通过。外部提供商和生产负载仍需各自场景的验收。

本机额外用相同的 debug 构建参数做 A1/B1/B2/A2 回环对照。32 条持久 HTTP/1.1 连接访问同一 1 KiB 固定响应，打开站点统计，每轮预热 9,600 次并录得 128,000 次 HTTP 200。首轮基线吞吐漂移 6.03%，超过 3% 门槛，本轮不做归因。同二进制和负载的复测基线漂移 0.34%，候选平均吞吐较基线低 0.58%。基线 p99 为 470～472 微秒，候选为 462～520 微秒。基线进程 RSS 为 45,856～45,904 KiB，候选为 45,904～46,000 KiB。结果覆盖本机固定响应，正式 TLS 与真实负载的性能仍待分别测量。

### 2026-12-01 运维预检与构建标识

从 `41fb343` 开始复核 90 份 Markdown 文档、79 个工作包和 27 个运行模块。本轮改动整合到 `6f04e9c`，保留同期 6 个远端提交。主方案与本地细化索引一致。6 项已完成，55 项部分实现，6 项有本地回环验收，7 项有组件验收，5 项未开始。

macOS arm64、Rust stable 1.100.1。34 项定向测试通过。离线工作区单元和集成测试首轮 2,998 项通过，9 项默认跳过。唯一失败的新增 DDNS 用例缺少版本历史初始化，补齐夹具后 71 项 DDNS 单测与 DDNS CLI 回环均通过。默认跳过的 9 项 Pebble 用例已单独跑通。格式、严格 Clippy、Rustdoc、无默认特性和全特性构建、模块清单、API 契约、`actionlint` 及差异检查通过。

整合远端提交后，复跑核心 API 契约及备份、回滚、WebDAV、Web 监听和更新接口，33 项 CLI 集成测试通过。配置与备份两个 crate 的 52 项单测通过。整合版本的严格 Clippy、Rustdoc、无默认特性和全特性构建均通过。

整合远端提交前，同一台 macOS arm64 主机上的 debug 构建以 32 条持久 HTTP/1.1 回环连接请求 1 KiB 上游响应。基线为 `41fb343`，候选沿用同一配置及默认建连超时。每轮预热 38,400 次并获得 128,000 次 HTTP 200。首轮 ABBA 吞吐依次为 31,028、25,774、28,320、24,043 请求/秒，p95 为 444、678、497、605 微秒。空闲后复测吞吐为 26,768、28,608、33,412、30,435 请求/秒，p95 为 532、520、415、498 微秒。两轮基线漂移绝对值为 22.51% 和 13.70%，均超出 5% 门槛。两组结果仅记录实测值，候选吞吐或延迟的回归结论仍待稳定环境验证。

### WP-04 恢复与待确认状态互斥

备份恢复组件在创建恢复前快照之前取得待确认状态锁，沿用停用模块设置写前登记的锁序。它持锁完成配置写入，随后持久清除待确认状态。锁竞争在写入前返回。配置应用失败时保留待确认文件与恢复前快照。当部分应用已经替换候选配置时，下次启动按候选版本核对规则处理该确认意图。更多生产写入登记、生产恢复入口、整份备份原子恢复和运行中自动回退仍待接入。

### WP-29 停用草稿链接替换

`PUT /api/webservice/panels/{key}/links` 需要 `webservice:write`。仅可替换停用、无分组或复杂链接的草稿，按提交顺序保存普通链接。候选配置沿用校验、版本比对和历史。核心离线 API 快照包含新路由。

### WP-40 DDNS 记录启停暂存

`PUT /api/ddns/tasks/{key}/records/{record}/enable` 需要 `ddns:write`，接收最多 1 KiB 的布尔请求。启用前复用任务及记录校验，保存仅更新目标记录的状态。变更随下次启动生效，原凭据和其他字段保留。

### WP-62 多次触发预检

`POST /api/cron/parse` 在带 RFC 3339 `after` 的请求中接受 `count` 1 至 5，按活动调度时区返回严格递增的 UTC `nextRuns`。缺少 `count` 时沿用旧响应。预检不执行任务或写入配置。

### WP-64 FTP 设置预检

`POST /api/ftp/settings/preview` 需要 `ftp:write`，接收最多 4 KiB 的监听、被动端口与超时变更。候选值复用暂存和启动校验，响应仅包含有效设置。预检不会绑定端口、启动服务或写入配置。

### WP-67 本地挂载预检

`POST /api/storage/mounts/{key}/test` 需要 `storage:write`，复用共享读取名额和受限目录枚举，检查已启用的本地挂载并返回条目数、类型及只读属性。远程、停用或落入受保护路径的挂载会被拒绝。

### WP-70 上传备份只读预检

Unix 管理员会话可用 `POST /api/system/restore/preflight` 提交最多 64 MiB 的明文 ZIP。一次最多接收一个上传，120 秒为接收总期限，复用空闲、速率及归档边界。上传预检与本地归档预检共用 ZIP 校验。上传响应只含条目数和账户项标志，本地归档继续返回当前配置的差异清单。预检不会发布归档、写入配置或记录历史。

### WP-72 WOL 设备备注

`PUT /api/wol/devices/{key}/remark` 需要 `wol:write`，允许提交修剪后至多 512 字符的展示备注。按版本比对暂存，空值清除，重启后可见。设备键与发送参数保持原值。

### WP-80 嵌套管理资源

`--admin-ui-dir` 在启动时读取 `assets/` 下最多四级目录，含 `assets/` 本身，总目录数至多 128。沿用描述符验证、文件数量、字节上限和 gzip 完整性检查。TCP 及 Unix 网关通过已加载的资源快照响应。

### WP-91 Linux Pebble 回环验收

`41fb343` 的 GitHub Actions 完成 Pebble v2.10.3 发布资产摘要校验和 Linux ACME 回环测试。测试、严格 Clippy、独立特性和构建矩阵通过。供应链检查仍有既有告警。[GitHub CI](https://github.com/houseme/ferrumgate/actions/runs/46453546320)

### WP-96 版本化产物键

离线 `build-plan` 可提供 `version`，按发布版本、生效语言、排序后的模块和规范目标生成 SHA-256 `artifactKey`。等价的模块与目标选择得到相同值，版本或产物范围变化会得到新值。省略版本时保留原有响应。

### 2026-12-01 管理壳与协议验收

按 `6f04e9c` 开始复核九份顶层文档、计划索引、79 个工作包与运行入口，并把当前功能与 `d025f53` 的同期主线交付合并验收。131 条显式依赖可解析且无环。6 项已完成、55 项部分实现、6 项有回环验收、7 项有组件验收、5 项未开始。端到端测试证据与外部依赖验收仍按各条目记录。

### WP-04 撤销待重启设置

实际回环管理 TCP 上的可写管理员会话可用 `POST /api/system/confirm/rollback` 撤销尚待重启的 `disabledModules` 改动。先持久化回滚决定，再按确切版本恢复并同步原稿和内存。已经生效或被较新普通写入替代的候选返回 409。回环限制、配置 CAS 和原确认连接保持同一锁序。

### WP-60 容器单次统计

`GET /api/docker/containers/{id}/stats` 需要 `docker:read`，沿用 12～64 位十六进制 ID。只经显式本地 Unix socket 请求 `stats?stream=false`，最多 4 个并行请求，期限 3 秒，响应上限 4 MiB。只返回 CPU、内存、网络与块 I/O 汇总和进程数。

### WP-64 回环 FTPS

目录配置 `ftp.json` 的 `tlsMode: 1` 与 `2` 分别启用回环显式和隐式 FTPS，使用同配置目录网关的实时 DNS SNI 证书索引。缺少提供器时不绑定。强制 TLS 模式要求 PBSZ 与 PROT P，拒绝 PROT C。上传在数据握手成功后才打开目标文件。原模式 0 继续支持回环被动 FTP。

### WP-80 可部署管理壳

在安装 Rust stable、`wasm32-unknown-unknown`、Trunk 0.22.2、wasm-bindgen 0.2.130 和 gzip 的环境运行以下命令。使用已准备依赖缓存时可将 `--offline` 传给 `ui-build`。

```bash
cargo run --locked -p xtask -- ui-build
fgate run -c <配置目录> --admin-listen 127.0.0.1:8080 --admin-ui-dir target/admin-ui/<构建摘要>
```

构建结果打印可部署的内容寻址目录，含确定性 gzip 表示。使用独立 UI 锁文件和同源外部 WASM 加载模块。管理壳提供密码登录、两步验证码流程、强制改密、Cookie 会话恢复和退出，以及读取真实 `/api/status` 的只读总览。浏览器接口跟随服务端的前缀 `<base>`，仅发送同源请求。网关只为有效同源的登录、改密与退出请求补齐外部端口，内层认证继续验证账户和权限。

构建重复输出同一摘要目录。WASM 原始大小为 654,982 字节，gzip 为 123,487 字节。实际 `fgate` 验证 gzip 解压一致和 ETag 304。Chrome 的管理 TCP 与真实 `/app/gately/` Unix 网关均完成首次登录、强制改密、重登、真实 TOTP、总览刷新、会话恢复、只读账户和退出。两组录得 49 条预期同源 API 请求，零脚本异常。390 像素宽视口无横向溢出。未带客户端地址的网关密码认证复用现有限流预算和独立来源桶，登录防护事件省略 IP。

macOS arm64、Rust stable 1.100.1。合并后的锁定依赖离线全工作区通过 3,012 项，忽略 22 项，失败 0 项。原 FTPS 无可用证书的设置边界与旧防护路径完成回归，真实显式 FTPS 用例验证数据保护、失败上传保留原文件和换证。容器统计通过合成 Unix socket 验证与引擎的 HTTP 调用契约。API 快照、格式、差异、工作流、模块清单、本机与 Linux x86_64 严格 Clippy 和 Rustdoc 均通过。最小、仅 FTP 和仅 WebDAV 构建通过。UI 使用锁定的独立 Wasm 工作区验收，实际 Docker、完整管理页及生产负载还需分别验证。

### 2026-12-01 运维预览与服务接线

从 `d025f53` 复核 90 份 Markdown 文档、79 个工作包和 27 个运行模块。整合到 `1d6c0de`，保留同期七个远端提交，采用其中的管理壳、回环 FTPS 和撤销确认。主方案与本地细化索引一致。当前 6 项已完成，55 项部分实现，6 项有本地回环验收，7 项有组件验收，5 项未开始。

在 macOS arm64 与 Rust stable 1.100.1 上，整合前的隔离工作区通过 3,015 项单元和集成测试，9 项默认跳过。采用远端 FTPS 实现并合并确认状态逻辑后，复跑 50 项 CLI 测试及 66 项配置、FTP 与备份单测，全部通过。CLI 回归实际验证了尚未生效的同名证书遮盖有效证书时，必需 TLS 的 FTP 监听不会绑定。整合版通过 `fmt`、严格 Clippy 和 Rustdoc、核心 API 契约、模块清单、无默认特性和全特性构建。9 项本机 Pebble 回环也全部通过。

同一 macOS arm64 主机的 debug 构建使用 `1d6c0de` 基线，32 条持久 HTTP/1.1 连接请求 1 KiB 固定上游响应，沿用相同配置及建连超时。首轮 ABBA 每轮获得 128,000 次 HTTP 200，基线漂移 10.15%，超出 5% 门槛。增加两轮热身后，每轮 256,000 个请求的 ABBA 吞吐依次为 34,470、24,674、31,181、33,137 请求/秒。基线漂移为 3.87%，两个候选样本的 p95 分别为 930 和 472 微秒。交错复验 A/B/A/B/A 的吞吐为 28,599、28,922、27,924、27,087、26,261 请求/秒。前一组的候选相对相邻基线均值高 2.34%，后一组的基线漂移 5.96%，超出门槛。未得到可稳定归因的性能变化，结果仅覆盖该本机 debug 负载。

### WP-04 过时确认重新登记

普通保存替换待确认候选后，新登记在既有锁序内核对当前原稿字节。候选确认意图已过时、未锁定回滚且新写入原稿匹配时可重新登记，回滚归档保留普通保存的最新字节。已锁定的回滚仍可用于重试内存发布。

### WP-29 普通草稿预览

`POST /api/webservice/panels-preview` 需要 `webservice:write`。用最多 128 KiB 的请求体和四个共享工作名额渲染未保存的普通草稿，返回含限制性 CSP 的 HTML。预览复用普通链接校验和现有渲染器，配置与历史保持原样。核心 API 快照包含新路由。

### WP-40 DDNS 脱敏记录清单

`GET /api/ddns/tasks/{key}/records` 需要 `ddns:read`。从活动配置返回至多 1,000 条记录的键、启停、主域、子域、类型、TTL 和分组。响应省略记录值与凭据，管理端可据此选择已有暂存操作的记录。

### WP-62 指定时区触发预检

`POST /api/cron/parse` 的 `after` 预检可提供 `timeZone`，使用调度器的内嵌 IANA 时区数据库解析，最多返回 5 个 UTC 时刻。省略时区继续使用活动调度时区。预检不执行任务或写入配置。

### WP-64 FTPS 就绪选证

必需 TLS 的 FTP 监听按单一配置代核对实际会被选中的 DNS 证书及其有效期。同名的未来证书遮盖当前证书时，绑定条件与实际握手一致。回环接线、显式与隐式模式及受保护被动数据通道见 [回环 FTPS](#wp-64-回环-ftps)。

### WP-67 本地挂载草稿

Unix `POST /api/storage/mounts` 需要 `storage:write`，接收最多 8 KiB 请求，可暂存停用的本地挂载。默认只读，路径必须通过现有目录与保护校验。按配置原始版本追加并记录历史，响应返回新键。运行实例沿用启动快照。

### WP-70 上传归档差异预检

上传 ZIP 预检可用 `compare=true` 比较当前配置，返回新增、替换、相同与保留的安全文件名。与本地归档预检共用描述符安全比较和取消机制。默认响应仍只有条目数和账户项标志，上传、内存及并发预算保持原值。

### WP-72 设备唤醒就绪状态

`GET /api/wol/devices/{key}/readiness` 需要 `wol:read`。从启动时已验证的唤醒计划、启用状态和当前出站策略计算就绪状态。响应无需触发在线探测或发送唤醒包。

### WP-80 管理资源离线预检

`fgate check --dir DIR --admin-ui-dir UI` 可通过生产资源加载器校验构建目录。可选 `--gateway-prefix` 检查网关前缀下的入口资源，沿用目录深度、gzip、符号链接和字节预算。预检无需绑定监听或写入配置。

### WP-91 当前 CI 验收

`d025f53` 的 GitHub 测试作业通过离线 API 契约、严格 Rustdoc、官方 Pebble v2.10.3 资产校验和 Linux ACME 回环。供应链失败日志仍报告已知的 `RUSTSEC-2023-0071`。[测试作业](https://github.com/houseme/ferrumgate/actions/runs/46461466058/job/141998550198) · [供应链作业](https://github.com/houseme/ferrumgate/actions/runs/46461466058/job/141998550389)

### WP-96 本地 tar 产物名预览

带 `version` 的 `build-plan` 返回 `tarArchives`，按所选可打包 tar 目标复用实际发布文件名规则。未选择 tar 目标时返回空列表。省略版本时保持原来的响应形状及排序。

### 2026-12-01 管理页面与批量隔离验收

以 `1d6c0de` 为基线复核顶层文档、运行入口和计划索引，并结合 `c57cc40` 的同期交付验收。主计划、索引与细化工作包共 79 项，131 条显式依赖无环。WP-81、82、83、85 的首个切片进入部分实现。当前有 6 项完成、59 项部分实现、6 项通过回环验收、7 项通过组件验收、1 项未开始。

### WP-05 批量丢弃的回滚隔离

`POST /api/system/changeset/discard` 只在确认锁内标记属于暂缓批次的记录，保留独立保存和原有回滚决定。读写状态失败时返回 503 并保留队列。开始、应用与丢弃共用一个并发名额，延迟应用释放队列前保留名额。仍需生产模块登记候选监听与批量保存。

### WP-81 列表筛选与分页

共享 Rust 列表逻辑提供按指定字段筛选、稳定排序和页码裁剪。总览每页 10 个模块。站点页复用同组逻辑，每表每页最多 50 行。过滤和翻页使用已读取的数据。

### WP-82 Web 监听器与站点

`#/web` 读取 `GET /api/webservice/listeners`。仅在选定的合法监听器键上读取 `/api/webservice/listeners/{key}/sites`。页面显示启停、域名、类型和端口，复用现有读取范围与脱敏。选择与手动刷新产生请求。页面未提供配置写入。

### WP-83 站点性能快照

`#/performance` 读取 `GET /api/perf/sites`，最多渲染 64 个站点，使用原生计量条显示请求率。其余数据显示错误比例、活跃请求、响应头延迟与后端健康汇总。缺失采样独立显示，读取忽略后端明细与地址。页面进入与手动刷新获取快照。

### WP-85 构建信息与最近日志

`#/system` 使用同源请求并行读取 `GET /api/system/info` 和 `GET /api/logs?limit=50`。构建信息只展示运行环境、版本、语言与模块数。最近日志按纯文本显示，权限及脱敏由后端处理。页面不取配置目录和日志扩展字段，日志仅按按钮刷新。

Chrome 直连与实际 Unix `/app/gately/` 前缀均通过。管理员和只读会话验证 55 个站点、总览和站点分页、两个有流量站点、构建信息和最近日志。匿名深链登录后恢复目标，导航保持页面查询。重载、返回及迟到监听器响应均通过。性能和日志各观察 5.3 秒没有轮询，两路分别录得 47 和 46 条同源 API 请求，脚本异常为 0。390 像素视口无横向溢出。锁定构建的 WASM 为 1,475,641 字节，gzip 为 248,340 字节。

合并快照使用 macOS arm64 与 Rust stable 1.100.1。锁定依赖的离线全工作区测试通过 3,019 项，忽略 22 项，失败 0 项。独立 UI 的六项 Rust 测试、WASM 严格 Clippy 与锁定发布构建通过。各中间页面提交也通过独立 WASM 编译。API 目录快照、格式、差异、工作流、模块清单、最小构建以及本机与 Linux x86_64 的严格 Clippy 和 Rustdoc 通过。合并版 Chrome 短复验分别录得直连 44 条、Unix 网关 42 条同源 API 请求，零脚本异常。该验证覆盖本机管理流量，生产负载仍待测量。

### 2026-12-01 首个运维页与账号轮换

按 `92a17c3` 复核顶层文档、生产入口、79 个工作包及其细化索引。131 条显式依赖可解析且无环。首个运维页接入后，6 项完成、60 项部分实现、6 项有回环验收、7 项有组件验收。所有工作包已有交付或组件记录。

### WP-63 共享账号密码暂存

`PUT /api/fileusers/{name}/password` 需要 `fileusers:write`。只修改已存合法 bcrypt 密码的账号，输入至少 8 字符且最多 72 个 UTF-8 字节。通过原始版本比对保存和记录历史，回复只含结果与重启提示。明文兼容账号、其他用户与目录权限保持原样。重启后加载新凭据。

### WP-83 主机采样历史

在 `#/performance` 首次展开历史时读取 `GET /api/perf/overview`。最近 60 秒与最近 1 小时各至多展示 12 和 60 个带时间戳的样本。CPU 百分比和进程 RSS 共用当前窗口，缺采样与实际零值区别展示。切换指标和折叠重开使用已读数据，时间范围更改和手动刷新才发送新请求。

### WP-84 Docker 只读运维页

`#/docker` 通过现有 `docker:read` 入口读取容器清单。每页最多显示 50 个容器，筛选与分页在本地执行。合法十六进制容器 ID 被选择后，读取一次 `/api/docker/containers/{id}/stats`，展示既有 CPU、内存、网络、块 I/O 和进程汇总。页面只在进入或用户操作时请求。

### WP-85 备份与管理员审计

`#/backup` 读取 `GET /api/backup/status` 和 `/api/backup/list`，展示状态、时间及归档安全基名和大小。归档每页最多 50 项，不读取归档正文。`#/audit` 使用原有管理员会话权限读取最近 50 条审计记录，类别、文本筛选与每页 15 条分页在本地运行。页面纯文本显示，移除查询、片段和详细错误字段。只读会话访问审计深链时回到总览。服务端仍负责最终权限验证。

恢复后的锁定 WASM 构建为 2,305,803 字节，gzip 为 333,746 字节。真实 Chrome 管理 TCP 和 Unix 网关前缀各录得 28 条预期同源 API 响应，均收到了 gzip。合成 Unix Docker socket 提供两个容器，分别按点击读取单次统计。备份页读取实际本地 ZIP 的元数据。管理员可读取测试生成的审计记录，只读会话未发送审计请求。两种身份均读到非零 RSS 历史样本，指标切换不补发请求，观察 5.5 秒无轮询。390 像素布局无横向溢出，脚本异常为 0。

恢复后使用 macOS arm64 与 Rust stable 1.100.1 重新验收。锁定依赖的离线全工作区通过 3,020 项，忽略 22 项，失败 0 项。独立 UI 的 11 项 Rust 测试、WASM 严格 Clippy、锁定发布构建及 Docker 独立功能提交编译均通过。离线核心 API 快照、本机与 Linux x86_64 严格 Clippy 和 Rustdoc、最小及仅 WebDAV 构建、格式、差异、工作流和模块清单均通过。真实 Docker 引擎与生产负载仍需实测。

### 2026-12-01 管理列表与运维暂存

从 `c57cc40` 开始复核 90 份 Markdown 文档、79 个工作包及 27 个模块 ID。先整合到 `92a17c3`，再合入以 `936ee13` 为止的运维视图与账号轮换。主方案与本地细化索引一致。当前 6 项已完成，60 项部分实现，6 项有回环验收，7 项有组件验收。

本轮基于 `92a17c3` 的快照在 macOS arm64、Rust stable 1.100.1 和独立 Cargo 构建目录中通过 3,023 项锁定依赖的离线工作区测试，失败 0 项。默认跳过的 9 项 Pebble 回环全部单独通过。文档测试按配置跳过 13 项。格式、严格 Clippy 与 Rustdoc、核心 API 契约、模块清单、无默认特性和全特性构建、`actionlint` 及差异检查均通过。

管理台通过 6 项宿主单测和锁定依赖的离线 Trunk release 构建。通过本地服务加载产物并在 Chrome 登录后，确认总览的 27 个模块显示三页，刷新后留在第 2 页，按 `DOCKER` 筛选后再次刷新仍显示该查询和唯一结果。首次未登录的会话请求返回 401，浏览器的 favicon 请求返回 404。

整合 `936ee13` 后，WebDAV、核心 API、Web 管理、DDNS、Docker、存储与备份共 24 项回归通过。管理台 11 项宿主单测和离线发布构建通过。Chrome 使用最终整合的后端及构建产物，复验筛选和页码保持，并确认 Docker、备份和审计入口仍可见。

以 `92a17c3` 为基线对本轮代码做同机回环 HTTP/1.1 代理 ABBA 对照。8 条长连接请求固定 1 KiB 响应，每轮 80,000 次均返回 HTTP 200。A1/B1/B2/A2 吞吐依次为 36,971 / 36,782 / 35,684 / 35,656 请求每秒，p95 依次为 278 / 281 / 294 / 294 微秒。候选平均吞吐较基线低 0.22%，基线首尾漂移 3.55%，该负载下未得到可区分的吞吐变化。

### WP-29 停用面板外观暂存

`PUT /api/webservice/panels/{key}/appearance` 需要 `webservice:write`，接收最多 8 KiB 的标题、副标题、描述及桌面和移动端列数。仅允许停用面板，保存使用候选配置校验、版本比对和历史。已有富链接和分组保留，核心 API 快照包含新路由。

### WP-40 DDNS 停用记录草稿

`POST /api/ddns/tasks/{key}/records` 需要 `ddns:write`，接收最多 8 KiB 的记录草稿，复用任务和提供商配置规则。仅追加停用记录，返回记录键。完整原稿按版本比对保存，新草稿随下次启动可见，等价的显式键请求可重复提交。

### WP-43 执行文件忙探测重试

安装版本探测只在进程启动返回 `ExecutableFileBusy` 时等待 20 毫秒并重试一次，沿用总期限。新增 Linux 回归覆盖写描述符释放后的探测。本机 Linux arm64 的独立并发实验在 1,280 次启动中复现了 251 次繁忙错误，加入一次重试后未再出现该错误。`c57cc40` 的远端安装失败日志未记录实际系统错误码。[Rust 上游记录](https://github.com/rust-lang/rust/issues/114554)

### WP-60 镜像清单

`GET /api/docker/images` 需要 `docker:read`，通过显式配置的 Unix socket 查询固定的 Engine 镜像清单。复用四个读取名额和 3 秒期限，读取上限 4 MiB、至多 1,000 条。响应包含镜像标识、标签、摘要、时间、大小、容器数和悬空标记。[Docker Engine API](https://docs.docker.com/reference/api/engine/version/v1.52/)

### WP-67 本地挂载启停暂存

Unix `PUT /api/storage/mounts/{key}/enable` 需要 `storage:write`，接受最多 1 KiB 的布尔请求。仅本地挂载可通过该入口暂存，启用前重新打开运行时使用的受限路径。保存只更新启用值，使用精确版本比对和历史，变化在重启后应用。

### WP-70 本地备份摘要核验

Unix 管理员会话可用 `POST /api/backup/local/{name}/verify` 发送最多 1 KiB 的 JSON，提交 64 个十六进制字符的 SHA-256。用已有下载名额及固定描述符读取原始归档字节，64 KiB 分块下检查取消、30 秒期限和文件变更。响应只给匹配结果。

### WP-81 总览模块列表

沿用总览与 Web 只读页的共用搜索、排序和分页控件。总览刷新时在应用状态中保留搜索词与页码，数据减少时收拢并保存页码。进入登录或改密流程时重置总览查询。通用列表编辑、跨页选择和批量操作仍待接入。

### WP-91 管理界面构建门禁

独立 Ubuntu 作业预取 UI 锁文件的全部依赖，供 Trunk 读取未按目标筛选的 Cargo 元数据，并校验 Trunk 0.22.2 和 wasm-bindgen 0.2.130 的发布资产。`xtask ci ui` 离线运行 UI 格式检查、宿主单测与现有 Trunk release 构建。CI 复用独立 UI 目标缓存，首次远端运行在 `f8d2360` 通过。[管理界面作业](https://github.com/houseme/ferrumgate/actions/runs/46479516985/job/142063672189) · [Trunk 发布](https://github.com/trunk-rs/trunk/releases/tag/v0.22.2) · [wasm-bindgen 发布](https://github.com/wasm-bindgen/wasm-bindgen/releases/tag/0.2.130)

`c57cc40` 的 CI 在托管程序安装探测用例失败，其后的 API 目录、Rustdoc 和 Pebble 因而跳过。该次日志未记录具体系统错误。供应链任务报告 `RUSTSEC-2023-0071`。[测试作业](https://github.com/houseme/ferrumgate/actions/runs/46469782105/job/142028203341) · [供应链作业](https://github.com/houseme/ferrumgate/actions/runs/46469782105/job/142028203857)

### 2026-12-01 管理读写与打包预览

从 `f8d2360` 复核 90 份 Markdown 文档、79 个工作包及 27 个模块 ID。架构表、特性清单、生成目录及管理注册表的模块一致。P0 至 P6 分别有 18、20、7、7、13、7、7 项。主计划和本地细化索引一致，状态为 6 项完成、60 项部分实现、6 项有本地回环验收、7 项有组件验收。

工作包目录表直接列出 119 条去重依赖。展开 WP-84 的两段编号范围后共有 131 条边，两种口径都能解析且无环。各细化文档另列相应切片的接口和联调条件。

`f8d2360` 的 GitHub 常规测试及独立管理界面作业通过，供应链作业仍报告 `RUSTSEC-2023-0071`。[工作区测试](https://github.com/houseme/ferrumgate/actions/runs/46479516985/job/142063671848) · [管理界面](https://github.com/houseme/ferrumgate/actions/runs/46479516985/job/142063672189) · [供应链](https://github.com/houseme/ferrumgate/actions/runs/46479516985/job/142063672037)

管理台通过 12 项宿主测试及锁定依赖的离线 Trunk 发布构建。Chrome 通过真实管理服务和合成 Unix Engine socket 验证 55 条镜像的两页展示、筛选、清单刷新及请求次数。进入 Docker 页不请求镜像，首次读取和手动刷新各发送一次，翻页和筛选在浏览器内完成。Web 列表另用实际 Wasm 和合成 API 验证，站点从 125 减至 75 时由第 3 页收拢至第 2 页，数据恢复后留在第 2 页。还验证了监听器改名时保留筛选、删除时清理选择。

macOS arm64、Rust stable 1.100.1 的首轮工作区测试有两个 EasyTier 用例等待超时。在浏览器退出后，以每个测试程序最多六个测试线程重跑锁定依赖的离线工作区，通过 3,026 项，失败 0 项，默认忽略 22 项。此前超时的两个用例均通过。9 项 Pebble 回环单独通过。严格 Clippy、Rustdoc、格式、核心 API 快照、模块清单、`actionlint` 和差异检查均通过。

以 `f8d2360` 为基线，使用 Cargo 工作区测试构建在同机进行 HTTP/1.1 代理 ABBA 对照。8 条长连接读取固定 1 KiB 响应，每轮 80,000 次均返回 HTTP 200。首轮基线首尾漂移 5.21%，超出 5% 阈值。重测 A1/B1/B2/A2 分别为 38,012 / 39,420 / 41,661 / 39,869 请求每秒，p95 为 273 / 267 / 246 / 261 微秒。候选平均吞吐高 4.11%，低于 4.89% 的基线漂移。该本机负载下未测到可区分的吞吐变化。

### WP-17 配置分区容量

`GET /api/system/storage` 在 Unix 上以现有单个工作名额打开配置目录，返回可选的 `filesystem.totalBytes` 与 `filesystem.availableBytes`。可用字节使用文件系统对普通用户可用的块数。无法取得容量时省略该字段，各分类用量仍独立计算。

### WP-29 面板外观只读

`GET /api/webservice/panels/{key}/appearance` 需要 `webservice:read`。从已保存配置返回标题、副标题、描述和桌面及移动端列数。非法键在配置读取前拒绝，重复键返回冲突。响应字段的 UTF-8 字节数受现有文本限额约束。

### WP-40 DDNS 任务元数据单字段暂存

`PUT /api/ddns/tasks/{key}/metadata` 支持分别提交名称或备注，也继续接受同时提交两项。提供空字符串可清除备注，必须提供至少一个字段，JSON `null` 会被拒绝。保存按原文做版本比对并记录历史，省略字段保留原值。

### WP-67 本地挂载备注暂存

Unix `PUT /api/storage/mounts/{key}/remark` 需要 `storage:write`。请求上限 4 KiB，备注修剪后最多 512 个 UTF-8 字节，空字符串可清除。启停和备注共用暂存名额、版本比对和历史，变更随下次启动生效。

### WP-70 描述符锚定的归档清单

Unix `GET /api/backup/list` 从启动时固定的配置目录描述符打开私有备份目录，复用保留预览的有界扫描。清单跳过目录和符号链接，继续识别合法的旧归档名称；缺少文件名时间时使用修改时间。读取只使用元数据。

### WP-81 与 WP-82 Web 列表刷新

刷新监听器会保留仍存在的选择和站点列表，改名后更新显示，监听器消失后清理对应站点。刷新同一监听器的站点保留查询及页码。切换监听器或编辑查询会返回首页，结果减少时保存收拢后的页码。

### WP-84 Docker 按需镜像清单

运维页在点击读取或刷新镜像时调用 `GET /api/docker/images`。镜像查询与容器各自独立，使用共用列表筛选和分页，每页最多 50 行。每行最多显示三个标签，并展示镜像大小、关联容器数和悬空状态。

### WP-96 本地安装包名称预览

含发布版本的 `build-plan` 输出新增 `installers`。按所选目标返回可移植的 fnOS FPK、OpenWrt IPK 和 APK 文件名，复用 `xtask package fpk` 与 `xtask package openwrt` 的命名。只选 Docker 时文件列表为空。版本过长时省略受影响的安装包文件名，仍返回原有计划和产物键。省略版本时保持原响应。

### 2026-12-01 条件撤销与运维页面验收

从 `936ee13` 复核顶层文档、79 个工作包和细化索引，以上游 `f8d2360` 继续实施，并与 `08a4317` 的同期交付合并验收。131 条显式依赖均可解析且无环。分类为 6 项完成、60 项部分实现、6 项有回环验收、7 项有组件验收。最新主线的归档核验、镜像清单和 UI 构建门禁独立记录。

### WP-04 待确认状态与条件撤销

系统页的管理员面板通过 `GET /api/system/confirm` 读取待确认状态。实际回环管理 TCP 的可写会话对受保护待重启记录可收到 `rollbackOrigin` 与候选 `id`。页面二次确认后向原撤销接口提交强 `If-Match`。锁内拒绝旧版本和已经被替代的候选。没有 `If-Match` 的既有客户端保留原契约。页面进入与手动刷新读取状态，撤销需要明确操作。

### WP-82 端口转发只读页

`#/forward` 读取 `GET /api/portforward/rules`，展示已保存规则的协议、名称、配置启停和安全的监听地址。列表本地筛选和分页，每页最多 50 条。启停表示配置值，监听在线状态继续由相应运行入口记录。

### WP-83 托管进程快照

性能页面按需展开 `GET /api/perf/processes`，对快照做字段投影并最多渲染 64 条托管进程记录。CPU 或 RSS 缺失与零值分别标记，最近退出行保持相应状态。关闭和重开时丢弃迟到响应。生产托管进程采样由 Linux 入口负责，其余平台可显示空状态。

### WP-84 计划任务与备注

`#/cron` 读取 `GET /api/cron/tasks`，每页最多 50 条。页面仅渲染排程、启停、下次触发、备注及安全执行摘要，不显示命令、请求设置或执行输出。管理员显式提交单一 `{remark}` 时沿用 `PUT /api/cron/tasks/{key}/remark`。网关要求实际同源和已验证的管理员 Cookie，并继续执行原 API 鉴权。更新通过已有写入入口保留任务与调度器状态。

### WP-85 明文归档差异预检

管理员从已读取的本地明文归档列表选择一个安全文件名，页面按需调用既有 `/api/backup/local/{name}/preflight`。显示四类差异总数和每类最多 12 个安全基名。只读会话、加密归档与不合规文件名没有该入口。预检全程只读，复用原有单任务和取消边界。

在 `f8d2360` 实施快照上，锁定依赖的离线全工作区通过 3,026 项，忽略 22 项，失败 0 项。独立 UI Rust 测试 17 项，通过严格 WASM Clippy 和锁定构建。Chrome 直连 37 条、Unix 前缀 35 条预期同源 API 响应，零脚本异常。实测直连二次确认和 `If-Match` 撤销后原配置字节恢复，Unix 网关不发送撤销请求。Rust 回环覆盖旧版本 409 和无条件客户端兼容。Cron 备注在两个入口各只修改单一字段。明文 ZIP 预检只由管理员显式读取。macOS 的托管进程空快照按需读取，观察 5.5 秒无轮询。390 像素转发表的协议缩写完整显示，未发生页面横向溢出。该快照的 gzip WASM 为 429,079 字节。

合入 `08a4317` 后重新由实际 `fgate` 生成核心接口快照。合并版 Chrome 复验仍为管理 TCP 37 条、Unix 网关 35 条预期同源 API 响应，零脚本异常。候选撤销恢复原配置字节，网关与只读身份没有发送撤销请求。仅管理员点选后请求备份预检，Cron 保存仅改变备注。合并版 gzip WASM 为 448,199 字节。macOS 浏览器覆盖托管进程空态，Linux 非空采样和生产负载仍待实测。

合并后的 macOS arm64 锁定依赖离线全工作区通过 3,028 项，忽略 22 项，失败 0 项。独立 UI 18 项 Rust 测试、WASM 严格 Clippy 和锁定发布构建通过。三个中间页面组合分别通过 WASM 严格 Clippy。本机与 Linux x86_64 的严格 Clippy、Rustdoc 交叉检查、最小构建、核心 API 快照、格式、差异、工作流及模块清单均通过。

### 2026-12-01 诊断与只读运维扩展

从 `08a4317` 复核 90 份 Markdown 文档、79 个工作包和 27 个模块 ID。在 `a74fc33` 上保留同期的七个远端提交并复验交汇范围。架构、编译特性、生成目录和生产注册覆盖相同模块。24 个可选模块有生产管理装配，14 个有后台任务接线。目录表直接列出 119 条去重依赖，展开 WP-84 的两段范围后为 131 条，均可解析且无环。状态仍为 6 项完成、60 项部分实现、6 项有本地回环验收、7 项有组件验收。

管理台通过 13 项宿主单测和锁定依赖的离线 Trunk 发布构建。Chrome 通过真实管理服务读取两个停用的合成任务。含 55 条记录的任务显示两页，筛选和翻页均在浏览器完成，手动刷新保留当前筛选。网络记录显示进入页面只读取一次任务清单，选中、刷新和切换任务分别发送一次相应的记录请求。页面未显示合成凭据和记录值。

`08a4317` 的 GitHub 工作区测试、管理台和可选特性隔离均通过，供应链仍报告 `RUSTSEC-2023-0071`。[工作区测试](https://github.com/houseme/ferrumgate/actions/runs/46483011474/job/142075077840) · [管理台](https://github.com/houseme/ferrumgate/actions/runs/46483011474/job/142075078408) · [供应链](https://github.com/houseme/ferrumgate/actions/runs/46483011474/job/142075079193)

基于 `08a4317` 的本轮快照在 macOS arm64、Rust stable 1.100.1 通过锁定依赖的离线工作区 3,031 项测试，失败 0 项，默认忽略 22 项。9 项 Pebble 回环独立通过，严格 Clippy、Rustdoc、模块清单和核心 API 快照也通过。与 `a74fc33` 整合后，44 项定向回归通过，包含条件撤销、面板、可选模块装配和实际核心 API 快照。整合版通过严格 Clippy、Rustdoc、19 项 UI 宿主测试及离线 Wasm 构建。

基于 `08a4317` 及本轮快照做同机 Cargo 测试构建的 HTTP/1.1 代理 ABBA 对照。8 条长连接读取固定 1 KiB 响应，每轮 80,000 次请求均返回 HTTP 200。A1/B1/B2/A2 吞吐依次为 37,110 / 37,598 / 36,904 / 37,551 请求每秒，p95 分别为 287 / 283 / 288 / 284 微秒。候选平均吞吐低 0.21%，基线首尾漂移 1.19%，本机回环负载下未检出可区分的吞吐变化。

### WP-11 可选模块运行契约

真实回环服务的 OpenAPI 测试覆盖 DDNS、Docker 和存储。可选路由只在配置已启用时出现，配置缺失或全局停用时省略，核心路由留在目录。固定相应方法的令牌权限和可访问标志，并核对 Docker socket 路径不会出现在文档中。

### WP-17 诊断包配置分区摘要

诊断 JSON 预览和 ZIP 的 `summary.json` 共用可选 `configFilesystem`，记录 Unix 配置分区总容量与普通用户可用字节。沿用诊断的工作名额和响应上限。容量无法取得时仍可生成诊断包。

### WP-29 停用面板副本

`POST /api/webservice/panels/{key}/copy` 需要 `webservice:write`。1 KiB 上限内接受空请求体或空 JSON 对象。创建新键并将停用副本插入源面板之后，保留富链接、分组和顺序，清除 favicon。复用 50 个面板上限、候选校验、精确版本比对和历史。响应仅返回面板摘要。

### WP-40 DDNS 停用记录本地删除

`DELETE /api/ddns/tasks/{key}/records/{record}` 需要 `ddns:write`。保存版记录须停用，活动快照中也不能有同键的启用记录。成功时按原始配置版本保存与记录历史，返回移除数量和重启提示。操作只处理本地配置。

### WP-60 卷清单

`GET /api/docker/volumes` 需要 `docker:read`，经显式配置的 Docker Unix socket 向 Engine 发固定 `GET /volumes`。复用 4 个读取名额、3 秒期限、4 MiB 和 1,000 条的上限。每条只返回卷名与驱动。

### WP-67 本地挂载名称暂存

Unix `PUT /api/storage/mounts/{key}/name` 需要 `storage:write`。请求上限 4 KiB，名称修剪后为 1 至 128 个 UTF-8 字节。复用本地挂载暂存名额、原始版本比对与历史，变更在下次启动加载。

### WP-68 有界通知历史筛选

`GET /api/notify/history` 支持精确 `event`、`outcome` 和 1 至 200 的 `limit`。结果值可为 `sent`、`pending` 或 `dropped`。从 200 条环缓存中选取最近的匹配项，并按原追加顺序返回。保留合法渠道键，未知事件可用 `event=unknown` 查询。失败记录返回固定说明，省略供应商错误内容。

### WP-82 DDNS 任务与记录只读页

进入 `#/ddns` 读取脱敏任务摘要，选择任务或刷新记录时请求该任务的脱敏记录。任务和记录各用本地筛选及每页 50 条的分页。切换任务重置记录筛选，刷新保留有效选择，各列表数据减少时收拢页码。

### 2026-12-01 管理查询与排程预览

以 `a74fc33` 为基线复核九份顶层文档、细化索引和 79 个工作包，并核对 27 个生产模块。主计划及索引保持 6 项完成、60 项部分实现、6 项有本地回环验收、7 项有组件验收。119 条直接依赖展开为 131 条，均可解析且无环。

### WP-05 批量变更暂缓状态

管理员从系统页主动读取 `GET /api/system/access-path`。面板只展示暂缓是否开启以及待处理项数量，读取和刷新各发起一次请求。当前生产响应提供暂缓队列状态。实际跳链、生产配置动作登记、监听试绑和批量确认继续待接。

### WP-17 与 WP-85 系统诊断与配置占用

管理员点击诊断预览时读取 `GET /api/system/diagnostics?preview=1`。页面核对固定的三个文件、字节数和 16 KiB 内容总上限，展示文件名和大小及选定的运行时间、进程计数和模块汇总。

管理员可点击查看或刷新配置目录占用，使用 `GET /api/system/storage`。页面展示聚合分类、配置目录总量，服务端提供时一并展示 Unix 分区容量、普通用户可用空间及外部日志用量。扫描沿用服务端的单个工作名额、100,000 个目录条目和 64 层深度预算。两个面板均由用户显式触发。

### WP-31 与 WP-82 证书元数据

`#/certificates` 读取 `GET /api/ssl/certs`，按既有 `ssl:read` 权限显示证书名称、来源、配置启停、域名或 IP 和到期信息。列表使用本地筛选与分页，每页最多 50 条，每条展示最多六个域名或 IP。条目缺少可解析证书资料时显示未提供。界面使用元数据投影，省略文件路径、PEM 和 ACME 凭据。

### WP-62 与 WP-84 计划触发预览

管理员在 `#/cron` 提交排程表达式，页面以浏览器当前时间为参考，通过现有 `POST /api/cron/parse` 请求最多五个 UTC 触发时刻。IANA 时区可选，留空使用调度器的活动时区。预览沿用 `cron:write` 和入口来源校验，只计算触发时刻。计划任务的保存和执行由各自入口处理。

### WP-11 与 WP-85 实时管理 API 目录

`#/api-docs` 在进入或手动刷新时读取实例的 `GET /api/openapi.json`。目录按模块和关键词筛选并在本地分页，每页最多 50 条。展开操作可查看声明的权限、令牌支持、参数、请求格式、响应状态与媒体类型。操作详情为只读目录。配置历史的库和 CLI 已交付，管理 HTTP 入口仍待接。

浏览器验收发现翻页按钮的比较表达式被模板误解析。修正后实际进入第二页并返回第一页，正文每页最多 50 条。展开权限详情时没有调用目录中描述的接口。

合入 `ace2cd1` 后，从最终源码重建服务端和管理资源。Chrome 158 在管理 TCP、初次访问的 Unix 网关、已批准来源的 Unix 网关分别验证 33、31、33 条预期同源 API 响应，零脚本异常。390px 视口下页面无横向溢出。合并版目录由实际实例导出的 118 个路径和 143 个操作生成。诊断、存储占用与暂缓状态只在点击后读取，访客与只读会话没有发起这些请求。Cron 管理员从直连和已批准来源获得五次触发预览，配置字节保持一致，未批准来源返回 403。DDNS 只读入口也通过三个场景的合并回归。

合并版独立 UI 通过 24 项 Rust 宿主测试、Wasm 严格 Clippy、锁定发布构建。生成的 WASM 原始大小为 4,685,904 字节，gzip 为 585,296 字节，较上一版 448,199 字节增加 137,097 字节。六个新增界面切片均无自动轮询。上述数据提供静态资源大小和请求行为证据，生产吞吐量待实测。

macOS arm64、Rust stable 1.100.1 的锁定离线全工作区测试通过 3,033 项，失败 0 项，忽略 22 项，包含核心 API 契约快照与批量暂缓回环接口。本机和 Linux x86_64 交叉的严格 Clippy、工作区及独立 UI 格式、模块清单、工作流及差异空白检查通过。

### WP-91 锁定依赖与供应链检查

基线 `a74fc33` 的 GitHub Actions 常规作业均通过。供应链作业报告 `sha2 0.11.2` 已被撤回，以及既有的 `RUSTSEC-2023-0071`。本轮 `c6514f1` 将锁定版本更新为官方索引中未撤回的 `sha2 0.11.3`，锁文件改动限于这一依赖及对它的引用。[GitHub 供应链作业](https://github.com/houseme/ferrumgate/actions/runs/46484812051/job/142081416065) · [crates.io 索引](https://index.crates.io/sh/a2/sha2)

使用已有公告库离线重跑 `cargo deny 0.22.2`。依赖禁用规则、许可证和来源检查通过，公告检查仍报告 `RUSTSEC-2023-0071`。

### 2026-12-01 条件请求与运维界面验收

从 `ace2cd1` 复核 90 份 Markdown、79 个工作包和 27 个模块。 保留了同期 `b836259` 的 10 个远端提交。主计划和本地细化索引一致，状态为 6 项完成、60 项部分实现、6 项有本地回环验收、7 项有组件验收。119 条去重依赖展开 WP-84 后为 131 条，两种口径均可解析且无环。24 个可选模块已接生产管理装配，其中 14 个有后台生命周期。

`ace2cd1` 的工作区测试、离线 API 目录、Rustdoc、Pebble 回环、管理台、可选特性隔离及矩阵通过。供应链仍报告 `RUSTSEC-2023-0071` 和被撤回的 `sha2 0.11.2`。[CI](https://github.com/houseme/ferrumgate/actions/runs/46487232190) · [供应链](https://github.com/houseme/ferrumgate/actions/runs/46487232190/job/142089949615)

基于 `ace2cd1` 的本轮快照在 macOS arm64、Rust stable 1.100.1 通过锁定离线工作区测试 3,036 项，失败 0 项，忽略 22 项。9 项 Pebble 回环独立通过。严格 Clippy、Rustdoc、核心 API 快照、模块清单、格式、工作流和差异检查通过。整合 `b836259` 后使用其锁定的 `sha2 0.11.3`，本轮新增的 `httpdate` 仍使用原锁定版本。

最终整合源码通过 9 项定向回归，覆盖核心 API、DDNS、存储、备份与静态文件路径。严格 Clippy 和 Rustdoc 复验通过。

管理台在本轮快照通过 23 项宿主测试及离线 Wasm 构建，整合后通过 28 项及离线发布构建。Chrome 使用实际本地管理服务、合成 Docker Unix socket 和一个本地 ZIP。验证面板摘要和所选外观分别按需读取，55 个卷的筛选和分页无需附加 daemon 请求，归档核验在实际摘要与错误摘要下分别显示匹配和不匹配。

在 `ace2cd1` 和本轮代码的同机 Cargo 测试构建之间做静态文件 ABBA 对照。8 条持久 HTTP/1.1 回环连接读取同一个 1 KiB 文件，每轮 80,000 次请求均返回 HTTP 200。A1/B1/B2/A2 吞吐为 36,441 / 35,236 / 35,435 / 35,000 请求每秒，p95 为 300 / 311 / 314 / 317 微秒。候选平均吞吐低 1.08%，基线首尾漂移 3.95%，本机负载下未检出可区分的吞吐变化。

### WP-03 重启排空边界

在 `b0f9e0c` 时 Unix 管理重启已验证同 PID 和监听恢复，重启通知当时直接进入重启结论。在途请求后来接入现有排空路径，非 Unix 实机仍待验收。[后续重启排空验收](#wp-03-管理重启排空)

### WP-17 端口自检分类

本机 80 和 443 端口自检将已占用、权限不足和其他绑定失败分别呈现为 `info/inuse`、`warn/permission` 和 `warn/error`。分类复用已有绑定结果。

### WP-22 静态文件日期条件请求

静态 GET、HEAD 和单区间响应根据已打开文件的元数据提供 `Last-Modified`。GET 或 HEAD 中唯一有效的 `If-Modified-Since` 匹配时返回无正文的 304，发生在 Range 或 gzip 启动前，并保留必要的 `Vary`。无效或重复的日期及同时提供 `If-None-Match` 的请求沿用普通响应。自定义 404 继续返回 404。日期解析复用锁文件已有的 `httpdate 1.0.3`。[HTTP 语义](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.3)

### WP-29 面板清单与外观查看

Web 配置页按需读取面板摘要，选中合法键后请求相应面板的外观。现有每页 50 行限额适用于该列表。详情只展示标题、副标题、描述、桌面列数和移动端列数。

### WP-40 DDNS 停用任务草稿

`POST /api/ddns/tasks` 需要 `ddns:write`。8 KiB 请求内接受名称、已知提供商标识以及可选的键、分组和备注。新增项停用且无凭据，沿用原始版本比对、历史记录与重启提示。相同显式键和等价请求可以安全重试。

### WP-67 本地挂载只读策略

Unix `PUT /api/storage/mounts/{key}/read-only` 需要 `storage:write`，1 KiB 请求内接受 `readOnly`。切换到可写前重新打开挂载根并应用既有目录保护。接口通过版本比对及历史暂存该字段，运行时在下次启动加载。

### WP-68 停用通知规则元数据

`PUT /api/notify/rules/{key}/metadata` 需要 `notify:write`，在 8 KiB 以内只编辑停用规则的名称和备注。启用状态或配置版本冲突返回 409。现有匹配条件、模板及渠道配置继续保留，修改展示字段无需唤醒投递器。

### WP-84 Docker 按需卷清单

Docker 运维页在显式读取或刷新时请求卷清单，展示卷名和驱动。筛选排序和每页 50 行的分页均在浏览器完成。清单复用请求去重和既有只读 API 的资源限额。

### WP-85 归档摘要核验界面

管理员选择列出的本地明文或加密归档后，可提交 64 个 ASCII 十六进制字符的预期 SHA-256，页面显示匹配结果。单个页面实例同一时刻仅发起一次核验，明文恢复预检仍通过独立入口操作。

### 2026-12-01 配置历史与运维清单

以 `b836259` 为基线复核九份顶层文档、细化索引、79 个工作包和 27 个生产模块。主计划及索引仍为 6 项完成、60 项部分实现、6 项有本地回环验收、7 项有组件验收。119 条直接依赖展开为 131 条，均可解析且无环。

### WP-02 与 WP-85 配置历史元数据

`GET /api/history` 返回有可用历史版本的配置名。选择配置后，FerrumGate 的 `GET /api/history/versions?name=…` 返回最近 30 个版本的 ID、RFC 3339 保存时间和字节数。更旧的历史以 `truncated` 标明。两个入口只接受管理员会话，响应使用 `Cache-Control: no-store`，演示模式拒绝读取。历史扫描只读取目录条目和文件元数据，沿用内置及配置的排除项，共用一个阻塞工作槽。单次扫描最多检查 4,096 个条目，目录最多列出 256 个配置，超限返回 503。

`#/history` 在管理员进入或刷新时读取配置目录，选择配置或刷新版本时单独取对应摘要。页面仅呈现配置名和版本元数据。历史正文、脱敏差异和网页恢复仍待接入。

### WP-15 回滚命令的最近版本

`fgate rollback` 对每个顶层配置读取一次历史，选择按时间降序排列的首个版本。清单与交互选择按配置名排序，`--last` 从各配置的候选中选择全局最新版本。指定名称和版本时直接检查该配置的历史，`--pending` 直接使用待确认状态。命令继续沿用配置恢复交接流程，运行实例处理请求时改写磁盘配置，生效仍取决于相应的加载或重启。

### WP-05 暂缓状态一致性

`GET /api/system/access-path` 在同一把暂缓队列锁内读取启用标志和待处理项，保留既有 `{active,pending}` 响应。应用接口从队列直接读取计数，避免为计数复制配置键。实际跳链、生产动作登记、监听试绑和批量确认仍待接入。

### WP-35 与 WP-82 协议分流配置清单

`#/protocol-routing` 进入或刷新时使用 `GET /api/protoroute/rules`，按 `protoroute:read` 权限读取配置快照。页面展示规则名称、配置启停、TCP 协议和监听地址、端口。本地筛选和分页最多每页 50 条。启停表示配置值。页面省略上游目标和规则细节。

### WP-66 与 WP-72 文件浏览和网络唤醒清单

`#/filebrowser` 以 `filebrowser:read` 读取 `GET /api/filebrowser/instances`，每页最多 50 条。页面分开显示配置启停和运行、停止或异常状态，异常只展示类别。界面省略程序路径、共享路径、凭据和原始错误。

`#/wol` 在点击读取或刷新时调用 `GET /api/wol/devices`。管理员或只读会话可选择有效设备，按 `wol:read` 权限读取现有 `GET /api/wol/devices/{key}/readiness`，查看配置有效性、出站限制及就绪状态。设备列表在本地筛选和分页，每页最多 50 条。读取就绪状态无需发起网络探测或发送唤醒包。

合入 `b0f9e0c` 后从真实 `fgate` 重新生成核心 API 快照，并重新构建管理界面。Chrome 158 在管理 TCP 和 Unix 网关各记录 30 条预期同源 API 响应，零脚本错误，390px 视口无页面横向溢出。管理员从 31 份快照按最新顺序读到 30 条元数据，访客和只读会话访问历史深链时没有发送历史请求。独立演示实例的两个历史 GET 均返回 403。File Browser 验证 50 条和 1 条的两页分页，网络唤醒页只调用清单和单设备就绪查询。四个页面未发送写请求或自动轮询，测试配置字节保持一致。

最终 UI 通过 33 项 Rust 宿主测试、Wasm 严格 Clippy 和锁定构建。WASM 原始大小为 5,715,557 字节，gzip 为 679,744 字节，较上一版增加 94,448 字节。浏览器确认收到 gzip 响应。线上加载时延和生产吞吐量仍待实测。

macOS arm64、Rust stable 1.100.1 的工作区锁定离线首轮有 3,038 项通过、22 项忽略，既有初始密码登录用例有一次超时。使用同一验收产物将管理 API 套件并发数设为 2 重跑，26 项全部通过，合计覆盖 3,039 项通过。历史权限和两项多版本回滚回归在首轮通过。本机和 Linux x86_64 目标的严格 Clippy、Linux 无默认特性检查、格式、模块清单、工作流及差异检查通过。

### 2026-12-01 重启排空与运维清单

从 `b0f9e0c` 复核 90 份 Markdown、79 个工作包和 27 个模块。 保留同期 `732a8f2` 的 8 个远端提交。主计划和本地细化索引一致，状态为 6 项完成、60 项部分实现、6 项有本地回环验收、7 项有组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均可解析且无环。24 个可选模块有生产管理装配，14 个有后台任务。

`b0f9e0c` 的工作区、管理台和可选特性隔离已通过 GitHub CI。供应链失败只报告 `RUSTSEC-2023-0071`，被撤回的 `sha2 0.11.2` 未再出现。[CI](https://github.com/houseme/ferrumgate/actions/runs/46490212825) · [供应链](https://github.com/houseme/ferrumgate/actions/runs/46490212825/job/142100652573)

本轮管理台通过 30 项宿主测试及锁定依赖的离线 Wasm 构建。Chrome 通过实际管理服务验证了通知事件目录、默认历史及一次显式筛选查询，共 3 个 GET。合成 Docker Engine 依次返回 125 条、失败、75 条和 125 条。浏览器在失败时保留筛选，列表缩小时从第 3 页收拢至第 2 页，数据恢复后仍留第 2 页，daemon 共收到 4 次读取。

基于 `b0f9e0c` 的本轮快照在 macOS arm64、Rust stable 1.100.1 通过锁定离线工作区 3,038 项测试，失败 0 项，默认忽略 22 项。独立 Pebble 回环首轮通过 8 项，短寿命证书档位用例超时后隔离复验通过。严格 Clippy、Rustdoc、格式、工作流、核心 API 快照和模块清单通过。整合 `732a8f2` 后的管理台通过 35 项宿主测试及离线 Wasm 发布构建。

整合源码通过 52 项定向回归，覆盖核心 API 和配置历史、回滚、面板、DDNS、存储、Docker、静态文件和同 PID 重启。严格 Clippy 和 Rustdoc 也通过。本轮与 `b0f9e0c` 的静态 HTTP/1.1 回环 ABBA 使用同一台设备上的 Cargo 测试构建。八连接的三轮基线漂移分别为 9.78%、11.59% 和 7.75%，均超出 5% 阈值。

四连接读取同一 1 KiB 静态文件的 ABBA 每轮 64,000 次请求，全部返回 HTTP 200。A1/B1/B2/A2 吞吐依次为 24,334 / 23,877 / 22,654 / 23,434 请求每秒，p95 为 240 / 247 / 251 / 245 微秒。候选平均吞吐低 2.59%，基线首尾漂移 3.70%。四连接负载下未测到可区分的吞吐变化，八连接结果不足以归因。

### WP-03 管理重启排空

管理重启保留现有先回复、后触发的延迟。收到一次重启通知后，复用正常停止的网关排空信号、已配置的业务排空期限及管理排空窗口，随后刷新状态并重新执行进程。Unix 回环回归在网关进入排空后才释放上游响应，验证原请求完整送达、管理和代理监听重新可用、PID 保留。非 Unix 实机路径仍待验收。

### WP-22 静态文件弱 ETag

Unix 静态文件从已打开文件的长度、身份、修改和变更时间生成不透明的弱 ETag，无需读取文件正文。gzip 与原始表示共用弱验证器，仍使用 `Vary` 区分缓存。匹配的 `If-None-Match` 优先于日期，在 Range 或 gzip 工作开始前返回 304。已有文件的星号条件也适用于没有 Unix 元数据验证器的平台。弱 ETag 不能用作 `If-Range` 强验证器，随后接入了[静态文件多区间](#wp-22-静态文件流式多区间)。[HTTP 语义](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.2)

### WP-24 目录模式认证装配复核

目录加载器在配置生效时创建认证状态，网关将该状态接入代理。实际回环覆盖目录配置下认证、路径选择和重写。这些验收补充早期的组件记录，跨域 SSO、自助改密及管理页面仍按进度表跟踪。

### WP-29 无引用停用面板删除

`DELETE /api/webservice/panels/{key}` 需要 `webservice:write`。仅删除已停用且在保存配置中没有站点引用的面板。停用监听器和停用站点的引用同样受保护。保存沿用候选校验、原始字节版本比对及历史记录，返回删除数量。

### WP-38 导入 CLI 回归索引

`fgate import gately` 已接入本地扫描、转换、配置输出与脱敏报告。专属 Cargo 回归有 18 项，覆盖导入路径和输出契约。

### WP-40 DDNS 停用空任务草稿移除

`DELETE /api/ddns/tasks/{key}` 需要 `ddns:write`。仅移除没有凭据、记录或其他业务字段的停用空草稿。同键活动快照若存在，也必须仍为空草稿。保存按原文核对版本，加历史并提示下次启动加载，不调用 DNS 提供商。

### WP-56 OIDC 组件回归索引

`fg-gateway` 的 OIDC 本地组件集覆盖 23 项回归，包含公开发现、JWKS、授权码和吊销等流程。网关监听器和站点的端到端装配仍待验收。

### WP-60 网络概要清单

`GET /api/docker/networks` 需要 `docker:read`。通过显式配置的 Docker Unix socket 发固定 `GET /networks`，复用 4 个读取名额、3 秒期限、4 MiB 和 1,000 条上限。每条仅返回名称、驱动、作用域及内部网络标志。

### WP-67 本地挂载已保存视图

Unix `GET /api/storage/mounts/{key}/saved` 需要 `storage:read`。从配置原稿返回本地挂载的键、名称、分组、备注、启停和只读字段，供用户区分本次运行快照和下次启动设置。复用单配置工作名额，查询无需打开挂载目录。

### WP-84 通知历史与 Docker 列表

`#/notify` 通过现有通知历史接口按事件、结果和 1 至 200 条记录查询。页面只展示时间、事件及结果，最新在前，每页最多 50 条。Docker 镜像和卷的请求失败时保留筛选及当前页，刷新成功时保存收拢后的页码，数据随后增长时不会回跳。

### 2026-12-01 配置历史摘要与运维查询

以 `732a8f2` 为基线核查九份顶层文档、细化索引、79 个工作包和 27 个生产模块。主计划与索引仍为 6 项完成、60 项部分实现、6 项有本地回环验收、7 项有组件验收。119 条直接依赖展开为 131 条，均可解析且无环。

### WP-02 与 WP-85 配置历史变更计数

管理员在 `#/history` 选择一个已有版本后，可以通过 `GET /api/history/compare?name=…&version=…` 对比当前配置。响应只提供顶层 JSON 字段的新增、移除、变更和未变数量，以及 `currentExists`。当前文件已不存在时，界面明确标注该状态，归档中的顶层字段计入移除。响应省略字段名、字段值和配置正文。

比较入口沿用历史的管理员会话授权、演示模式阻断、`Cache-Control: no-store` 和共享单工作槽。两份配置各限 1 MiB，在同一个配置锁内捕获，Unix 通过逐段打开的目录描述符和普通文件读取。内置及配置排除项与不存在的版本返回 404，无法解析为 JSON 对象时返回 422，工作槽繁忙、读取失败或超限时返回 503。逐行脱敏差异与网页恢复仍待接入。

### WP-05 强制 HTTPS 风险字段

访问路径风险检查识别实际设置模型使用的 `forceHTTPS` 字段，提示中使用同一字段名。变更限于候选风险判断与返回字段。生产模块动作登记、真实跳链和批量监听试绑仍待接入。

### WP-07 与 WP-85 运行参数只读面板

管理员在 `#/system` 点击查看或刷新运行参数时请求 `GET /api/system/settings`。面板展示日志级别、行数、文件大小、保留天数与容量、持久化状态及确认时限。界面只解析选定字段，沿用设置接口原有的管理员会话权限。

### WP-85 与 WP-94 发布缓存只读面板

管理员和只读账号可从 `#/system` 按需调用现有的 `GET /api/system/update/state`，查看当前版本、缓存中的发布版本和检查时间，以及更新或安全公告状态。查看和刷新只读取已有的本地缓存。主动发布查询沿用独立入口与既有调度。

### WP-67 与 WP-84 存储挂载清单

`#/mounts` 在进入或刷新时使用 `GET /api/storage/mounts`。界面按 `storage:read` 权限显示挂载名称、驱动、配置启停和只读策略。本地筛选和分页每页最多 50 项。界面仅展示这些元数据，省略本机路径、远端地址和凭据。

合入 `12e5f70` 后从实际二进制重新生成核心 OpenAPI 快照，保留同期面板删除入口及本轮历史比较入口。Chrome 158 在管理 TCP 与 Unix 网关各记录 33 条预期同源 API 响应，零脚本错误。管理员与只读账号在 390px 视口均无页面横向溢出。历史比较验证四类计数与当前配置已删除两种情况，访客返回 401，只读账号返回 403，演示实例的历史索引与比较均返回 403。挂载清单实测 50 条和 1 条两页，两个系统面板点击前未取数。四个切片均无自动轮询或配置写请求，测试配置及发布缓存字节保持一致，通知历史入口继续可见。

合并后的 UI 通过 40 项 Rust 宿主测试、Wasm 严格 Clippy 和锁定构建。WASM 原始大小为 6,356,739 字节，gzip 为 737,573 字节，较上一版增加 57,829 字节。在两个真实入口均确认 gzip 响应。生产加载时延与吞吐量仍待实测。

macOS arm64、Rust stable 1.100.1 的工作区锁定离线测试以两个测试线程运行，3,043 项通过，失败 0 项，忽略 22 项。历史 API 权限与计数、两份输入的字节上限及缺失当前配置、强制 HTTPS 字段回归均通过。本机和 Linux x86_64 目标的严格 Clippy、Linux 无默认特性检查、格式、模块清单、核心 API 契约、工作流及差异检查通过。

### 2026-12-01 静态多区间与本地运维预览

从 `12e5f70` 复核 90 份 Markdown、79 个工作包和 27 个模块。保留同期 `97a904c` 的 7 个远端提交。主计划与本地细化索引的状态均为 6 项完成、60 项部分实现、6 项有本地回环验收、7 项有组件验收。119 条显式依赖展开 WP-84 编号范围后为 131 条，均可解析且无环。24 个可选模块接入生产管理装配，14 个有后台任务。

`12e5f70` 的工作区、管理台和可选特性隔离作业通过。供应链检查仍报告 `RUSTSEC-2023-0071`。[CI](https://github.com/houseme/ferrumgate/actions/runs/46494374509) · [供应链](https://github.com/houseme/ferrumgate/actions/runs/46494374509/job/142115177706)

本轮快照的管理台通过 38 项宿主测试与离线 Wasm 构建，整合 `97a904c` 后通过 43 项及离线发布构建。Chrome 使用真实本地管理服务、合成 Docker Unix socket 和本地 ZIP 验证。面板二次确认后仅发一次复制请求，产生停用草稿。新增的 DDNS 草稿、55 条 Docker 网络分页和两份备份留一份的保留预览均由显式操作读取。三个只读入口各发一次 GET。

基于 `97a904c` 的整合快照在 macOS arm64、Rust stable 1.100.1 通过锁定离线工作区测试 3,046 项，失败 0 项，默认忽略 22 项。9 项 Pebble 回环单独通过，严格 Clippy、Rustdoc、核心 API 快照、模块清单和格式检查均通过。

最终区间解析补丁通过 5 项静态回环、6 项静态单测和工作区严格 Clippy。

静态文件吞吐对照使用 `12e5f70` 基线和本轮整合源码的同机 Cargo 测试构建。四个持久 HTTP/1.1 回环连接读取同一 1 KiB 文件，每轮 64,000 次请求。首轮基线首尾漂移为 7.13%，超出 5% 阈值。

均衡预热后的重测全部返回 HTTP 200。A1/B1/B2/A2 吞吐为 24,540 / 23,607 / 24,385 / 23,428 请求每秒，p95 为 224 / 233 / 222 / 230 微秒。候选平均吞吐高 0.05%，基线漂移 4.53%，该回环负载下未测到可区分的吞吐变化。

### WP-17 本机双栈自检

自检复用工作区已有的 `if-addrs`，在一个阻塞工作名额中采样本机接口的 IPv4 和 IPv6。无法采样时返回 `net.interfaces.unavailable`，避免从空列表推断网络类型。IPv4 文档地址和组播地址不会盖过 CGNAT 判定。采样只读本机接口。

### WP-22 静态文件流式多区间

有效的离散字节区间可使用 `multipart/byteranges` 返回。每个部分带独立的媒体类型和 `Content-Range`，按请求顺序使用同一个已打开的文件描述符读出数据，单块上限 64 KiB。每次最多 8 段，解析会在有界列表中跳过空成员，按可表示的文件范围处理超大十进制值。重叠、超过限制或覆盖整文件的多段请求回退到完整响应，所有区间不可满足时返回 416。条件 304 优先，区间保持原始内容编码。[HTTP 多区间语义](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.6)

### WP-25 转发认证回环索引

目录配置可把转发认证装配到站点代理，专属回环测试覆盖该转发认证与相关组件。OAuth 回调、站点 Passkey 等仍需要运行入口联调。

### WP-26 直接来源规则验收索引

站点代理和面板已消费直接来源规则。现有回环夹具覆盖独立构建的代理访问控制。订阅、路径、分享和其他访问控制组件仍按各自运行接线状态跟踪。

### WP-29 管理台复制停用面板

管理员在已保存面板的外观区可确认复制。一次确认只发起一个同源复制请求，成功后刷新清单。返回项仍是停用草稿，只读会话继续查看面板而无需写操作。

### WP-40 与 WP-82 DDNS 已保存摘要

`GET /api/ddns/tasks/{key}/saved` 需要 `ddns:read`。从持久配置按键查询名称、提供商、分组、备注、启用状态、记录数及已保存的时间选项。页面在用户输入有效任务键并提交后读取该摘要，使尚未加载的草稿可查看。活动任务列表继续按运行快照返回。

### WP-67 本地挂载分组暂存

Unix `PUT /api/storage/mounts/{key}/group` 需要 `storage:write`，只接受最多 1 KiB 的 JSON。分组去除首尾空白后最多 64 个 UTF-8 字节，允许清空。写入复用原始字节版本比对和配置历史，下次启动加载新值。

### WP-70 与 WP-85 本地备份保留预览

备份页可显式读取当前生效的本地保留策略，展示评估时间、保留数量或天数，以及按最旧优先排列的候选归档。候选列表每页最多 50 项，页面只发 GET。

### WP-84 Docker 按需网络清单

Docker 运维页在用户点击读取或刷新后调用已有网络清单，展示名称、驱动、作用域和内部网络标志。筛选与分页在浏览器内执行，每页最多 50 行。请求复用已有读取限额及去重。

### 2026-12-01 管理预检与只读状态

以 `97a904c` 为基线核对九份顶层文档、细化索引、79 个工作包和 27 个生产模块。主计划与索引仍为 6 项完成、60 项部分实现、6 项有本地回环验收、7 项有组件验收。119 条直接依赖展开为 131 条，均可解析且无环。

### WP-05 管理监听短地址预检

管理启动、服务安装和 `POST /api/system/access-path/check` 的管理监听预检共用短地址解析，将 `:端口` 解析为 `127.0.0.1:端口`。预检将候选与实例当前实际绑定地址比较，同一地址直接略过。变化后的回环地址只做一次临时 TCP 试绑并随即释放。非回环候选报告不可用，省略试绑。设置保存沿用原 HTTP 与 HTTPS 地址冲突校验。生产暂缓动作、批量监听试绑和真实跳链仍待接入。

### WP-11 OpenAPI 预压缩复用

管理路由器构建实时 OpenAPI 文档后，为符合原大小限制且压缩后更小的 JSON 生成一份 gzip 表示。已认证请求继续使用原内容协商和响应转换名额，命中时复用压缩字节，名额饱和时发送原始表示。JSON 内容及认证、`Vary: Accept-Encoding`、安全响应头与 `Cache-Control: no-store` 沿用原契约。

### WP-13 与 WP-85 API 令牌元数据

管理员在 `#/api-tokens` 读取已有 `GET /api/tokens`。页面展示名称、权限范围、启用和到期状态及到期时间。本地筛选和分页每页最多 20 项，支持服务端的 100 项上限。界面省略令牌提示、内部标识、最后使用地址、密钥和哈希。签发、轮换和编辑界面仍待接入。

### WP-09 与 WP-85 日志来源分类

管理员和只读账号在系统页点击查看或刷新时请求 `GET /api/logs/sources`，沿用 `logs:read` 权限。界面使用七个已知来源的固定显示名称，其他来源合并为数量。读取来源无需刷新或导出日志正文。

### WP-17 与 WP-85 首次运行引导状态

管理员从系统页主动读取 `GET /api/system/onboarding`，查看引导是否尚待完成、场景待选状态、已记录场景及完成项数量。面板只展示已知场景和最多 32 项有效清单的计数，继续沿用原管理员会话和强制改密门禁。场景选择、配置切换与完成操作走各自管理入口。

### WP-84 文件服务运行状态

`#/file-services` 为 FTP、WebDAV 和 SMB 分别提供按需状态读取，使用 `GET /api/ftp/status`、`GET /api/webdav/status` 和 `GET /api/smb/status`，沿用各模块的读取权限。每张卡独立读取。FTP 和 WebDAV 显示运行状态、TLS 模式和活动连接数，SMB 显示运行状态、加密要求、活动共享数和重启次数。自由格式错误只映射为异常类别，界面省略监听地址、PID、凭据、路径和内部警告。

合入 `b790ecd` 后重新构建服务端和管理资源。Chrome 158 的管理 TCP、Unix 网关及未配置 SMB 的 Unix 网关三场各记录 37 条预期同源 API 响应，零脚本异常。390px 视口下管理员和只读账号均无页面横向溢出。文件服务逐卡按需读取，两种账号都能查看已配置的服务，未配置的 SMB 显示 403 对应状态。只读账号没有发起引导或令牌查询。运行读取没有改变配置文件字节。

回环请求验证了 OpenAPI 的原始表示、gzip 解压结果一致及 `q=0` 回退，静态压缩缓冲区的同分配复用、预算饱和回退和受限响应转化也有 Rust 回归证据。浏览器完整模块夹具的实时目录含 110 个路径，原始 JSON 为 107,807 字节，gzip 传输为 15,160 字节。压缩协商原有规则保持一致，本轮节省逐请求压缩工作。

合并版 UI 通过 48 项 Rust 宿主测试、Wasm 严格 Clippy 和锁定构建。WASM 原始大小为 7,252,242 字节，gzip 为 817,781 字节，较上一版增加 80,208 字节。新页面与面板无自动轮询。生产加载时延和吞吐量仍待实测。

macOS arm64、Rust stable 1.100.1 的工作区锁定离线测试以两个测试线程运行，3,048 项通过，失败 0 项，忽略 22 项。实际占用回环端口的短地址预检、OpenAPI 认证与协商、固定缓冲区复用和核心 API 快照均通过。本机和 Linux x86_64 交叉严格 Clippy、Linux 无默认特性检查、格式、工作流、模块清单和差异空白检查通过。

### 2026-12-01 批量确认与运维状态

以 `5651b35` 为基线核对九份顶层文档、细化索引、79 个工作包和 27 个生产模块。主计划与索引仍为 6 项完成、60 项部分实现、6 项有本地回环验收、7 项有组件验收。119 条直接依赖展开为 131 条，均可解析且无环。

### WP-05 批量应用的确认标志

`POST /api/system/changeset/apply` 的 `applied` 返回安排释放时的队列长度。`confirm` 返回 `false`，对应当前入口只安排释放暂缓动作的行为。接口无需读取候选归档，独立的待确认设置继续由 WP-04 处理。延时仍为 300 毫秒，操作名额覆盖延时和释放。生产模块登记动作、批量监听试绑、真实跳链和批量确认仍待接入。

### WP-08 与 WP-85 配置历史访问审计

管理员访问 `/api/history`、`/api/history/versions` 和 `/api/history/compare` 时，审计将这三个精确读取路径归为访问。记录使用实际路径、响应状态和原有身份、来源解析，省略查询内容、所选配置名、版本 ID 和正文。现有中间件在鉴权之后执行，写入记录仍要求有操作者和可用的来源地址。

### WP-31 与 WP-82 证书续签策略只读面板

证书页按需读取 `GET /api/ssl/settings`，沿用 `ssl:read` 权限。面板展示自动续签开关、普通证书提前续签天数及短期证书提前续签小时数。界面省略默认邮箱和其他配置，仅发起读取。

### WP-42 与 WP-84 STUN 通道状态汇总

`#/stun` 在用户显式读取或刷新时通过 `GET /api/stun/rules` 获取已有状态，沿用 `stun:read` 权限。页面在本地汇总规则总数、启用数、通道状态和已知的映射一致性，显示读取时间。界面省略映射地址和规则详情，读取无需触发探测或提交规则写请求。

### WP-13 与 WP-85 API 令牌权限目录

管理员在令牌页按需读取 `GET /api/tokens/scopes`。目录展示权限域、读写范围和涉及命令或文件的能力提示，并支持本地筛选。权限域在浏览器内进行有界投影。查询沿用管理员会话权限，令牌创建、轮换或实际权限变更不在此入口执行。

### WP-68 与 WP-84 通知规则元数据

`#/notify` 在显式读取或刷新时通过 `GET /api/notify/rules` 获取规则，沿用 `notify:read` 权限。每页最多 50 项，显示名称、启停、最低级别、事件条件数量及渠道数量。界面省略具体事件条件、渠道身份、模板和凭据。规则清单与通知历史独立读取。

Chrome 158 通过实际管理 TCP 和 Unix 网关分别验证 32 条预期同源响应，零脚本异常。管理员与只读会话在 390px 视口无页面横向溢出。证书、STUN 和通知状态由操作触发读取，权限目录限管理员会话。禁用探测的 STUN 夹具使用真实回环 UDP 观察器，全程收到 0 个探测包。通知页验收没有发起投递，界面隐藏证书默认邮箱和通知模板。WASM 原始大小为 7,702,717 字节，gzip 为 855,677 字节，较上一版增加 37,896 字节。生产加载时延和吞吐量待实测。

macOS arm64 上，Rust stable 的锁定离线工作区测试以两个测试线程运行，3,048 项通过，失败 0 项，忽略 22 项。实际 TCP 回归核对了成功历史读取的三条落盘审计、来源、固定路径和数据边界，以及批量应用响应和独立待重启候选的字节一致。独立 UI 的 52 项测试、Wasm 严格 Clippy、锁定构建通过。本机与 Linux x86_64 严格 Clippy、Linux 无默认特性检查、核心 API 快照、格式、工作流、模块清单和差异检查通过。

### 2026-12-01 条件请求与已保存配置查询

完整读取本地 90 份 Markdown，复核 79 个工作包和 27 个模块。本轮保留 `62c4e79` 的 7 个同期提交。`5651b35` 保留 `b790ecd` 并合入 8 个提交。主线的 100 处验收链接均有效，较本地旧索引更新 10 项状态说明和验收链接，依赖列一致。状态仍为 6 项完成、60 项部分实现、6 项通过本地回环验收和 7 项通过组件本地验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`b790ecd` 的工作区测试、离线 API 目录、Rustdoc 和 Pebble 回环步骤已通过，测试作业在缓存收尾时取消。管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体通过。合并版 `5651b35` 的上述作业均通过。两次供应链检查均仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[b790ecd CI](https://github.com/houseme/ferrumgate/actions/runs/46498625946) · [5651b35 CI](https://github.com/houseme/ferrumgate/actions/runs/46500276627)

本轮管理台通过 52 项 Rust 宿主测试及锁定依赖的离线 Wasm 构建。Chrome 使用真实本地服务确认停用面板在二次确认后只发出一次 DELETE。55 个已保存 DDNS 草稿按 50 条分页，依次请求偏移 0 与 50，再显式读取最后一项的摘要。初次浏览器验收发现模板未正确渲染下一页按钮，修正后重新通过。挂载页同时显示活动名称和下次启动名称，保存摘要仅按需读取一次。

最终合并版管理台通过 56 项宿主测试和锁定依赖的离线 Wasm 发布构建。

基于 `5651b35` 的本轮快照在 macOS arm64、Rust stable 1.100.1 的锁定离线工作区首轮通过 3,045 项，忽略 22 项。3 项 EasyTier 夹具超时，1 项 FRP 安装夹具失败。使用同一源码隔离串行复跑后，EasyTier 9 项和 FRP 7 项均通过，合计覆盖 3,049 项通过。9 项 Pebble 回环、严格 Clippy 和 Rustdoc、核心 API 快照、模块清单及格式检查均通过。整合 `62c4e79` 后，核心 API、审计与变更集系统测试、DDNS、Docker、存储及静态文件共 22 项定向回归通过。

静态文件 ABBA 使用 `b790ecd` 基线与基于 `5651b35` 的本轮快照，均为同机 Cargo 测试构建。四个持久 HTTP/1.1 回环连接读取同一 1 KiB 文件，每轮 64,000 次请求均返回 200。A1/B1/B2/A2 吞吐为 24,275 / 25,124 / 25,063 / 25,400 请求每秒，p95 为 226 / 212 / 214 / 209 微秒。候选平均吞吐高 1.03%，基线首尾漂移 4.63%，该负载下未测到可区分的吞吐变化。

### WP-17 双栈特殊用途地址分类

本机双栈自检排除 IPv4 本网络、基准测试、文档和保留地址。IPv6 公网候选限定在 `2000::/3`，再排除文档和基准测试网段。判断使用本机接口地址，结果表示直连候选。

### WP-22 静态文件修改前置条件

有效的 `If-Unmodified-Since` 早于可确定的静态文件修改时间时返回 412，先于 Range 和 304 条件处理。存在 `If-Match` 时跳过日期前置条件。合并在同一行或分列在多行的 `If-None-Match` 列表一旦包含无效语法，整组条件不匹配。无效标签和有效匹配标签混用不会触发 304。[HTTP 前置条件语义](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.4)

### WP-29 管理台删除停用面板

管理员可以在 Web 面板清单中选中停用面板并确认删除。确认调用现有的 `DELETE /api/webservice/panels/{key}`。服务端继续核对停用状态、站点引用和配置版本。删除成功后界面清除选择并刷新清单。

### WP-40 与 WP-82 DDNS 已保存任务分页

现有 `ddns:read` 权限可按需请求 `GET /api/ddns/tasks-saved`。分页按配置保存顺序返回可查询条目，`offset` 默认为 0，`limit` 默认为 50 且允许 1 至 100。无效查询参数返回 400，越界偏移返回空页。响应提供有效条目及跳过条目数，逐条复用单项摘要的展示字段。清单省略凭据和 DNS 记录值，读取只访问已保存配置。

`#/ddns` 独立显示已保存任务清单。首次读取、翻页和刷新各请求一页，每页 50 条。列表缩短时可跳到最后一页。可从清单选择任务，或按标识使用原有已保存摘要查询。清单和摘要在该区域共用一次请求名额。

### WP-60 Docker 镜像层历史

`GET /api/docker/images/{id}/history` 沿用 `docker:read` 权限。接口要求完整 SHA-256 标识，通过显式配置的 Unix socket 读取对应镜像层历史，响应只包含层的大小和创建时间。请求沿用既有并发、期限、响应体和条目上限。

### WP-67 与 WP-84 本地挂载已保存摘要

管理员可在 `#/mounts` 为所选本地挂载按需请求 `GET /api/storage/mounts/{key}/saved`。页面将已保存的名称、分组、备注、启停和只读策略与当前挂载清单区分展示，核对响应标识与所选挂载匹配。单项读取与清单刷新互锁，保留清单筛选和页码。

### WP-85 备份计划与最近运行状态

备份页沿用 `GET /api/backup/status`，显示已配置的 Cron 表达式（UTC）、最近一次运行的触发方式、结果和结束时间。成功且响应包含清理数量时显示实际清理的归档份数。旧响应省略可选字段时照常显示已有状态。

### 2026-12-01 静态强前置条件与按需运维查询

以 `89d38f2` 为基线完整复核本地 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，103 处验收链接均有效。状态为 6 项完成、60 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`89d38f2` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46550582824)

本轮管理台通过 60 项宿主测试及锁定依赖的离线 Wasm 构建。Chrome 使用真实本地管理服务，打开已保存任务摘要时没有请求记录，点击后只请求一次脱敏清单，页面中没有样例记录值。系统页进入时没有发起自检，点击后恰好发出一次 POST 并展示结果。

基于 `89d38f2` 的锁定离线工作区以 2 个测试线程运行，首轮通过 3,051 项，忽略 22 项。FRP 的安装夹具首轮失败，串行复跑 7 项全部通过，合计覆盖 3,052 项。9 项 Pebble 回环、格式、工作流、核心 API 快照、模块清单、Clippy 和 Rustdoc 均通过。最终多行条件头改动另通过 5 项静态回环和工作区严格 Clippy。

同机 Cargo 测试构建的四连接 HTTP/1.1 静态 ABBA 读取同一 1 KiB 文件。以 `89d38f2` 为基线，首轮每组 64,000 次请求均返回 200，A1/B1/B2/A2 吞吐为 30,796 / 29,708 / 29,134 / 29,924 请求每秒，p95 为 177 / 181 / 186 / 180 微秒。该轮候选平均吞吐低 3.09%，基线漂移 2.83%。多行条件头修复后的第一次复测停在 A2，已终止临时客户端并清理服务。带期限复测四组请求均成功，但基线漂移 18.64%，超过 5% 阈值。现有数据不足以确定持续的吞吐变化。

### WP-17 管理台本机自检

管理员在系统页按需发起 `POST /api/system/selfcheck`。面板使用固定文案展示已知识别项和状态，端口只展示已知失败原因，时钟偏差只展示可解析的秒数。界面省略接口名、地址、原始详情及其他参数。

### WP-22 静态文件 If-Match 强比较

现有静态文件接受单独的 `If-Match: *`。标签列表使用强比较，只有两侧均为相同的强标签才匹配。静态文件现有的 Unix 弱 ETag 无法满足这一条件。合法列表未匹配时直接返回 412。此前置条件优先于日期、304 和 Range。多行普通标签列表中的空成员会被跳过，无效标签列表沿用忽略条件的处理边界。只要存在 `If-Match`，`If-Unmodified-Since` 就不参与判断。[HTTP 强前置条件语义](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.1)

### WP-29 与 WP-81 导航面板筛选

Web 页在已加载的面板摘要中按名称和分组筛选，保留保存顺序与 50 项展示上限。手动刷新及复制、删除后的重新加载保留筛选词。页面区分空清单和无匹配结果。

### WP-40 与 WP-82 DDNS 已保存记录清单

`GET /api/ddns/tasks/{key}/saved/records` 沿用 `ddns:read` 权限，按精确任务键读取已保存配置。响应按保存顺序返回最多 1,000 项，复用活动清单的脱敏字段。空草稿返回空数组，数量超限返回 409。读取无需查询 DNS 提供商或修改配置。

管理台从已保存任务摘要按需读取记录，展示区域、主机记录、类型、TTL、分组及启用状态。本地翻页每页最多 50 行，刷新后按新条数收拢页码。切换任务清除原记录面板，未完成的旧响应无法覆盖当前任务。

### WP-60 与 WP-84 Docker 按需镜像层历史

在镜像清单中选择读取层历史时，页面才用完整 SHA-256 标识调用 `GET /api/docker/images/{id}/history`。所选行下展示每层大小与 UTC 创建时间，本地分页每页最多 50 条。关闭历史或修改清单筛选及刷新后丢弃原选择，旧请求完成时不会重新展开。

### WP-67 本地挂载保存差异

Unix `GET /api/storage/mounts/{key}/saved/compare` 需要 `storage:read`，比较已保存本地挂载与本次启动时加载的同键本地挂载。`pendingChanges` 仅返回名称、分组、备注、启停、只读策略及配置路径是否有差异。没有活动本地挂载时，`activeLocal` 为 `false`，`pendingChanges` 为 `null`。查询沿用单配置工作名额，仅比较配置字段，省略路径值和凭据，无需打开挂载目录。

### WP-70 与 WP-85 备份已保存设置

备份页按需请求 `GET /api/backup/settings`，展示下次启动读取的备份启停、UTC 计划表达式、保留份数和天数。当前运行计划及生效的本地保留策略仍从各自现有接口读取，并与已保存设置分开展示。

### 2026-12-01 候选状态与运行摘要

以 `89d38f2` 为基线复核九份顶层文档、细化索引、79 个工作包和 27 个生产模块。同步了本地索引中 9 项较基线滞后的状态说明与链接。主计划与索引保持 6 项完成、60 项部分实现、6 项有本地回环验收、7 项有组件验收。119 条直接依赖展开为 131 条，均可解析且无环。

### WP-04 过时待重启候选状态

`GET /api/system/confirm` 读取待重启的受保护设置时，从同一状态文件描述符读取生命周期字段和候选值，配置锁只覆盖与当前设置文件的字节比对。候选被普通保存替代后，状态查询显示无待确认变更，旧撤销请求继续返回 409。读取保留原持久状态，回滚中和已应用的状态照原阶段报告。已有确认 WebSocket 核对它在接入后捕获的候选版本。浏览器状态读取与后续确认操作之间的版本绑定以及主动确认界面仍待接入。

### WP-63 与 WP-84 共享文件账号摘要

`GET /api/fileusers/summary` 需要 `fileusers:read`，从当前活动的共享用户快照返回配置有效标志、账号名称和适用服务数。目录或路径样式的名称和过长名称显示为不可用名称，配置无效时提供空列表和状态。响应省略密码、摘要、路径、挂载及具体服务标识。文件服务页按需读取此摘要，每页最多 50 项。

### WP-69 与 WP-83 性能告警快照

性能页按需读取 `GET /api/perf/alerts`，沿用 `perf:read`。界面显示已触发和计时中的总数，以已触发优先的顺序最多渲染 64 条。每行使用明确的指标与单位，显示级别、状态、值、开始时间和持续时长。缺值单独标记，省略内部规则名和告警目标。

### WP-45 与 WP-84 组网启动能力摘要

`#/mesh` 在读取或刷新时分别查询 `GET /api/tailscale/status`、`GET /api/netbird/status` 和 `GET /api/easytier/status`，复用各模块读权限。每行独立显示是否存在启动配置、清单模式和运行能力。页面不显示节点、地址和凭据，启动清单与组网连接状态各自独立。

### WP-85 管理安全评分

系统页的管理员与只读账号可按需读取 `GET /api/system/security`，沿用 `system:read`。面板展示管理评分、等级、已知暴露状态与七项扣分，密码问题映射为固定提示。查看评分不改写账号或配置。

### WP-11 与 WP-85 实时 OpenAPI 文件下载

`#/api-docs` 成功读取目录后，可通过浏览器下载按钮请求同源 `GET /api/openapi.json` 并保存为 `openapi.json`。请求按部署的管理前缀解析，沿用服务端认证、压缩协商和 `no-store`。文件内容来自实例实时导出的原始规范。

合入 `e0fa343` 后重建服务端和界面。Chrome 158 的管理 TCP、Unix 网关以及缺少 EasyTier 配置的 Unix 网关各记录 43 条预期同源 API 响应，零脚本异常。两种身份在 390px 视口下无页面横向溢出。实际进程 RSS 产生一条计时中告警，组网面板显示启动配置能力，共享账户响应只含显示名及适用服务数。OpenAPI 原生下载与已认证 JSON 响应逐字节一致，完整配置为 113,770 字节。验收配置文件字节一致。

合并版 UI 通过 63 项 Rust 宿主测试、Wasm 严格 Clippy 和锁定构建。WASM 原始大小为 8,739,596 字节，gzip 为 956,064 字节。新增读取均由明确的界面操作触发，生产加载时延和实际组网传输仍待实测。

macOS arm64 的首轮全工作区测试有一个 FRP 假上游安装夹具失败，随后登录检查进程停在动态加载器入口。使用独立 Cargo 缓存重建合并版，`cargo test --workspace --exclude fg-frp --locked --offline` 通过 2,997 项并忽略 21 项。由同一合并源码构建的四个 FRP 测试产物经字节一致校验后在隔离路径执行，55 项全部通过，另有一个 FRP 文档示例忽略。合计 3,052 项通过、0 项失败、22 项忽略。真实回环验证了旧候选隐藏及撤销冲突、新共享账号摘要的权限与响应范围。本机与 Linux x86_64 严格 Clippy、无默认特性检查、核心 API 快照、格式、模块清单和工作流检查通过。

### 2026-12-01 已保存配置比较与诊断容量

以 `e0fa343` 为基线完整复核 90 份 Markdown、79 个工作包和 27 个模块，并保留 `aee6871` 的 8 个同期提交。主计划与本地索引逐项一致，114 处验收链接均有效。状态为 6 项完成、60 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`e0fa343` 的 GitHub 工作区测试、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46557591072)

本轮管理台通过 65 项宿主测试和锁定依赖的离线 Wasm 构建。Chrome 通过真实本地服务验证，面板在确认前无 PUT，确认后恰好保存一次并显示更新后的标题。DDNS 和挂载差异分别点击后读取，界面没有显示样例记录值或挂载路径。

基于 `e0fa343` 的本轮快照在 macOS arm64、Rust stable 1.100.1 通过锁定离线工作区 3,053 项测试，失败 0 项，默认忽略 22 项。9 项 Pebble 回环、核心 API 快照、模块清单、严格 Clippy 和 Rustdoc 均通过。缓存回归用零可用信号量验证 gzip 仍复用同一缓冲区，并验证受限响应在同样条件下仍返回 503。

合入 `aee6871` 后，核心 API、回滚、WebDAV、DDNS、Docker 和存储的 18 项定向回归及工作区严格 Clippy 均通过。整合版管理台也通过 68 项宿主测试和锁定依赖的离线 Wasm 发布构建。

### WP-11 OpenAPI 预压缩与转换名额

实时 OpenAPI 请求协商为 gzip 且无需脱敏或翻译时，响应直接复用可用的预压缩字节。即使转换名额已满，此路径也无需申请名额或启动阻塞任务。需要脱敏或翻译的响应仍遵循转换限额。

### WP-17 与 WP-85 诊断预览配置分区容量

系统页沿用管理员的 `GET /api/system/diagnostics?preview=1`，从已有 `configFilesystem` 读取分区总容量和可用字节。可用空间为零时照常显示 0。旧响应缺少该字段时省略容量行，保留预览的其余内容。显示容量无需额外请求。

### WP-29 管理台暂存停用面板外观

管理员读取已选停用面板的外观后，可编辑标题、副标题及桌面和移动端列数。标题和副标题可清空，描述随后扩展为[可暂存字段](#wp-29-停用面板描述暂存)。检查变更并确认后，界面通过现有 `PUT /api/webservice/panels/{key}/appearance` 仅提交发生变化的字段。成功后重新读取外观，配置等下次加载时生效。

### WP-40 与 WP-82 DDNS 记录保存差异

`GET /api/ddns/tasks/{key}/saved/records/compare` 需要 `ddns:read`，对比已保存记录与当前活动记录，每侧最多 1,000 项。响应包含活动任务是否存在、新增、移除及变更的记录键，以及共同记录相对顺序是否变化。按键匹配后只比较启停、域名和主机、类型、TTL 与分组。缺少活动任务时，已保存记录计入新增。记录值、备注、线路和凭据均不参与比较或返回。

管理台在已保存任务摘要中按需发起比较，展示状态、各类差异的数量和标识。本地分页每页最多 50 条。切换任务时清除旧结果，比较和已保存记录清单共用一笔在途请求名额。

### WP-60 Docker 镜像磁盘占用

`GET /api/docker/disk-usage/images` 需要 `docker:read`，通过显式配置的 Docker Unix socket 发送固定 `GET /v1.44/system/df?type=image`。用 Engine 返回的 `LayersSize` 和 `Images` 条数生成 `totalBytes` 与 `imageCount`，共享层沿用 Engine 的统计结果。接口复用既有读并发、期限和响应上限，要求 Engine API 兼容 v1.44。

### WP-67 与 WP-84 挂载保存差异面板

管理员在已保存的本地挂载摘要中可按需请求 `GET /api/storage/mounts/{key}/saved/compare`。界面显示名称、分组、备注、启停、只读策略及配置路径是否变化，并单独提示没有同键活动挂载。响应和界面都省略实际路径及凭据。差异读取和已保存摘要、清单刷新互锁，切换挂载或刷新清单会清除差异结果。

### WP-70 与 WP-85 备份设置生效差异

备份页将已保存设置与已读取的当前状态分字段比较。启停和 UTC 计划使用 `/api/backup/status` 的运行状态，保留份数和天数使用 `/api/backup/retention-preview` 的生效策略。只有相应来源读取成功且字段可用时才标记差异。比较复用页面的现有读取，不新增请求或写入。清理预览继续使用生效的本地保留策略。

### 2026-12-01 已保存清单与数值预览

以 `29e47c1` 为基线完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，122 处验收链接均有效。状态为 6 项完成、60 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`29e47c1` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46559500588)

管理台通过 72 项宿主测试及锁定依赖的离线 Wasm 发布构建。Chrome 通过真实本地服务确认停用面板在确认后恰好保存一次，已保存的多行描述保留原换行。DDNS 查询显示名称与记录数变化。备份页按已保存策略发起一次预览并显示清理候选，两份合成归档均保留。

相对 `29e47c1` 的相同离线发布构建，Wasm gzip 体积从 994,464 增至 1,015,085 字节，增加 20,621 字节（2.07%）。挂载清单复用单配置槽，Docker 汇总仅在显式点击时读取。验收记录覆盖管理面请求次数、体积及读取边界。

基于 `29e47c1` 的本轮快照在 macOS arm64、Rust stable 1.100.1 上首轮通过 3,054 项锁定离线工作区测试，忽略 22 项。一项 Cloudflared 测试在读取夹具时遇到空 JSON，随后串行复跑该套件 8 项均通过，合计覆盖 3,055 项。9 项 Pebble 回环、核心 API 快照、模块清单、严格 Clippy 和 Rustdoc 均通过。

### WP-17 与 WP-85 诊断预览文件字节总量

系统页沿用管理员的诊断预览请求。页面验证 `README.txt`、`summary.json` 和 `modules.json` 各出现一次，逐项核对申报大小与解码后 UTF-8 内容字节数。全部通过且总量不超过 16 KiB 时，显示三份文件的字节合计，无需额外读取。

### WP-29 停用面板描述暂存

管理员可在既有停用面板外观表单中编辑或清空多行描述。去除首尾空白后最多 200 个 Unicode 字符，保存和显示均保留内部换行。检查并确认后，通过现有外观接口仅提交有变更的字段。

### WP-40 与 WP-82 DDNS 任务保存差异

`GET /api/ddns/tasks/{key}/saved/compare` 需要 `ddns:read`。按精确任务键比较已保存配置与当前运行快照，只返回名称、提供商、分组、备注、启停、检查间隔、强制同步间隔、HTTP 超时和记录数量是否变化。当前快照中的停用任务仍参与比较。没有同键活动任务时，`activeTask` 为 `false`，`pendingChanges` 为 `null`。接口省略字段原值，记录内容继续走独立的记录比较。

管理台在已保存任务摘要中按需请求比较，仅列出发生变化的字段名称。无活动任务、字段一致和读取失败各有独立提示。切换任务会清除旧结果，任务比较与已保存记录读取及记录比较共用一次在途请求名额。

### WP-60 与 WP-84 Docker 按需镜像占用

用户在 Docker 镜像清单中点击读取或刷新磁盘占用时，管理台调用既有 `GET /api/docker/disk-usage/images`。页面按大小单位显示 Engine 汇总字节数和镜像数量。同一次读取结束前不会重复发起请求。

### WP-67 本地挂载已保存清单

Unix `GET /api/storage/mounts/saved` 需要 `storage:read`。入口按保存顺序返回可用稳定键定位的本地挂载，包括启停、名称、分组、备注、只读策略及 `activeLocal`。`activeLocal` 只表示当前快照存在同键本地配置。配置最多包含 256 个挂载项，超限返回 400，有重复非空键时返回 409。读取复用配置工作名额，无需探测路径，响应省略路径和凭据。

### WP-70 与 WP-85 按已保存保留策略预览

在备份页读取已保存的本地设置后，可通过管理员会话按需调用既有 Unix 预览接口 `POST /api/backup/retention-preview`，请求体仅含 `keepCount` 和 `keepDays`。份数接受 1 至 365，天数接受 0 至 3,650，0 天表示关闭按年龄清理。页面在响应回显的策略匹配时展示候选列表，每页最多 50 条。该结果与生效策略预览分开，重新读取已保存设置时清除旧结果。

预览仅读取本地归档清单和策略对应的候选项。操作无需打开归档内容，不写配置或删除文件，也不访问远端目标。

### 2026-12-01 代际确认与已保存策略

以 `29e47c1` 为基线复核九份顶层文档、细化索引、79 个工作包和 27 个生产模块，先同步本地索引中 10 项落后于基线的状态及链接。主计划与索引保持 6 项完成、60 项部分实现、6 项有本地回环验收、7 项有组件验收。119 条直接依赖展开为 131 条，均可解析且无环。

### WP-04 浏览器明确确认已生效候选

`GET /api/system/confirm` 对可主动确认的当前阶段只附资格提示。管理员从无管理前缀的实际 HTTP 回环页面点击准备后，使用 `GET /api/system/confirm/offer` 读取候选摘要及证明，随后针对展示的候选点击确认，才打开 `/api/system/confirm/connect-versioned` WebSocket。证明使用 HMAC 绑定管理员会话和完整状态文件字节，证明确认的是所展示的同一代候选。证明通过有界文本消息提交。页面只做一次确认尝试，结束后刷新状态。

新入口沿用实际回环监听、同源 Host 和 Origin、可写管理员 Cookie、连接接入时间与确认期限检查。服务端在状态锁内复核捕获的代际，并核对需校验的候选字节。版本不匹配、确认过期或接入过早时保留原状态。旧 `/api/system/confirm/connect` 及待重启撤销路径保留原契约。通用写前登记、运行时到期触发与批量确认仍待接入。

### WP-63 与 WP-64 文件服务已保存策略

文件服务页的 FTP 和 WebDAV 卡片可分别显式读取 `GET /api/ftp/settings` 和 `GET /api/webdav/settings`，沿用各模块已有的读权限。界面独立展示已保存的启停、TLS 模式和共享账号策略，FTP 另显示主动模式及会话超时。已保存策略与运行状态分开读取，省略账号、路径、监听地址和其他配置字段。

### WP-69 与 WP-83 性能告警策略

性能页按需读取 `GET /api/perf/rules`，沿用 `perf:read`。最多处理 200 条策略，保留配置顺序，每页最多 50 条。界面显示启用状态、指标、级别、持续时间及适用指标的最低请求数，并汇总策略总量和启用数量。运行告警与策略分别读取，投影省略内部规则名称、阈值、备注和对象。

### WP-12 与 WP-85 管理员两步验证状态

管理员在系统页显式请求 `GET /api/account/totp`，查看 TOTP 是否启用。界面仅显示启用标志，沿用管理员会话和强制改密门禁。绑定、启停及其他账号变更继续由相应的管理入口处理。

合入 `6c3cef5` 后从真实管理二进制刷新核心 OpenAPI 快照。Chrome 158 的管理 TCP 和 Unix 网关分别记录 34 和 32 条预期同源 API 响应，零脚本异常，两种账号在 390px 视口下无页面横向溢出。真实重启后，管理员准备后取消会保持待确认状态。第二次明确点击确认收到 WebSocket 101，原生 Origin 匹配，浏览器发送的唯一文本对应页面展示的候选，服务端移除待确认状态并保留已保存配置原字节。Unix 网关和只读账号无法取得证明。三个只读面板均通过真实请求检查。

真实 TCP 回归额外验证了相同候选 ID 对应的状态字节变化会使旧证明失效，应用前状态没有证明，更新后的证明能确认当前代。合并版 UI 通过 75 项 Rust 宿主测试、Wasm 严格 Clippy 和锁定构建。WASM 原始大小为 9,797,041 字节，gzip 为 1,065,856 字节。生产加载时延和吞吐量仍待实测。

macOS arm64 的锁定离线工作区验收合计通过 3,057 项，失败 0 项，忽略 22 项。除 FRP 外以两测试线程运行，FRP 的四个 Cargo 测试产物经过字节一致校验后在隔离路径执行，55 项通过，独立文档测试标记 1 项忽略。核心 API 快照、格式、模块清单、工作流、本机与 Linux x86_64 严格 Clippy 以及 Linux 无默认特性检查通过。

### 2026-12-01 诊断下载与运维清单连续性

从 `6c3cef5` 完整复核 90 份 Markdown、79 个工作包和 27 个模块。同期 `d44ee18` 可直接前进 6 个提交，更新 8 项状态说明。基线主计划的 132 处验收链接均有效。状态为 6 项完成、60 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`6c3cef5` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46562606957)

本轮管理台通过 79 项宿主测试及锁定依赖的离线 Wasm 发布构建。Chrome 通过真实本地管理服务确认预览前没有 ZIP 请求，随后按点击下载固定文件名的 5,530 字节 ZIP，包含三个预期条目。备份页按已保存策略做一次 POST 预览，显示 205 字节，与候选文件长度相符，两份样例归档均保留。

本轮 macOS arm64 离线工作区通过 3,057 项，失败 0 项，忽略 22 项。Cloudflared 独立并行回归通过 8 项，Pebble 回环通过 9 项。工作区严格 Clippy、Rustdoc、模块清单和双工作区格式检查均通过。

本轮离线发布构建的 gzip Wasm 为 1,092,682 字节，较 `d44ee18` 的执行记录增加 26,826 字节（2.52%）。Docker 刷新保留已读快照，未增加请求数量。备份候选总量复用同一次目录元数据扫描。

### WP-17 与 WP-85 管理台诊断下载

成功校验诊断预览后，系统页显示同源下载链接，管理员可按需调用现有 `GET /api/system/diagnostics?preview=0` 下载 ZIP。下载沿用管理员会话权限与 32 KiB 归档上限。预览和下载各自按发起时的状态生成。

### WP-29 与 WP-81 导航面板状态筛选

面板列表可选择全部、启用或停用。状态筛选与名称或分组的文本匹配同时生效，使用当前已加载的摘要。手动刷新和面板操作后的重读保留文本和状态筛选。更改筛选会回到第一页并清除原选择。

### WP-40 与 WP-82 DDNS 设置保存差异

`GET /api/ddns/settings/compare` 需要 `ddns:read`。`active`、`saved` 和 `pendingChanges` 分别返回启动加载值、磁盘保存值和差异标志，各仅包含 `enable` 和 `deleteRemote` 两个布尔字段。`deleteRemote` 表示管理表单中删除提供商记录的默认选择。读取不触发提供商操作。

`#/ddns` 在用户点击读取或刷新时请求全局设置比较，展示 DDNS 总开关和表单默认选择的当前值、保存值及待生效状态。

### WP-46 Cloudflared 夹具原子发布

先前回归捕获到夹具目标文件已出现但 JSON 内容为空。读取方将目标文件出现作为就绪信号，直接向目标写入存在竞态。`crates/fg-cloudflared/tests/fixtures/cloudflared.rs` 改为先在同目录写完整记录，再用重命名发布目标文件。此处记录的是托管程序的本地进程夹具。

### WP-84 Docker 清单刷新快照

镜像、卷、网络清单及镜像占用摘要在刷新时继续展示上一次成功结果。网络、解析和 502、503、504 等读取失败后保留旧数据并显示错误提示。401、403、404 清除相应快照。筛选继续有效，新结果缩短时收拢页码。刷新镜像时收起层历史，已在途的旧历史响应不会重新展开。

### WP-67 与 WP-84 已保存本地挂载界面

`#/mounts` 中的已保存本地挂载区按需读取 `GET /api/storage/mounts/saved`，区分是否已加载与已保存的启停状态。列表按保存顺序每页最多 50 项，可筛选尚未加载的挂载。具体项沿用原有摘要及对比请求，只读取配置元数据，无需访问挂载目录、文件或凭据。

### WP-70 与 WP-85 备份保留候选字节数

生效策略的 GET 预览与已保存策略的 POST 预览都返回 `candidateBytes`。同一次目录元数据读取统计入选且去重后归档的逻辑长度，无候选时为 0。无法完整累计时为 `null`，界面将 `null` 和旧响应省略字段显示为未知。该字段按文件逻辑长度统计，实际释放量取决于文件系统。预览不打开归档内容或删除文件。

### 2026-12-01 超时恢复与服务状态

以 `d44ee18` 为基线复核九份顶层文档、细化索引、79 个工作包和 27 个生产模块。主计划与索引保持 6 项完成、60 项部分实现、6 项有本地回环验收、7 项有组件验收。119 条直接依赖展开为 131 条，均可解析且无环。

### WP-04 已生效守护设置超时恢复

Unix 普通管理实例只为启动恢复后仍生效的独立守护设置安排一个截止计时。到期后先取得确认状态锁，再取得设置锁，核对目录、完整状态代际、截止时间、当前设置原稿和此时的系统时钟。候选已确认、被替换、过早或属于待重启、暂缓及其他确认类型时退出相应检查。定时路径不周期性读盘。

只有回滚决定成功持久化才通过既有入口触发网关排空和管理重启。再次启动时复用原恢复流程写回归档。标记遇到错误时最多尝试 4 次，间隔 250 毫秒，仍失败时记录后保留原进程。声明式应用继续在启动恢复后执行。演示及非 Unix 实例沿用原恢复范围。通用写前登记、批量确认以及其他配置的运行时到期处理仍待接入。

### WP-12 与 WP-85 只读账号清单

系统页的管理员可按需查询 `GET /api/account/users`。界面只显示已有只读账号的用户名，最多 20 项，沿用 64 个 UTF-8 字节的名称限制和管理员会话门禁。当前界面仅提供读取，账号创建、密码重置和删除由原管理接口处理。

### WP-65 与 WP-84 SMB 已保存策略

文件服务页的 SMB 卡片可按需调用 `GET /api/smb/settings`，沿用 `smb:read`。界面展示已保存的启停、共享账号使用情况和加密要求，独立于运行状态读取。显示省略程序及共享路径、账号、密码、监听地址和其他设置。

### WP-44 与 WP-46 隧道启动清单

`#/tunnels` 在读取或刷新时独立查询 `GET /api/frp/status` 和 `GET /api/cloudflared/status`，分别沿用 `frp:read` 与 `cloudflared:read`。页面展示是否已配置和只读清单模式。FRP 显示运行能力是否接入，Cloudflare Tunnel 显示清单中的运行标志，两者使用各自的字段。读取始终使用本地启动状态，省略端点、程序路径和凭据。

合入 `f8674b4` 后重建服务端和管理界面。Chrome 158 的管理 TCP、正常 Unix 网关以及缺少 Cloudflare Tunnel 配置的 Unix 网关各验证 32 条预期同源响应，零脚本异常。390px 视口下两种身份无页面横向溢出。SMB 已保存和运行策略各自展示，缺配置隧道显示对应状态。账号清单对匿名请求和只读会话分别返回 401 和 403。新增页面按需读取，验收配置文件字节一致。

合并版 UI 通过 81 项 Rust 宿主测试、Wasm 严格 Clippy 和锁定构建。WASM 原始大小为 10,209,007 字节，gzip 为 1,105,512 字节，较上一版发布构建增加 39,656 字节。生产加载时延和吞吐量仍待实测。

锁定离线工作区验收合计通过 3,060 项，失败 0 项，忽略 22 项。其中 FRP 四个测试产物经字节一致校验后在隔离路径运行，55 项通过。macOS arm64 的真实 `fgate` 使用五秒候选时限，实测网关排空、同 PID 重启、配置逐字节恢复、待确认记录移除和管理接口恢复。代际替换、已有确认以及当前设置被普通保存覆盖均有存储层回归测试。核心 API 快照、格式、模块清单、工作流、本机与 Linux x86_64 严格 Clippy 及 Linux 无默认特性检查通过。

### 2026-12-01 确认审计与管理员操作

以 `06b0b1f` 为基线复核九份顶层文档、细化索引、79 个工作包和 27 个生产模块。主计划与本地索引一致，状态为 6 项完成、60 项部分实现、6 项有本地回环验收、7 项有组件验收。119 条直接依赖展开为 131 条，均可解析且无环。

### WP-04 与 WP-08 WebSocket 成功确认审计

旧确认连接 `/api/system/confirm/connect` 和代际确认连接 `/api/system/confirm/connect-versioned` 均在状态事务成功确认后向有界审计队列提交变更事件。记录使用重验的管理员身份、实际 TCP 对端、固定路由、HTTP 升级状态 101 和固定详情 `confirmation.confirmed`。即使返回 WebSocket 结果前连接中断，成功事务仍先提交审计。单纯握手、拒绝、陈旧候选、无状态和其他非确认结果均不产生这条成功事件。记录省略证明、会话凭据和配置内容。

### WP-05 管理监听候选的单端口预检

系统页的管理员输入 1 至 65,535 的候选端口后，可显式调用既有 `POST /api/system/access-path/check`。界面只提交 IPv4 回环短地址的候选设置，显示与当前绑定一致、当时可临时绑定或不可用。沿用管理员会话、同源校验及 Unix 网关已有来源规则，试绑完成后释放监听，配置及运行监听无需改写。

预检处理器在进入工作槽前校验候选的 `method` 字段，接受 POST、PUT、PATCH 和 DELETE，其他值返回 400。后台仅有一个阻塞名额，繁忙返回 503。检查直接消费已解码请求体，避免复制候选 JSON。批量监听试绑和实际访问跳链仍待接入。

### WP-12 与 WP-85 管理台启用两步验证

管理员读取状态后，可在尚未启用时显式发起 `POST /api/account/totp/setup`。界面显示供身份验证器手工输入的配对密钥，配对状态沿用服务端绑定当前会话的五分钟期限。页面在提交、取消或离开时停止展示该密钥，凭据只用于本次操作，取消沿用服务端原有过期处理。

管理员提供当前密码与六位验证码后，界面通过 `POST /api/account/totp/enable` 提交。成功后服务端按原契约轮换会话密钥并清除 Cookie，界面返回登录。启用沿用原管理员会话、同源、强制改密与演示模式门禁。当前页面提供启用流程，停用继续通过既有管理接口执行。

### WP-85 审计保留记录的类别查询

`#/audit` 可将登录、修改或访问三个固定类别提交给现有 `GET /api/audit`，使类别筛选覆盖保留日志。初始读取或点击应用及刷新时返回最近最多 50 条匹配记录及同类别总数。关键字与每页 15 条的分页仍在浏览器执行，关键字不进入请求。查询沿用管理员会话与原后台工作名额。

Chrome 158 在管理 TCP 和 Unix 网关分别验证 27 和 26 条预期同源响应，零脚本异常，390px 视口无页面横向溢出。直连使用一处预占的回环端口验证预检，原配置字节保持一致。以隔离账号验证取消配对及实际启用，启用后会话失效并返回登录。未认可来源的 Unix 网关对预检和配对准备返回 403。两种入口均验证服务端类别筛选、刷新保留已应用类别和文本筛选的本地行为。

macOS arm64 的真实回环测试验证了 WebSocket 实际确认成功后的审计以及陈旧证明的拒绝和落盘字段边界。锁定离线工作区验收合计通过 3,060 项，失败 0 项，忽略 22 项，其中 FRP 的 55 项由独立的字节一致测试产物验证。独立 UI 通过 85 项测试、Wasm 严格 Clippy 和锁定构建。WASM 原始大小 10,482,221 字节，gzip 为 1,134,267 字节。核心 API 快照、本机与 Linux x86_64 严格 Clippy、Linux 无默认特性检查、格式、模块清单和工作流检查通过。生产加载时延和吞吐量仍待实测。

### 2026-12-01 可选 API 目录与已保存内容查询

以 `06b0b1f` 为基线完整复核 90 份 Markdown、79 个工作包和 27 个模块，核对 146 处验收链接及本地索引中滞后的 7 项状态说明。状态为 6 项完成、60 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`06b0b1f` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46567725697)

本轮管理台通过 84 项 Rust 宿主测试、Wasm 严格 Clippy 及锁定依赖的离线发布构建。Chrome 通过本地管理监听验证，普通链接和挂载根元数据各在点击后读取一次，URL 以纯文本显示，根检查请求无路径参数。已保存的 DDNS 搜索用一次请求返回匹配项。浏览器从已保存保留预览下载的归档与磁盘原件逐字节一致，两份样例归档保持存在。

macOS arm64 的锁定离线工作区首次通过 3,062 项，忽略 22 项。修正只读测试账号密码后，Web 管理端的 19 项用例全部通过，按最终结果合计 3,063 项通过。Pebble 独立回环 9 项、核心及可选 API 快照、工作区严格 Clippy 和 Rustdoc、`fgate` 无默认特性编译、模块清单、格式及工作流检查均通过。

本轮发布 Wasm 原始大小为 10,425,999 字节，gzip 为 1,126,840 字节，较 `06b0b1f` 的执行记录增加 21,328 字节（1.93%）。容器刷新沿用已有请求次数，DDNS 搜索在既有配置扫描中筛选，挂载根检查与备份下载均由明确的用户操作触发。生产加载时延和吞吐量仍待实测。

合入同期主线 `45c63a5` 后，重跑 API 目录、回滚、系统、Web 管理、DDNS、存储及备份的 49 项测试，均通过。管理台通过 88 项 Rust 宿主测试，原生与 Wasm 严格 Clippy 和锁定离线发布构建通过。以合并版重新执行上述 Chrome 流程，四项验收均通过。合并版 Wasm 原始大小为 10,699,551 字节，gzip 为 1,154,879 字节，较 `45c63a5` 的执行记录增加 20,612 字节（1.82%）。

### WP-04 守护设置启动时钟回退

启动恢复先核对当前设置原稿与登记候选的字节。独立守护设置在启动激活时间早于登记时间时，保存超时回滚决定后恢复原稿。此前已记录的异常激活时间也在启动时按同一规则处理。候选已被普通保存替换时保留新原稿。处于暂缓状态的候选以及没有独立守护元数据的旧记录继续使用原恢复规则。

### WP-11 可选模块离线 API 目录

`fgate api-docs <目录>` 默认导出核心 OpenAPI 和 Markdown，可重复传入 `--module ddns`、`--module docker` 或 `--module storage` 纳入相应路由。导出用临时配置夹具注册实际管理路由，无需读取部署配置、开启监听、连接 Docker 或访问外部服务。Docker 选择仅支持 Unix，选择未编译的模块时报错。核心与可选路由各有规范指纹。后续可选项见 [FRP 与 Cloudflare Tunnel 离线目录](#wp-11-frp-与-cloudflare-tunnel-离线目录)、[Cron 与性能监控离线目录](#wp-11-cron-与性能监控离线目录)、[组网模块离线目录](#wp-11-与-wp-45-组网模块离线目录)、[网络诊断与网络唤醒离线目录](#wp-11-网络诊断与网络唤醒离线目录)、[文件浏览与通知离线目录](#wp-11-文件浏览与通知离线目录)、[备份与通知离线目录](#wp-11-备份与通知生产路由离线目录)、[文件服务离线目录](#wp-11-文件服务离线目录)、[全部可选模块离线目录](#wp-11-全部可选模块离线目录)、[一次选择所有可用离线模块](#wp-11-一次选择所有可用离线模块) 和 [离线目录只读核对](#wp-11-离线目录只读核对)。

### WP-29 停用面板普通链接清单

对可写管理员会话，面板外观响应可提供 `plainLinksEditable`。支持普通链接草稿的停用面板可由管理员按需调用 `GET /api/webservice/panels/{key}/links`，按保存顺序返回最多 500 项，每项仅含名称与 URL。界面以纯文本展示，每页最多 50 条。现有 `PUT` 继续负责链接暂存。

### WP-40 与 WP-82 DDNS 已保存任务搜索

`GET /api/ddns/tasks-saved` 新增可选 `q`，上限为 64 个 Unicode 字符。用任务键、名称、提供商或分组做子串匹配。ASCII 大小写等同，其余字符按原值比较。先筛选后按保存顺序分页，返回筛选后的总数。管理台在已保存清单按需提交搜索，`offset`、`limit` 和 `q` 均登记在 OpenAPI 目录。

### WP-60 与 WP-84 Docker 容器刷新快照

容器清单在读取新结果及暂时读取失败时保留上一次成功的清单、筛选和页码，并显示读取状态。401、403、404 清除对应快照。新结果缩短时收拢页码。刷新容器清单会收起资源统计，刷新期间和失败后的旧行暂停按需统计。

### WP-67 与 WP-84 本地挂载根元数据检查

管理员可对已启用且键有效的本地挂载按需调用 `GET /api/storage/files/{key}/stat`。接口沿用 `storage:write` 门禁，使用现有根目录描述符读取元数据。界面仅显示元数据可读与配置中的读写策略。检查无需枚举目录或读取文件内容。

### WP-70 与 WP-85 保留候选归档下载

管理员可从成功读取的两种 Unix 本地保留预览中，显式下载符合本地归档命名规则的 `.zip` 或 `.zip.enc` 候选。下载链接在当前管理网关下保持同源，使用现有 `GET /api/backup/local/{name}`。权限、容量限制和审计由原下载入口处理。点击前无需请求额外归档清单或读取候选内容。

### 2026-12-01 运行恢复与按需检查

以 `759427c` 为基线完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，159 处验收链接均有效。状态为 6 项完成、60 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`759427c` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46572547110)

macOS arm64 锁定离线工作区通过 3,065 项，失败 0 项，忽略 22 项。守护计时器最后补齐时钟回拨处理后，重跑 3 项守护过期测试及 15 项回滚和 API 目录测试，全部通过。本轮 Pebble 独立回环 9 项、原生严格 Clippy、Rustdoc、无默认特性构建检查、模块清单、格式及工作流检查通过。

管理台通过 96 项 Rust 宿主测试、Wasm 严格 Clippy 和锁定离线发布构建。Chrome 通过真实本地管理监听确认，普通链接读取一次后可本地筛选并保留原序号，挂载根目录只在点击后读取一次，归档清单按需下载的文件与磁盘原件逐字节一致。两份示例归档均保留。

本轮 Wasm 原始大小为 11,028,354 字节，gzip 为 1,192,584 字节，较 `759427c` 增加 37,705 字节（3.26%）。DDNS 状态、历史翻页和普通链接筛选复用已加载数据。生产加载时延和吞吐量仍待实测。

### WP-02 与 WP-85 配置历史版本分页

历史页从既有 `GET /api/history/versions?name=…` 读取最近最多 30 个版本，按时间由新到旧在本地每页显示 10 个。翻页保留选中版本及对比结果，所选行提示当前对比版本。只有显式选择版本才请求已有聚合对比。手动刷新当前配置的版本时保留有效页码并清除旧对比。切换配置或刷新配置目录时回到第一页。

### WP-04 守护设置回滚目录同步重试

运行期守护设置到期后，若回滚状态已通过原子重命名发布、父目录同步失败，当前计时器在内存中保留该回滚状态的精确摘要。复试沿用确认状态锁和设置锁，核对目录、已发布状态、截止时间及候选原稿，只重试父目录同步。已发布状态的同步复试无需重新等待墙钟截止时间。同步成功才触发既有排空重启。状态已删除、代际变化或当前设置不匹配时放弃该次重试。

### WP-11 FRP 与 Cloudflare Tunnel 离线目录

`fgate api-docs <目录>` 的可重复 `--module` 增加 `frp` 和 `cloudflared`。导出从临时配置中装配空库存并注册实际管理路由，无需启动受托管进程、读取部署配置或访问网络。选择未编译模块时返回错误，默认导出维持核心范围。

### WP-29 停用面板普通链接筛选

停用面板已读取的普通链接可在浏览器内按名称或 URL 子串筛选。名称匹配忽略大小写，URL 匹配保留大小写。清单按保存顺序每页最多 50 条，并显示每条链接在未筛选列表中的一基序号。刷新保留查询并收拢页码。筛选和翻页无需重新读取。

### WP-40 与 WP-82 DDNS 任务运行状态

选择活动任务后显示配置校验标志，以及最近检查、最近成功、下次检查和最近出错的 UTC 时间。缺少运行状态时显示提示，单个时间不可用时显示占位符。面板复用现有 `GET /api/ddns/tasks` 响应，刷新中和请求失败后隐藏上次状态。界面仅展示状态与时间，不读取 IP、错误原文、记录值或凭据。

### WP-60 与 WP-84 Docker 按需容器详情

容器列表在用户点击读取详情时调用现有 `GET /api/docker/containers/{id}`，校验响应的完整标识与选中容器一致。界面仅展示运行与健康状态、重启次数、退出、内存不足退出及数值资源限额。详情与资源统计互斥，清单刷新、更换选择或关闭时清除旧结果。401 或 403 清除容器清单快照及选择。

### WP-67 与 WP-84 本地挂载根目录清单

管理员可对已启用且键有效的本地挂载按需发起一次 `GET /api/storage/files/{key}/list`，读取根目录条目。接口沿用 Unix 根目录描述符、`storage:write` 权限和 8 个共享读取名额，并以配置上限和 10,000 条中的较小值限制结果。界面按返回顺序本地分页，每页最多 50 条，只展示安全基名及目录标志，异常名称以占位文本显示。

### WP-70 与 WP-85 本地归档清单下载能力

`GET /api/backup/list` 保留原 `backups` 并返回 `localDownloadAvailable`。当响应表明支持本地下载，且条目明确属于本地目标并符合命名要求时，管理员可从归档清单使用现有 Unix 同源下载入口 `GET /api/backup/local/{name}`。旧响应省略能力标志、挂载及未知目标时隐藏入口。直接下载与保留预览各自按需读取。

### 2026-12-01 预检来源与账号管理

以 `759427c` 为基线复核 79 个工作包和 27 个模块，将本地计划索引中滞后的 10 项状态说明与主方案同步。状态为 6 项完成、60 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。

### WP-05 管理访问预检来源

`POST /api/system/access-path/check` 优先使用管理端已验证的 `ClientAddr` 判断来源，直连且缺少已验证地址时使用实际 TCP 对端。分类前将 IPv4 映射的 IPv6 地址还原为 IPv4，并复用现有内网判断。Unix 网关请求缺少已验证来源时按非内网提示风险，网关转发的地址无需用作 TCP 对端。该信息用于候选启用内网限制时的预检提示。原管理员会话权限、来源限制、单槽预检预算和单个 IPv4 回环候选试绑保持适用。实际 L4/Web 跳链与 TLS 证据待接。

### WP-12 与 WP-85 管理台停用两步验证

管理员按需查询状态后，在已启用时可显式选择停用。表单通过现有 `POST /api/account/totp/disable` 提交当前管理员密码和验证器生成的未使用六位验证码。原管理员会话、来源、强制改密与演示限制仍适用。成功后旧会话失效，服务端清除 Cookie，管理台回到登录状态。提交与取消都会清除界面中的凭据输入。

### WP-12 与 WP-85 管理台创建只读账号

系统页的管理员清单可通过同源 `POST /api/account/users` 创建只读账号。界面提交用户名与初始密码，沿用服务端既有的管理员会话、来源、强制改密与演示限制。清单最多 20 个账号。只有服务端返回合法的只读账号清单且包含新用户名时，界面才显示创建成功并更新清单。结果无法确认时可显式刷新清单。密码输入仅用于提交，界面重置密码和删除账号待接。

### WP-17 与 WP-85 公网地址缓存可用性

系统页的管理员和只读账号均可按需读取 `GET /api/system/public-ip` 的已有缓存。界面仅显示是否有查询记录、IPv4 是否可用和 IPv6 是否可用。一条缓存记录可以同时没有两个地址族的可用结果。点击只读操作不会触发公网查询，管理台无需显示地址、查询时间或上游错误文本。

合入 `4b532e1` 后，Chrome 158 通过管理 TCP 与 Unix 网关分别验证 33 和 26 条预期同源 API 响应，零脚本异常。直连管理员创建只读账号后以未使用的验证码停用 TOTP，验证旧会话失效及仅凭密码重新登录。未认可来源的 Unix 网关对创建与停用均返回 403。两种身份均按需读取空的公网地址缓存。合并版 UI 通过 99 项测试、Wasm 严格 Clippy 和锁定构建，gzip WASM 为 1,214,482 字节。生产加载时延与吞吐量仍待实测。

macOS arm64 锁定离线工作区验收合计通过 3,067 项、失败 0 项、忽略 22 项。FRP 的四个字节一致测试产物在隔离路径执行，共通过 55 项。管理访问预检使用真实回环 HTTP 覆盖了六种来源，包括已核验外部地址、IPv4 映射私有地址、直接对端和未核验的 Unix 来源。核心与可选 OpenAPI 目录，本机与 Linux x86_64 严格 Clippy，Linux 最小特性、格式、模块清单与工作流检查通过。

### 2026-12-01 路由目录与管理读取边界

以 `4b532e1` 为基线完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，172 处状态引用均有效。状态为 6 项完成、60 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。细化计划回链统一使用目标的小写锚点，并修正执行记录的回环 FTPS 引用。

`4b532e1` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46598057585)

以 `4b532e1` 为基线的 macOS arm64 锁定离线工作区通过 3,069 项，失败 0 项，忽略 22 项。Pebble 独立回环 9 项、核心及可选 API 快照、工作区严格 Clippy 和 Rustdoc、无默认特性编译及模块清单通过。普通链接真实回环验证了压缩响应保留修订头及过期替换的 412 响应，监听预检回环验证了空白和非法候选。

该基线上的管理台通过 101 项 Rust 宿主测试、Wasm 严格 Clippy 及锁定离线发布构建。Wasm 原始大小为 11,444,855 字节，gzip 为 1,231,302 字节，较 `4b532e1` 的执行记录增加 38,718 字节（3.25%）。

合入同期主线 `66fa304` 后，40 项 API 目录、系统、Web 管理、存储和备份定向测试及 104 项管理台测试均通过。原生与 Wasm 严格 Clippy 及锁定离线发布构建通过。合并版 Wasm 原始大小为 11,698,938 字节，gzip 为 1,253,694 字节，较 `66fa304` 的执行记录增加 39,212 字节（3.23%）。生产加载时延与吞吐量仍待实测。

Chrome 通过合并版真实本地管理监听确认，根清单读取一次后，点击条目仅发起一次元数据请求。页面显示 15 字节，与样例文件一致。主机一分钟负载的指标切换复用首次概览请求。身份验证来源日志和计划任务事件分别只在显式点击后发出限 25 条和 20 条的请求，身份验证结果只展示时间和级别。

### WP-05 管理监听默认地址预检

候选管理监听地址为空时，预检沿用生产默认 `:16680`，解析为 `127.0.0.1:16680` 后与当前地址比较。非法地址返回固定的 `listenUnavailable` 提示，无需试绑或返回原输入。有效地址继续沿用单回环候选端口的受限预检。

### WP-09 与 WP-85 固定来源日志观察

系统页仅为已观测且属于七类固定白名单的来源提供管理员按需查询。请求沿用 `logs:read` 的日志接口，按精确 `source` 读取最多 25 条，界面从新到旧只展示时间和级别。其他来源仍合并计数。读取由显式操作触发，刷新来源清单会清除当前选择。

### WP-11 Cron 与性能监控离线目录

`fgate api-docs <目录>` 可重复选择 `--module cron` 和 `--module perf`。导出使用独立临时状态与实际管理路由注册，省略调度、采样和外部连接。省略 `--module` 时仅导出核心管理目录。

### WP-29 停用面板普通链接修订前置条件

读取停用面板普通链接时，`GET /api/webservice/panels/{key}/links` 响应新增 `X-FerrumGate-Panel-Links-Revision`，保留原 `{links}` 响应体。`PUT` 可选传入 `revision`。修订值按面板键及普通链接的保存顺序、名称和 URL 计算，为 64 位小写十六进制字符串。

服务端在保存的版本比对事务内核对修订。合法修订已过时返回 412，格式错误或显式 `null` 返回 400。活动面板或无法无损往返的富链接仍返回 409。省略 `revision` 的客户端沿用原接口行为。

### WP-62 与 WP-84 计划任务运行事件

管理台按需以 `logs:read` 调用 `GET /api/logs?source=fg_core%3A%3Acron&limit=20`。界面按保留事件从新到旧展示 UTC 时间以及类型、触发和结果标签，跳过不完整事件。读取不会启动任务，界面省略任务名称、原始消息和任务输出。

### WP-69 与 WP-83 主机一分钟负载历史

性能页从既有概览时序使用 `hostLoad1` 展示主机一分钟负载。最近 60 秒和 1 小时窗口分别保留 12 和 60 个点，切换指标在浏览器内完成，复用原请求。全缺测显示暂无有效采样，实际零值显示为 `0.00`。

### WP-67 与 WP-84 根目录单项元数据

管理员读取本地根清单后，可对 `path` 等于 `name` 的合法单段基名按需发起 `GET /api/storage/files/{key}/stat?path=…`。路径分隔符、点段、控制字符、百分号和 Unicode 替换字符均不生成读取入口。请求使用 URI 编码，沿用 Unix 描述符锚定及不跟随符号链接的限制。界面核对响应对应项，只展示类型和普通文件的逻辑字节数，保留根清单和页码。操作无需重读清单或打开文件内容。

### WP-70 与 WP-85 明文归档恢复预检分页

管理员预检符合命名规则的本地明文归档时，页面仍使用现有恢复预检 GET 与最多 256 个安全基名。界面保留四类汇总，按固定组顺序在本地每页展示 50 项。新预检回到第一页，翻页使用同次结果，无需追加请求或写入。

### 2026-12-01 批量预检与账号状态

以 `66fa304` 为基线复核 90 份 Markdown、79 个工作包和 27 个模块。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。WP-15 按实际回滚范围重分类为部分实现，当前为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。

全量计划复核确认，WP-66 和 WP-71 早期记录中的“完整模块交付”对应 crate 验收。WP-66 的生产入口接入显式 File Browser 程序监督和受保护配置管理，安装与真实 Quantum 联调待接。WP-71 生产仅接入显式 UDP DNS，禁用出站时拒绝新查询并取消在途任务。审计分类器跳过 `/api/nettools` 前缀的写请求。WP-70 新加密备份写入 `FGBK` v1，`GATELYBK1` 保留读取兼容，独立实物归档的互操作验收待完成。

WP-83 的生产性能路由提供采样、站点、进程及告警，连接明细、拓扑和访客统计还需受保护的生产路由与界面。WP-92 的发布工作流创建 7 个目标的二进制归档和 LuCI 暂存，各二进制归档含可执行文件、许可与说明。fnOS FPK、OpenWrt IPK/APK 成品包以及镜像和归档的管理界面资源接入仍待纳入发布。WP-93 的镜像工作流配置了 SBOM 与来源证明，正式发布的签名汇总、可信公钥注入和镜像签名尚待接入。WP-94 在生产中装配更新检查与缓存，升级、进度、取消及上传仍处于组件阶段。

基线 `66fa304` 的远端 CI 共 15 个作业，14 个通过。通过项包括工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台和 7 个构建变体。供应链作业失败。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46601867684)

本轮候选的守护状态代际、CLI 回滚登记和批量预检各通过一项定向测试。管理台通过 105 项 Rust 宿主测试、Wasm 严格 Clippy 和发布构建。Wasm 原始大小为 11,624,952 字节，gzip 为 1,240,621 字节，较 `66fa304` 增加 26,139 字节（2.15%）。生产加载时延与吞吐量仍待实测。

候选原生验收通过 3,069 项，忽略 22 项，其中 FRP 55 项独立通过。

合入同期主线 `373bcd8` 后，管理台通过 110 项 Rust 宿主测试、Wasm 严格 Clippy 和发布构建。合并版 Wasm 原始大小为 12,009,195 字节，gzip 为 1,278,731 字节，较 `373bcd8` 增加 25,037 字节（2.00%）。

合并版 macOS arm64 原生验收通过 3,073 项，忽略 22 项，其中工作区主批次通过 3,018 项，FRP 独立通过 55 项。另以独立回环筛选运行 Pebble 用例，9 项均通过。4 项离线 API 导出快照、macOS 与 Linux x86_64 的严格 Clippy 和无默认特性编译、严格 Rustdoc、模块清单、格式及工作流检查均通过。

Chrome 分别通过直连 TCP、Unix 网关和配置 localhost Passkey Origin 的管理入口验证 28、27 和 29 条预期同源响应，零脚本异常，390 像素视口无横向溢出。合并版三场验收结果与候选版逐字节一致。直连使用含特殊字符的用户名重置密码返回 200，旧密码和目标旧会话均返回 401，新密码与管理员会话均返回 200。未认可来源的 Unix 网关重置返回 403，目标旧会话仍返回 200。未配置 Passkey 的入口，两项读取均为 404。配置后，两项读取均为 200，并显示零凭据与密码登录已启用。只读账号无权读取 Passkey。构建语言档和 10 个内置语言标签复用原系统信息请求。

### WP-05 批量监听预检状态

`POST /api/system/changeset/check` 沿用管理员权限及开始、应用、丢弃共用的非阻塞门控。操作在途时返回 `503 batch change in progress`，包括应用已取走队列但尚未执行完的窗口。空队列继续返回 `200 []`。若队列存在待处理动作，当前因缺少监听快照而返回 `503 batch listener preflight unavailable`。处理器只读取队列计数，耗时与条目数无关，无需派发阻塞任务。实际监听采集和试绑仍待接入。

### WP-12 与 WP-85 管理台重置只读账号密码

管理员从只读账号清单明确选择目标并两次输入新密码。界面仅对清单中唯一精确匹配且可用作路径段的用户名发送同源 `PUT /api/account/users/{name}`，保留原始大小写并按 UTF-8 字节编码。路径段不安全的旧账号仍可查看。成功以现有接口的 `{ "ok": true }` 为准，服务端使该只读账号的旧会话失效。结果不明时提示使用目标账号重新登录核对。原会话、来源、强制改密和演示限制仍适用。删除账号界面待接。

### WP-12 与 WP-85 管理台 Passkey 和密码登录状态

管理员点击读取后，系统页并行调用同源 `GET /api/account/passkeys` 和 `GET /api/account/password-login`。当前管理入口已配置 Passkey 时，显示该入口的密码登录状态、已登记数量和最多 10 条名称与登记时间。两路均返回 404 时提示未配置，已配置且为空时显示无凭据。页面展示脱敏元数据。Passkey 注册、登录、删除和密码登录切换的浏览器操作仍待接。

### WP-10 与 WP-17 管理台构建语言档

系统页复用 `GET /api/system/info`（`status:read`）。管理员与只读账号均可查看 `full`、`cjk-en` 或 `zh` 构建语言档。界面按响应顺序最多检查 16 个内置语言标签，按标签格式过滤并去重，支持 `sr-Latn` 等新增标签。编译器信息只显示已识别的 Rust 版本和渠道。旧响应缺少字段、返回未知档位或无可显示标签时，对应位置显示“未记录”。管理台语言切换仍待接。

### WP-15 命令行登记守护设置回滚

`fgate rollback --pending` 读取当前独立守护设置的待确认状态，取得明确确认后在状态锁内核对完整状态字节和候选设置，持久登记下次启动的回滚决定。运行中设置保持原样，启动时由现有恢复流程再次核对候选字节。若普通保存已替换候选，则保留新设置。陈旧代际、批次及无独立守护候选的旧状态拒绝登记。历史版本仍沿用原请求交接路径，待确认变更的即时在线回滚及自动重启仍待接。

### 2026-12-01 管理状态与归档读取一致性

以 `373bcd8` 为基线完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，189 处验收链接均有效。状态为 6 项完成、60 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`373bcd8` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46613684025)

本轮以 `373bcd8` 为基线的 macOS arm64 锁定离线工作区通过 3,073 项，失败 0 项，忽略 22 项。Pebble 独立回环 9 项、核心及可选 API 快照、原生严格 Clippy 和 Rustdoc、无默认特性编译及模块清单均通过。守护设置被替换、DDNS 陈旧元数据更新、备份同长度改写和取消、子目录路径与权限均纳入验收。

以 `373bcd8` 为基线的管理台通过 109 项 Rust 宿主测试、Wasm 严格 Clippy 及锁定离线发布构建。Wasm 原始大小为 12,090,617 字节，gzip 为 1,287,313 字节，较该基线增加 33,619 字节（2.68%）。Chrome 在本地真实服务确认预览只读，显式确认保存后只刷新一次，原链接顺序和未编辑字段保持。模拟并发保存后旧修订返回 412，页面未重试。子目录只按需读取一次，根清单保留。运行参数按需查询一次。

合入同期主线 `7fe3d9f` 后保留 WP-15 重分类，最终为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。212 处工作包验收链接均有效。合流版 55 项回滚、管理 API、DDNS、存储及备份定向测试与 115 项管理台测试均通过。原生与 Wasm 严格 Clippy 及锁定离线发布构建通过。Wasm 原始大小为 12,400,797 字节，gzip 为 1,313,260 字节，较 `7fe3d9f` 增加 34,529 字节（2.70%）。生产加载时延和吞吐量仍待实测。

Chrome 使用合流版真实本地管理监听复验普通链接保存与过期修订、子目录读取和运行参数，结果与原基线一致。

### WP-04 已被替换的守护候选确认状态

已激活的守护候选被普通保存替换后，`GET /api/system/confirm` 仍按原 `applying` 或已过期阶段报告。当前配置原稿与候选字节不同时，应用中的响应省略 `confirmationOrigin`，确认凭据请求返回 409。原稿比对仅用于处于可确认窗口的守护候选。

### WP-07 与 WP-85 已保存语言与待重启状态

系统页的管理员运行参数面板沿用一次显式 `GET /api/system/settings`，增加已保存的服务端语言 `language`、界面语言偏好 `uiLanguage` 和 `restartRequired`。界面区分语言未设置、无法识别以及旧版本未提供重启标志的情况。构建语言档和实际请求语言各有独立含义。

### WP-11 与 WP-45 组网模块离线目录

`fgate api-docs <目录>` 可重复选择 `--module tailscale`、`--module netbird` 和 `--module easytier`。导出使用空的临时库存装配生产的只读实例及状态路由，无需启动进程或连接外部服务。

### WP-29 管理台单条普通链接编辑

管理员读取停用面板普通链接且获得有效的 64 位小写十六进制修订后，可编辑一条链接的名称和地址。界面先在本地预览，明确确认后在原 `PUT` 请求中提交修订和完整清单，只修改所选位置。保存成功后重新读取清单。409、412 或修订失效时提示刷新。旧服务未提供有效修订时，界面可继续读取清单。

### WP-40 与 WP-82 DDNS 任务元数据条件暂存

`PUT /api/ddns/tasks/{key}/metadata` 可选接受 `expected`，包含读取时的 `name` 和 `remark`。在同一次配置读取中比较去除首尾空白的值，失配返回 409。条件满足时继续使用原字节版本比对保存。省略条件的请求沿用原行为。管理台的已保存任务摘要以只读方式显示备注。

### WP-60 与 WP-84 Docker Engine 概要

Docker 页仅在显式读取或刷新时调用 `GET /api/docker/info`，展示 Engine 和 API 版本、容器总数与运行、暂停、停止计数及镜像数。暂时读取失败保留旧快照并标示状态，401、403、404 清除快照。

### WP-67 与 WP-84 挂载根子目录单层清单

管理员仅能从当前已读取的本地根清单选中合法单段基名的目录项，显式发起一次 `GET /api/storage/files/{key}/list?path=…`。请求沿用 `storage:write`、共享读取名额和描述符路径保护。界面核对响应中的目录路径，按安全名称及目录标志本地分页，每页最多 50 条。保持根清单和已读取的单项元数据。子目录列表只展示一层。

### WP-70 本地归档预检快照

Unix 本地归档预检在已打开的文件描述符上按 64 KiB 分块读取，逐块检查取消，以打开时的文件长度约束读取量并沿用 64 MiB 上限。短读或同一描述符的长度、修改时间或状态变更时间发生变化时返回 409。时间比较使用纳秒精度。

### 2026-12-01 审计筛选与按需观测

以 `7fe3d9f` 为基线复核 90 份 Markdown、79 个工作包和 27 个模块。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。

基线远端 CI 的 15 个作业中，13 个通过。工作区测试、离线 API 目录和严格 Rustdoc 步骤通过。固定版 Pebble v2.10.3 夹具下载失败，后续 ACME 回环步骤被跳过。供应链检查步骤另有失败。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46617566835)

候选通过完整的锁定离线 `xtask ci ui`，包括 115 项 Rust 宿主测试、Wasm 严格 Clippy 与 Trunk 发布构建。Wasm 原始大小为 12,334,106 字节，gzip 为 1,308,035 字节，较 `7fe3d9f` 增加 29,304 字节（2.29%）。默认特性离线 API 导出 5 项与最小特性的未编译模块拒绝 1 项通过。格式、模块清单和工作流语法检查通过。生产加载时延与吞吐量仍待实测。

候选本地工作区通过 3,019 项，忽略 21 项，FRP 与合并验收一起记录。候选 Chrome 在直连 TCP 与 Unix 管理入口各验证 31 条预期同源响应，零脚本异常，390 像素视口无横向溢出。实际站点的 3 个被动请求样本中，4xx 和 5xx 各 1 个。真实性能接口返回 24 小时范围、300 秒步长及进程 RSS；另用 49 个合成桶验证 24、24、1 三页。两种入口各只为网络唤醒全局状态发出一次 GET，未发送 UDP 包。审计用实际保留记录验证 UTC 同日范围、逆序本地拒绝及刷新复用已应用条件。

合入同期主线 `cc6656d` 后，完整 `xtask ci ui` 通过，包括 120 项 Rust 宿主测试、Wasm 严格 Clippy 与离线 Trunk 发布构建。合并版 Wasm 原始大小为 12,726,308 字节，gzip 为 1,342,897 字节，较 `cc6656d` 增加 29,637 字节（2.26%）。Linux x86_64 严格 Clippy、最小特性编译及 6 项默认特性离线 API 导出测试通过。

合并版原生验收通过 3,076 项，失败 0 项，忽略 22 项，其中字节一致的 FRP 测试产物独立通过 55 项。Pebble 本机独立回环 9 项和最小特性离线 API 目录拒绝未编译模块 1 项通过。macOS 与 Linux x86_64 严格 Clippy、Linux 最小特性、严格 Rustdoc、格式、工作流和模块清单检查均通过。

Chrome 使用合并版在直连 TCP 和 Unix 管理入口复验上述行为，各验证 31 条预期同源响应，零脚本异常，390 像素视口无横向溢出。合并版与候选版的验收 JSON 逐字节一致，四个验收产物的 SHA 校验通过。

### WP-08 与 WP-85 审计 UTC 日期筛选

审计页继续使用仅限管理员会话的 `GET /api/audit?limit=50`。应用筛选时，起始和结束日期可分别留空。已选日期分别以 `00:00:00Z` 和 `23:59:59.999999999Z` 作为包含边界。同一天覆盖整个 UTC 自然日。无效日期和逆序范围在浏览器内拒绝，刷新复用上次已应用的条件。类别与日期由服务端筛选保留日志，关键字匹配和每页 15 项的分页仅使用已载入记录。

### WP-11 网络诊断与网络唤醒离线目录

`fgate api-docs <目录>` 可重复选择 `--module nettools` 与 `--module wol`。使用隔离临时配置和真实管理注册流程。网络诊断填入回环 UDP 解析器，仅生成管理路由元数据，网络唤醒使用空设备清单。默认核心目录和未编译模块报错的行为继续适用。导出无需访问部署配置、执行 DNS 查询或发送唤醒包。

### WP-28 与 WP-83 Web 站点统计

管理台在选中的启用监听器下，为启用且键有效的站点提供按需统计。使用现有 `GET /api/webservice/stats`，按 `listener`、`site` 和 `range` 查询，支持 1、6 和 24 小时。界面核对返回的监听器、站点和时间窗，最多处理 256 项后端记录，仅显示请求数、4xx 与 5xx 数、已发送响应字节、P95 响应头延迟及健康后端汇总。运行观测缺失或统计未生效时显示不可用，连接明细、拓扑和访客统计仍待接。

### WP-69 与 WP-83 主机性能 24 小时历史

选择最近 24 小时后，通过现有 `GET /api/perf/overview?range=24h` 读取最多 288 个五分钟平均采样点。浏览器以新到旧每页显示 24 个点，分页沿用完整时间窗的图表量尺。窗口、指标及刷新切换回第一页，翻页和指标切换复用当前响应。主机 CPU、一分钟负载及进程 RSS 分别区分缺测和实际零值。

### WP-72 与 WP-84 网络唤醒全局状态

管理员与只读账号可在网络唤醒页显式读取 `GET /api/wol/settings`。界面从现有响应只取模块启用、仅手动唤醒和出站限制三个标志，分别渲染为状态文字。该读取不启动探测、唤醒或设置保存。设备及单项就绪状态仍由各自的按需操作读取。

### WP-91 管理台 Wasm 严格 Clippy

CI 的 Management UI 作业安装 Clippy 组件，并通过 `xtask ci ui` 在独立 UI 工作区运行格式检查、锁定离线宿主测试、`wasm32-unknown-unknown` 的锁定离线 `--all-targets` Clippy（`-D warnings`）和离线发布构建。测试及 Clippy 共享隔离的 UI Cargo 构建目录。

### 2026-12-01 管理操作与下载完整性

完整复核 90 份 Markdown、79 个工作包和 27 个模块，主线同步至 `e717568` 后核对新增的 11 条索引状态说明。基线主计划的 224 处验收链接均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`e717568` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。管理台作业包含新接入的锁定离线 Wasm Clippy。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46623502608)

本轮 macOS arm64 锁定离线工作区通过 3,078 项，失败 0 项，忽略 22 项。7 项离线 API 目录、管理监听 HTTP 回环、归档同长度改写与截短回归和独立 Pebble 回环 9 项均通过。原生严格 Clippy、Rustdoc、无默认特性编译、格式、工作流及模块清单检查通过。管理台通过 124 项 Rust 宿主测试、Wasm 全目标严格 Clippy 和锁定离线发布构建。主计划与本地索引逐项一致，236 处验收链接均有效。

Chrome 通过真实本地管理监听确认，普通链接预览未发出写请求，确认后追加第 4 项并只刷新一次。DDNS 只提交新备注及原名称、原备注预期值，保存后旧编辑入口撤下。挂载文件通过浏览器附件接收，内容与磁盘样例逐字节一致，点击下载前无下载请求。

本轮发布 Wasm 原始大小为 13,054,681 字节，gzip 为 1,377,044 字节，较 `e717568` 增加 34,147 字节（2.54%）。容器状态和 API 目录筛选复用已加载响应。备份下载每流仅在尾部追加一次同描述符元数据比对。生产加载时延和吞吐量仍待实测。

### WP-05 单 HTTP 管理监听预检边界

单 HTTP 监听预检收到非空的 `httpsListen` 或非字符串值时，在申请阻塞名额前返回固定 400。此类请求不试绑或回显地址。缺少 HTTPS 字段或字段只含空白时，继续按原规则判断 HTTP 候选。

### WP-11 文件浏览与通知离线目录

`fgate api-docs <目录>` 可重复选择 `--module filebrowser` 和 `--module notify`。导出用隔离的空配置及生产管理注册生成目录，不启动托管进程、通知投递或安装。

### WP-11 与 WP-85 API 目录方法及权限筛选

管理台从已加载的 OpenAPI 操作中提取 HTTP 方法和已声明权限要求。两种精确筛选与原模块及关键词条件同时应用，无需另发请求。刷新保留关键词和新目录仍支持的选项，清除缺失项并返回第一页。

### WP-29 停用面板追加普通链接

管理员读取停用面板并取得有效修订后，可在少于 500 条的普通链接清单末尾追加一条，空清单也可追加。界面先预览名称和地址，确认后通过原 `PUT` 提交更新后的清单和修订。成功后重新读取清单，修订冲突时提示刷新。

### WP-40 与 WP-82 DDNS 任务备注暂存界面

管理员可在精确键的已保存任务摘要中核对原备注和新备注，确认后调用已有 `PUT /api/ddns/tasks/{key}/metadata`。请求仅更新 `remark`，使用摘要中的 `expected.name` 和 `expected.remark` 核对原值。备注可清空。409 提示任务已变化并要求重新读取同键摘要。成功后提示下次启动生效，刷新由用户发起。

### WP-60 与 WP-84 Docker 容器状态筛选

管理台从已有容器快照按全部、运行中、已停止及异常筛选，与文本条件同时应用。异常包括重启中、已死亡、不健康或非零退出，因此运行中的容器也可能属于异常。切换状态回到第一页，刷新保留筛选，筛选与翻页均在本地完成。

### WP-67 与 WP-84 挂载根文件同源下载

管理员从当前根清单取得一项普通文件的匹配元数据后，可显式通过浏览器同源调用 `GET /api/storage/files/{key}/download?path=…`。点击时重新核对挂载键、当前条目和文件名。后端在请求时以受保护的描述符打开文件，沿用原权限、附件和范围读取契约。界面无需预读文件内容或将下载经 Wasm 缓冲。

### WP-70 本地备份下载完成校验

非空本地归档下载在发送最后一个字节前，通过同一文件描述符复核长度、修改时间和变更时间。短读或并发修改会使流出错，无法完成声明的 `Content-Length`。已打开的文件后来被正常移除且长度与修改时间一致时，允许变更时间随移除变化，继续使用原描述符下载。

### 2026-12-01 管理预检与能力目录

以 `e717568` 为基线复核 90 份 Markdown、79 个工作包和 27 个模块。主表与本地索引逐项一致，基线的 224 处状态引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。

基线远端 CI 的 15 个作业中 14 个通过。工作区、离线 API、严格 Rustdoc、Pebble v2.10.3 下载与 ACME 回环均通过，管理台的锁定离线 Wasm 严格 Clippy 门禁通过。唯一失败为供应链作业。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46623502608)

候选默认特性下的离线 API 目录 7 项、最小特性下拒绝未编译模块 1 项通过。局部格式、工作流语法和模块清单检查通过。

候选通过完整的 `xtask ci ui`，包括 125 项 Rust 宿主测试、Wasm 严格 Clippy 和离线发布构建。原始 Wasm 为 13,063,199 字节，gzip 为 1,367,463 字节，较 `e717568` 增加 24,566 字节（1.83%）。管理 API 的系统用例 14 项通过。生产加载时延与吞吐量仍待实测。

候选 Chrome 在直连 TCP 和 Unix 管理入口分别验证 25 和 24 条预期同源响应，零脚本异常，390 像素视口无横向溢出，四个验收产物的 SHA 校验通过。DDNS 能力目录对管理员和只读账号均只请求一次，各返回 36 项，界面隐藏提供商 URL 与凭据。直连的访问策略预检仅发送 `lanOnly` 和 `forceHTTPS`，返回强制 HTTPS 风险，配置保持原样。未认可来源的 Unix 网关预检返回 403。取消删除编码用户名时未发请求，直连确认删除返回 200，目标旧会话返回 401，管理员会话返回 200。未认可来源的 Unix 网关删除返回 403，目标旧会话仍返回 200。两个令牌中只有一个显示真实最近使用时间，本地筛选未再次请求，界面隐藏地址、提示片段和令牌 ID。

候选原生验收通过 3,077 项，忽略 22 项，其中 FRP 独立通过 55 项。Pebble 本机独立回环 9 项、严格 Rustdoc、macOS 与 Linux x86_64 的严格 Clippy 及 Linux 最小特性编译通过。

合入同期主线 `9a76618` 后，完整管理台门禁通过，包括 129 项 Rust 宿主测试、Wasm 严格 Clippy 与离线 Trunk 发布构建。合并版 Wasm 原始大小为 13,390,069 字节，gzip 为 1,401,110 字节，较 `9a76618` 增加 24,066 字节（1.75%）。默认特性离线 API 导出 8 项通过。另用合并版 CLI 一次选择 File Browser、通知和备份，三组路由及其读取权限均出现在目录中。格式、模块清单及工作流检查通过，Linux x86_64 严格 Clippy 和最小特性编译通过。

合并版原生验收通过 3,079 项，失败 0 项，忽略 22 项，其中使用同字节测试产物的 FRP 独立执行通过 55 项。macOS 严格 Clippy、严格 Rustdoc 和最小特性拒绝导出未编译模块用例通过。

合并版 Chrome 在直连 TCP 和 Unix 管理入口分别复验 25 和 24 条预期同源响应。账号删除、访问策略预检、令牌筛选和 DDNS 能力目录均与候选行为一致，零脚本异常，390 像素视口无横向溢出。候选与合并版的验收 JSON 逐字节一致，四个验收产物的 SHA 校验通过。合并版 Pebble 本机独立回环 9 项通过。

### WP-05 管理访问策略候选预检

管理员可单独或组合预检 IPv4 回环候选端口、仅内网访问和强制 HTTPS。只提交已选择的候选字段，复用 `POST /api/system/access-path/check` 以及原会话、来源和单槽限制。没有输入端口时省略 `listen`，不触发监听试绑。HTTPS 风险预览省略 `httpsListen`，当前生产检查没有 TLS 可达性证据。结果按端口可用性、内网来源风险和 HTTPS 风险分别提示。检查不保存设置或改变正在运行的访问策略。L4/Web 实际跳链、批量监听采集和生产动作登记仍待接。

### WP-11 备份与通知生产路由离线目录

`fgate api-docs <目录>` 支持可重复选择 `--module backup` 与 `--module notify`。离线导出在临时配置中复用真实管理注册，保留权限及请求响应信息。备份需同时编译备份与存储特性，单选备份只导出备份路由。Unix 上原管理员下载、上传预检权限及上传上限仍由原注册声明。默认核心目录和缺特性报错保持一致。离线导出无需读取部署配置、创建备份、启动调度或投递通知。

合入同期主线后，可一次选择 `backup`、`filebrowser` 与 `notify`，通知路由沿用同一条生产注册路径。

### WP-12 与 WP-85 管理台删除只读账号

管理员在当前清单选择目标后显式确认。界面仅对唯一精确匹配且可安全编码的用户名走同源 `DELETE /api/account/users/{name}`，保留用户名原始大小写。确认后的删除仍由原会话、来源、强制改密与演示门禁管理。服务端删除账号并使该账号的既有会话失效。界面仅在返回合法只读清单且目标已不存在时更新为成功。结果不明时提示刷新清单。无法安全用于路径的旧用户名仍可查看。

### WP-13 与 WP-85 API 令牌最近使用时间

管理员令牌清单复用 `GET /api/tokens` 的 `lastUsedAt`。界面显示格式可识别的时间，区分未记录与时间不可用。最近使用状态筛选与原名称及权限搜索结合，在浏览器内完成。缺失时间可匹配未记录，异常时间只在全部结果显示。界面只投影允许公开的元数据，包含最近使用 IP、提示片段或令牌材料的响应扩展字段不会进入展示。

### WP-41 与 WP-82 DNS 提供商能力目录

DDNS 页面显式读取现有 `GET /api/ddns/providers`，从固定 36 个提供商名称中展示编译可用性，以及可用项支持的 ACME DNS-01、远端记录删除、解析线路和记录备注。界面只展示识别到的提供商与固定能力标签，提供商真实凭据及远端请求验收仍待完成。读取无需发起 DNS 查询或验证提供商账户。

### WP-91 Pebble 固定夹具下载重试

先前 `7fe3d9f` 的下载步骤实际收到 HTTP 618，`curl` 退出 22，ACME 回环被跳过。之后 `cc6656d` 和 `e717568` 使用相同的 v2.10.3 夹具通过下载和回环。下载新增对所有错误的有界重试，最多重试 3 次，保留单次最多 60 秒及 120 秒重试启动预算。HTTPS、固定 SHA-256 和失败退出继续沿用。[失败日志](https://github.com/houseme/ferrumgate/actions/runs/46617566835/job/142538532149)

本地回环 TLS 使用实际工作流下载片段验证三种情形。HTTP 618 后下一次返回 200，成功校验并提取夹具。持续 618 共尝试 4 次后退出。返回内容的 SHA-256 不匹配时首次校验即拒绝。后两种情形均未生成可执行夹具或写入作业环境变量。

### 2026-12-01 运行时间与读取快照边界

以 `9a76618` 为基线完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，236 处验收引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`9a76618` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46627639956)

本轮以 `9a76618` 为基线的 macOS arm64 锁定离线工作区通过 3,081 项，失败 0 项，忽略 22 项。回环测试使用将来的墙钟启动时间，验证状态、诊断与 Prometheus 仍返回单调运行时间，同时原样保留启动时间戳。动态端口预检、当前配置原地改写和原子替换、子项路径与权限均有回归。

以 `9a76618` 为基线的管理台通过 129 项 Rust 宿主测试、全目标 Wasm 严格 Clippy 及锁定离线发布构建。Wasm 原始大小为 13,201,356 字节，gzip 为 1,391,092 字节，较该基线增加 14,048 字节（1.02%）。Chrome 通过真实本地管理监听确认，移除单条链接只有一次写入和一次回读，其他链接保持原顺序及内容。DDNS 改名只提交新名称和原值约束，保留备注与 DNS 记录。子项元数据只在点击后读取一次，返回字节数与文件相符，根与子目录清单保持可见。

合入同期主线 `95220d4` 后，59 项原生定向测试、9 项 Pebble 回环及 134 项管理台测试通过。原生与 Wasm 全目标严格 Clippy、严格 Rustdoc、无默认特性编译、模块清单、格式、工作流及锁定离线发布构建通过。Chrome 在合流版复验三条流程，结果与原基线一致。79 个工作包的细化索引逐项同步，258 处验收链接均有效。合流版 Wasm 原始大小 13,537,976 字节，gzip 为 1,415,536 字节，较 `95220d4` 增加 14,426 字节（1.03%）。生产加载时延和吞吐量仍待实测。

### WP-05 单候选预检动态端口

回环 HTTP 单候选预检收到动态端口 `:0` 时，返回 `adminListen` 与 `listenUnavailable` 及固定原因，省略实际绑定。动态端口仍可保存并用于正式启动。

### WP-09 与 WP-85 固定来源日志级别筛选

管理员可对选定来源最近一次读取的最多 25 条记录按级别进行精确筛选。界面显示匹配数和本次读取数，区分空快照与筛选无匹配，并按新到旧只展示时间及固定级别。筛选在浏览器完成。同一来源重新读取时保留级别，换来源或刷新来源表时重置。

### WP-17 统一进程运行时间起点

生产启动时同时捕获墙钟与单调时钟起点。`GET /api/status`、诊断预览和 ZIP、Prometheus `ferrumgate_uptime_seconds` 使用同一单调起点计算经过时间。`startedAt` 继续以 RFC3339 表示墙钟启动时间。读取复用现有接口和采集路径。

### WP-29 停用面板移除单条普通链接

管理员读取停用面板并取得有效修订后，可发起移除一条普通链接的预览，再明确确认。保存使用原 `PUT` 并带上读取时的修订，只移除所选位置，其余链接保留原顺序。最后一条也可移除，形成空清单。成功后重新读取，修订冲突时提示刷新。

### WP-40 与 WP-82 DDNS 任务名称暂存界面

管理员在已保存任务摘要中核对原名称和新名称后，可确认调用现有任务元数据 `PUT`。请求只提交 `name` 和双字段 `expected`，与备注编辑共享原名称和原备注校验。名称去除首尾空白后为 1 至 128 字符，控制字符无效。成功或失败后需要手动获取新的快照，旧清单在改名成功后清除并保留原筛选和页码。

### WP-60 与 WP-84 Docker 镜像层历史的清单校验

镜像层历史仅可从最新成功的镜像清单按需读取，点击时复核当前行的完整规范 SHA-256 标识。刷新中或暂时读取失败时保留的快照暂停层历史操作。关闭、筛选或刷新后丢弃旧结果。仍对应当前选择的 401 或 403 清除选择和镜像快照，404 保留该镜像的错误状态。

### WP-67 与 WP-84 挂载子目录单项元数据

管理员可对当前已列出的单层子目录条目显式发起一次 `GET /api/storage/files/{key}/stat?path=…`。选中项须与父子两段相对路径精确匹配，路径最长 4,096 字节。读取沿用逐段描述符保护及不跟随符号链接的规则。界面核对响应中的基名、相对路径和类型后，只展示类型与普通文件逻辑字节数。

### WP-70 本地预检当前配置快照

比较归档与当前私有配置时，读取每 8 KiB 检查取消。生成分类结果前，通过同一描述符复核长度、纳秒精度的修改时间与变更时间及单硬链接。当前配置被原地改写或原子替换时返回既有 409，界面提示当前配置可能已变化。

### 2026-12-01 管理读写契约与文件服务目录

以 `d4eb5d9` 为基线完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，258 处验收引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`d4eb5d9` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46631550412)

本轮 macOS arm64 锁定离线工作区首轮通过 3,082 项，忽略 22 项。确认头用例补齐同源头、合成备份用例清理自有归档后，两项均回环重跑通过，合计 3,084 项通过。9 项离线 API 目录、9 项独立 Pebble 回环、原生与 Wasm 全目标严格 Clippy、严格 Rustdoc、无默认特性编译、模块、格式及工作流检查通过。

管理台通过 138 项 Rust 宿主测试和锁定离线发布构建。Chrome 通过真实本地管理监听确认，筛选后移动链接只交换原保存顺序的两项，确认后发出一次 PUT 和一次回读。已保存记录的 `A` 类型选择排除 `AAAA`，复用已加载的响应。子文件在元数据核对后可显式下载，浏览器附件与磁盘样例逐字节一致。

本轮 Wasm 原始大小为 13,815,917 字节，gzip 为 1,440,338 字节，较 `d4eb5d9` 增加 24,802 字节（1.75%）。目录操作详情、记录类型及 Docker 网络筛选复用已有响应。子文件附件通过浏览器处理。生产加载时延和吞吐量仍待实测。271 处工作包验收引用均有效。

### WP-04 与 WP-07 设置确认头校验顺序

设置 `PUT` 完成既有同源、身份和请求体检查后，在申请共享写入名额前验证 `X-Gately-Confirm`。重复或非法确认头返回既有固定 400，即使写槽已占用。合法确认头继续沿用写槽繁忙时的 503、直接回环会话权限和设置原稿校验。

### WP-11 文件服务离线目录

`fgate api-docs <目录>` 可重复选择 `--module webdav`、`--module ftp` 和 `--module smb`。各模块使用临时停用配置和生产管理路由注册。选择 WebDAV 同时登记共享文件账号路由。导出无需启用监听或运行托管程序。

### WP-11 与 WP-85 API 响应简要类型

管理台展开操作时按状态码和媒体类型展示响应的简要类型。仅解析顶层 `type`、`format` 和一层数组 `items.type`，展示字段接受最多 32 字节的 ASCII 字母、数字及 `-_.`。复合类型显示为无简要类型，界面也区分缺少媒体类型的响应。读取复用已加载的 OpenAPI，省略属性、示例及引用展开。

### WP-29 停用面板移动相邻普通链接

管理员可使用已读取的普通链接修订，显式预览和确认将选中链接向前或向后移动一位。位置以完整保存清单为准，筛选后的邻项不参与计算。提交保留链接原名称和 URL，只交换相邻位置。成功后重新读取，修订冲突时提示刷新。

### WP-40 与 WP-82 DDNS 已保存记录类型筛选

管理台在已读取的脱敏 DNS 记录中用完整类型筛选，`A` 不匹配 `AAAA` 或 `CAA`。先筛选再分页，保留保存顺序。切换类型回第一页，手动刷新保留筛选并收拢页码，切换任务重置。筛选复用原响应，无需新增请求。

### WP-60 与 WP-84 Docker 网络精确筛选

管理台可按完整驱动名称及内部网络标志筛选已有快照，并与关键词组合。驱动去除首尾空白后按 ASCII 不区分大小写比较，内部标志可选全部、是或否。切换条件回第一页，每页最多 50 条。刷新保留条件，筛选与分页无需再次读取。

### WP-67 与 WP-84 挂载子文件同源下载

管理员仅可下载当前子目录页中已成功按精确路径读取元数据的普通文件。点击时再次核对根清单和子目录清单快照及合法双段相对路径，从管理前缀解析同源附件地址。浏览器直接发起既有下载请求，后端在请求时按描述符约束打开。下载继续使用原权限和流量限额。

### WP-70 合成加密归档预检回归

Rust CLI 回环用固定的公开合成 `GATELYBK1` 样例覆盖加密归档预检。样例一次性由独立 ZIP 与 OpenSSL 工具链生成，测试执行无需这些工具。用例检查安全分类、`no-store`、源归档与活动配置字节保留，以及修改认证标签后的固定 400。真实上游产品生成的归档互操作仍待验收。

### 2026-12-01 管理签发与交付预检

以 `d4eb5d9` 为基线复核 90 份 Markdown、79 个工作包和 27 个模块。主表与本地索引逐项一致，基线 258 处状态引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。

基线远端 CI 的 15 个作业中 14 个通过。工作区测试、离线 API、严格 Rustdoc、Pebble v2.10.3 下载与 ACME 回环、管理台严格 Wasm 门禁及构建矩阵均通过。供应链日志仅报告 `RUSTSEC-2023-0071`，依赖限制、许可和来源检查通过。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46631550412) · [供应链日志](https://github.com/houseme/ferrumgate/actions/runs/46631550412/job/142587101621)

候选管理 API 系统用例 16 项、默认离线 API 导出 9 项、最小特性拒绝未编译模块 1 项及守护设置 CLI 摘要 1 项通过。候选管理台通过 137 项 Rust 宿主测试、Wasm 严格 Clippy 与 Trunk 发布构建。Wasm 原始大小为 13,716,409 字节，gzip 为 1,437,550 字节，较 `d4eb5d9` 增加 22,014 字节（1.56%）。生产加载时延及吞吐量仍待实测。

候选 Chrome 在直连 TCP 和 Unix 网关分别验证 21 和 13 条预期同源响应，零脚本异常，390 像素视口无横向溢出。取消未触发签发，直连分别验证手动关闭和离开页面后清除明文。实际签发的 `cron:read` Bearer 读取 Cron 返回 200，修改任务元数据及读取其他权限域均返回 403。只读会话不能签发。未认可来源的 Unix 网关签发返回 403，令牌文件保持原样。四个验收产物的 SHA 校验通过，验收记录未保留令牌明文。

合入同期主线 `61bcd5a` 后，141 项 Rust 管理台宿主测试、Wasm 严格 Clippy、离线 Trunk 发布构建及 10 项默认特性离线 API 目录测试通过。Wasm 原始大小 13,994,348 字节，gzip 为 1,461,475 字节，较 `61bcd5a` 增加 21,137 字节（1.47%）。Linux x86_64 严格 Clippy、最小特性编译、格式、模块清单和工作流检查通过。

合并版首次原生运行有 1 项失败。两项演示规则单测修改进程全局开关，使同期新增的设置 HTTP 单测意外收到演示模式的 403。两项规则测试改用既有 `blocked_with(true, …)` 显式传入演示状态，继续使用原有生产逻辑与真实进程演示用例。修正后并行重跑 `fg-admin --lib`，93 项通过。重新编译的 `fgate` 与归档验收二进制逐字节一致，Linux 全目标严格 Clippy 和最小特性编译复查通过。

修复后完整原生并行验收通过 3,089 项，失败 0 项，忽略 22 项，包含独立执行通过的 FRP 55 项。macOS 工作区全目标严格 Clippy、严格 Rustdoc 及最小特性离线目录拒绝未编译模块的回归通过。

使用合并版构建的 darwin-arm64 归档包含 11 项。解包后的二进制及全部管理台资源和打包输入逐字节一致，解包后的 `fgate check` 也通过 `/fgate` 网关前缀的离线资源校验。

从合并归档解出的 `fgate` 与 `admin-ui/` 实际启动后，Chrome 在直连 TCP 和 Unix 网关分别复验 21 和 13 条预期同源响应，零脚本异常，390 像素视口无横向溢出。合并验收 JSON 与候选逐字节一致，解包二进制及六项 SHA 校验通过。使用解包后的 CLI 同时导出 FTP、SMB、WebDAV、WAF 和 Web 终端，核对共享文件账号路径及生成的权限。合并版独立 Pebble 回环 9 项通过。

### WP-05 管理设置候选类型预检

`POST /api/system/access-path/check` 针对 `/api/system/settings` 增加前置类型检查。候选 `body` 可省略或为对象，显式 `null` 保持原来按无候选处理。给出 `lanOnly` 或 `forceHTTPS` 时需要布尔值。非对象及类型无效的策略值返回固定 400，校验早于阻塞名额与试绑，也不返回原始输入。既有管理员与来源门禁及 HTTP 候选语义继续适用。

### WP-11 WAF 与 Web 终端离线目录

`fgate api-docs <目录>` 可重复选择 `--module waf` 和 `--module webterminal`。临时空库存复用生产管理注册。WAF 导出实例、状态及 CRS 元数据三个只读入口。Web 终端导出连接、凭据元数据、设置和状态四个只读入口。默认核心导出和未编译模块报错继续适用。导出无需读取部署配置、加载规则引擎、运行终端会话或访问网络。

### WP-13 与 WP-85 管理台签发限时只读令牌

管理员从现有权限目录选一个明确允许读取的域，核对名称、该域的 `:read` 权限和到期时间后确认签发。界面按权限目录响应的 `Date` 计算 24 小时上限，缺少可用时钟信息时不显示签发入口。创建响应须匹配选定的名称、权限及到期时间，并由实际的 `createdAt` 和 `expiresAt` 复核有效期。令牌明文只在当前签发界面显示一次，最多设置 60 秒展示计时，关闭或离开时清除。轮换和其他令牌管理写入界面仍待接。

### WP-15 只读列出守护设置候选

`fgate rollback --list` 在现有历史版本清单后追加当前独立守护设置的阶段与下次启动回滚登记状态。仅报告与当前设置原稿匹配的候选，区分等待重启、等待确认和确认超时。读取复用同一份状态文件描述符，在比对当前设置时使用现有配置锁。命令无需取得或创建确认事务锁，也不写状态、配置或重启请求。无匹配候选时沿用原历史清单输出。

### WP-92 本地 Unix 归档可选打包管理台

`xtask package tar --admin-ui-dir <目录>` 可在 Unix 主机为 Unix tar 目标封装已发布的管理台资源。选定资源以固定路径暂存到 `admin-ui/`，按预期成员与每项 16 MiB、整体 64 MiB 上限检查，最终沿用同卷原子发布。省略该参数时保留原归档布局。归档资源供解包后显式指定管理目录。GitHub 正式发布工作流、容器镜像及平台安装包的管理资源接线仍待完成。

归档暂存通过锚定在管理台根目录及资产子目录上的描述符读取，以 `NOFOLLOW` 和 `NONBLOCK` 打开条目并核对设备、inode、文件类型及元数据快照。候选归档定向测试 4 项通过，含 FIFO 拒绝。实际 darwin-arm64 归档解包后，Wasm 与构建产物逐字节一致，使用解包后的 `fgate check --dir <配置目录> --admin-ui-dir <解包目录>/admin-ui --gateway-prefix /fgate` 离线校验资源通过。

### 2026-12-01 离线目录覆盖与本地清单筛选

完整复核 90 份 Markdown、79 个工作包和 27 个模块，主线同步至 `8ce0d03` 后核对 9 条本地索引差异。基线主计划 280 处验收引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`61bcd5a` 的工作区测试曾因演示模式测试共享进程状态而收到 403，设置确认头回归期望 400。`8ce0d03` 将演示策略测试隔离。该版工作区随后在 WebDAV TLS 夹具的监听端口已被占用时失败，尚未进入 SNI 验证。两次 CI 的离线 API 目录、Rustdoc 和 Pebble 回环均因工作区作业失败而跳过。管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体通过。两次供应链作业均仅报告 `RUSTSEC-2023-0071`。[61bcd5a CI](https://github.com/houseme/ferrumgate/actions/runs/46650054466) · [8ce0d03 CI](https://github.com/houseme/ferrumgate/actions/runs/46654196577)

本轮 macOS arm64 锁定离线工作区首轮通过 3,091 项，忽略 22 项。备份回环的超限稀疏归档在断言后清理，修正该夹具对保留候选计数的影响，重跑通过，合计 3,092 项通过。WebDAV 回环 TLS/SNI 证书轮转和端口占用分类用例均通过。独立 Pebble 回环 9 项、原生严格 Clippy、严格 Rustdoc、无默认特性编译、格式、模块清单和工作流检查通过。

本轮离线 API 目录的 11 项测试通过，实际 CLI 单次选择 24 个可选模块时，各模块均产生对应路由。管理台通过 143 项 Rust 宿主测试、Wasm 全目标严格 Clippy 和锁定离线发布构建。Chrome 在真实本地管理监听中确认，Unicode 主机在预览阶段提示使用 Punycode，Punycode 主机的原 Unicode 路径可正常保存。已保存 DNS 记录按包含末尾点的完整主机名查找只复用一次读取，目录筛选后隐藏条目的附件入口随之撤下，无额外目录或附件请求。

本轮 Wasm 原始大小为 14,133,520 字节，gzip 为 1,474,671 字节，较 `8ce0d03` 的构建记录增加 13,196 字节（0.90%）。生产加载时延与吞吐量仍待实测。主计划与本地索引逐项一致，293 处验收引用均有效。

### WP-63 与 WP-91 WebDAV TLS 夹具端口重选

WebDAV TLS 回环夹具仅在启动确认遇到监听端口 `AddrInUse` 时清理当前进程并重选端口，最多尝试 3 次。其他启动错误及服务就绪后的 SNI 和证书轮转失败直接报错。

### WP-11 全部可选模块离线目录

`fgate api-docs <目录>` 新增 `--module protoroute`、`--module stun`、`--module guard` 和 `--module knock`，以空的临时配置登记实际生产管理路由。完整可选入口覆盖 24 个模块，选择仍受构建特性及平台支持约束。默认只导出核心目录。离线装配无需启动运行任务或连接外部服务。

### WP-11 与 WP-85 API 目录令牌支持筛选

管理台按 OpenAPI 的 `x-token-allowed` 精确区分允许、禁止和未声明，选项来自已加载目录。令牌支持条件与方法、权限、模块及关键词同时应用，筛选在浏览器完成。手动刷新保留仍然有效的条件。

### WP-29 普通链接预览主机格式

普通链接预览拒绝主机部分含原始非 ASCII 字符的地址，并提示使用 Punycode 主机。Unicode 路径及路径大小写按输入保留，链接修订和保存契约继续适用。

### WP-40 与 WP-82 DDNS 已保存记录查找

已保存记录可按键、主域、子域及完整主机名查找。键、主域和子域使用 ASCII 不区分大小写的子串匹配，完整主机名可带末尾点。查找与原精确类型筛选取交集，保留保存顺序后每页显示最多 50 条。更改条件回到第一页，手动刷新保留条件并收拢页码，切换任务重置。查找复用现有脱敏结果。

### WP-60 与 WP-84 Docker 卷驱动筛选

管理台可在加载后的卷清单中按完整驱动名称筛选，并与原关键词条件组合。驱动去除边缘空白后使用 ASCII 不区分大小写的比较，`local` 不匹配 `local-fast`。改动条件回到第一页，刷新保留筛选。筛选复用已有快照。

### WP-67 与 WP-84 挂载目录基名筛选

根清单与已经读取的一层子目录各自支持基名筛选。仅匹配可展示的名称，按已加载顺序在本地每页显示 50 条。改动条件回到第一页，重新读取相应清单时重置。清单操作继续使用原始行身份，下载入口还要求对应的根项与子项位于筛选后的当前页。

### WP-70 本地预检容量响应

本地归档预检优先执行自身 64 MiB 上限。原归档大小、ZIP 条目数、单个展开文件及展开总量超限统一返回固定 413，响应省略文件名。普通格式或解密错误继续返回 400。原归档下载与摘要核验沿用 129 MiB 上限。

### 2026-12-01 管理快照连续性与离线导出

以 `5c65340` 为基线完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，293 处验收引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`5c65340` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46670304940)

本轮 macOS arm64 锁定离线工作区首轮通过 3,093 项，忽略 22 项。FRP 假上游安装夹具首轮失败，同一测试产物经字节一致校验后在隔离路径串行复跑 7 项均通过，工作区合计 3,094 项通过。独立 Pebble 回环 9 项、无默认特性的全量目录用例、原生严格 Clippy、严格 Rustdoc、格式、模块清单和工作流检查通过。

本轮离线目录 12 项测试通过。一次 `--all-modules` 和显式列出 24 个模块的 OpenAPI JSON、Markdown 逐字节一致。管理台通过 148 项 Rust 宿主测试、Wasm 全目标严格 Clippy 和锁定离线发布构建。Chrome 在真实本地管理服务先读取 API 目录和归档清单，分别注入一次 503 和一次 403。503 保留已读取的内容并撤下相应操作，403 清除旧快照。两个入口各发送一次初次读取和两次显式刷新。

本轮 Wasm 原始大小为 14,249,212 字节，gzip 为 1,485,920 字节，较 `5c65340` 增加 11,249 字节（0.76%）。类型和标签筛选复用已加载数据，快照保护沿用既有刷新请求。生产加载时延和吞吐量仍待实测。306 处工作包验收引用均有效。

### WP-04 独立守护候选确认门槛

活动守护设置的状态和凭据读取复用独立守护候选的结构校验。混有额外归档的守护记录保持已有 `applying` 状态，界面不会获得确认原点，凭据入口也不会返回确认凭据。原有非守护多归档记录继续按各自的规则处理。这些检查使用已读取的数据。

### WP-11 一次选择所有可用离线模块

`fgate api-docs <目录> --all-modules` 一次选择当前构建已启用且平台支持的可选模块，并沿用临时配置及实际管理路由注册。该选项与可重复传入的 `--module` 互斥。未传入这两类参数时只导出核心目录。

### WP-11 与 WP-85 API 目录刷新快照

管理台刷新 OpenAPI 时继续显示上次成功快照。连接错误、429 或 5xx 后保留列表、当前页和筛选，明确标注内容来自上次读取。401、403、404 或无效响应等其他失败清除目录和选项。成功后保留新文档支持的筛选并回到第一页。原始 OpenAPI 下载仅在最新读取成功时提供。

### WP-29 面板外观保存失效处理

停用面板外观保存收到 400 时，保留编辑内容供修正。认证、权限、404、409、网络错误或无法核实的回执会撤销旧编辑状态，界面要求重新读取后再操作。

### WP-40 与 WP-82 DDNS 当前记录类型筛选

活动任务的 DNS 记录可使用原文本查找和独立的精确类型条件。筛选保留原排序，每页最多 50 条。切换条件回到第一页，刷新保留条件并收拢页码，切换任务重置。筛选只使用当前已读取的清单。

### WP-60 与 WP-84 Docker 镜像标签筛选

镜像清单依据已有 `dangling` 状态提供全部、带标签和悬空选项，并与关键词组合。筛选在浏览器完成，每页最多 50 行。改动条件回到第一页并收起层历史，刷新保留筛选。

### WP-67 与 WP-84 挂载目录条目类型筛选

本地挂载根清单与已读取的一级子目录分别提供全部、目录和非目录选项，与各自的基名筛选同时应用。改变条件回到第一页，保留原顺序和分页。条目元数据、目录读取和下载操作继续核对筛选后当前页的条目，子文件下载还核对父目录页。筛选复用已加载数据。

### WP-70 与 WP-85 本地归档清单刷新快照

本地备份归档清单刷新保留有效页码，新结果缩小时收拢。刷新中，以及连接错误、408、409、429 或 5xx 后，界面保留并标注上次成功的元数据，同时停用旧项的恢复预检、核验和下载。401、403、404 或无效响应等其他错误清除快照。

### 2026-12-01 目录发现与发布归档

以 `8ce0d03` 为基线复核 90 份 Markdown、79 个工作包和 27 个模块。主表与本地索引逐项一致，280 处基线引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。

基线远端 CI 有 13 个作业通过、2 个失败。锁定离线管理台测试、Wasm 严格 Clippy 和发布构建通过。原生测试步骤中 WebDAV 的真实 SNI 用例因回环端口被占用而失败，之后的离线 API、严格 Rustdoc、Pebble 下载和 ACME 回环步骤未执行。供应链日志仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46654196577) · [原生测试](https://github.com/houseme/ferrumgate/actions/runs/46654196577/job/142666126412) · [供应链日志](https://github.com/houseme/ferrumgate/actions/runs/46654196577/job/142666126543)

候选默认特性离线 API 目录 11 项、最小特性模块发现 1 项、配置历史 9 项、包含 4,097 个归档版本的 CLI 用例 1 项及 WebDAV 用例 4 项通过，工作流语法检查通过。使用实际发布工作流的两组打包循环在本地模拟制品交接，六个 Unix 归档各包含 11 项，Windows 归档包含原有 3 项。macOS 归档解包后的实际 `fgate` 通过管理资源校验，其余目标使用结构夹具。发布工作流尚未通过标签或手动触发运行。

条件轮换的 `fg-auth` 并发与资格用例 2 项、`fg-admin` 令牌用例 3 项及核心 API 快照通过。管理台通过 143 项 Rust 宿主测试、Wasm 严格 Clippy 与 Trunk 发布构建。Wasm 原始大小为 14,136,505 字节，gzip 为 1,475,847 字节，较 `8ce0d03` 增加 14,372 字节（0.98%）。生产加载时延和吞吐量仍待实测。

候选 Chrome 在直连 TCP 和 Unix 网关分别验证 18 和 12 条预期同源响应，零脚本异常，390 像素视口无横向溢出。直连确认轮换只发送一次带强 `If-Match` 的 POST，返回 200，并保留原有效期、权限和令牌标识。旧令牌返回 401，新令牌读取本域返回 200，写入和读取其他域均返回 403。另用旧修订再次请求得到 412，新令牌仍可读取。未认可来源的 Unix 网关轮换返回 403，旧令牌仍可读取。只读账号无轮换权限。总览在 RSS 缺少样本时显示相应状态。

第一次合入同期主线 `5c65340` 后，145 项 Rust 管理台宿主测试、Wasm 严格 Clippy、Trunk 发布构建及 12 项默认特性离线 CLI 测试通过。实际合并版 `--list-modules` 返回 24 项可用模块，随后单次选择全部 24 个 `--module` 导出并逐一核对生产路由前缀。Wasm 原始大小为 14,276,049 字节，gzip 为 1,487,641 字节，较 `5c65340` 增加 12,970 字节（0.88%）。Linux 严格 Clippy、最小特性编译、格式、工作流和模块清单检查通过。

第一次合并版执行发布工作流的两组实际打包循环，在本地交接管理台资源。六个 Unix 归档各包含 11 项，Windows 归档仍为 3 项。解包后的真实 macOS 二进制和全部管理资源与源文件逐字节一致，`fgate check --gateway-prefix /fgate` 的管理资源校验通过。使用解包后的 `fgate` 和 `admin-ui/` 启动，Chrome 在直连 TCP 和 Unix 网关分别复验 18 和 12 条预期同源响应，零脚本异常。有效期保持、陈旧修订 412 及其余候选流程均通过，验收 JSON 与候选逐字节一致。

合并版原生全量测试中，DNSPod 子进程超过 4 分钟尚未进入测试体，进程采样定位于 macOS 动态加载器的 `_dyld_start`。结束这一个进程后，其余工作区测试继续。将同一测试二进制逐字节复制到新路径后独立启动，DNSPod 回环测试 8 项均通过。FRP 隔离回归 55 项和独立 Pebble 回环 9 项通过。

第一次合并版原生共 3,096 项通过，测试断言失败 0 项，忽略 22 项，统计包含补跑的 DNSPod 8 项和独立 FRP 55 项。原工作区命令因手动结束阻塞的 DNSPod 子进程退出 101，其他工作区测试目标均正常完成。macOS 与 Linux 严格 Clippy、严格 Rustdoc 和最小特性构建的模块可用性列表回归通过。

第二次合入同期主线 `609e2a4` 后，离线 API CLI 13 项、回滚 CLI 12 项、WebDAV 4 项通过。管理台通过 150 项 Rust 宿主测试、Wasm 严格 Clippy 与 Trunk 发布构建。Wasm 原始大小 14,391,719 字节，gzip 为 1,498,474 字节，较 `609e2a4` 增加 12,554 字节（0.84%）。按发布工作流打包步骤在本地再次验证管理资源交接，生成六个 Unix 归档和一个 Windows 归档，解包后的实际 macOS 二进制通过管理资源校验。

第二次合并的受影响原生用例共通过 99 项。除上述 29 项外，配置库 65 项、认证库 2 项和管理 API 3 项通过，最小特性另有 1 项通过。macOS 与 Linux 的全目标严格 Clippy 和严格 Rustdoc 通过。实际 `--list-modules` 返回全部 24 项可用模块，使用 `--all-modules` 一次导出并逐一核对生产路由前缀。

以第二次合并的解包产物启动后，Chrome 在直连 TCP 和 Unix 网关分别复验 18 和 12 条预期同源响应，零脚本异常。验收 JSON 与第一次合并版逐字节一致。

### WP-11 离线 API 可选模块发现

`fgate api-docs --list-modules` 按模块 ID 顺序以 JSON 输出 `id` 和 `available`。合并后与 `--module` 共用全部 24 个可选模块的清单。可用性沿用正常导出的编译特性、依赖和平台判定。发现模式无需输出目录，与目录参数、`--module` 和 `--all-modules` 互斥，只使用构建信息，无需读取部署配置、注册运行实例或写出目录文件。

### WP-13 与 WP-85 条件轮换限时只读令牌

管理员从当前清单选择非遗留、已启用且尚余不超过 24 小时的单域只读令牌，核对目标、权限和原到期时间后确认。界面通过既有 `POST /api/tokens/{id}/regenerate` 发送带双引号的 `If-Match` 强修订。服务端在令牌写锁内重新校验资格与当前修订，格式无效返回固定 400，候选已改变或不符合条件返回 412，拒绝时不改写令牌。未提供前置条件的现有客户端沿用原 API 行为。

轮换保留令牌标识、创建时间、权限和到期时间，替换旧密钥并重置使用记录。界面须核对返回元数据和新修订后才临时展示明文，计时取剩余有效期与 60 秒中的较小值，关闭、刷新或离开时清除。该入口沿用管理员会话与来源门禁。

### WP-15 回滚 CLI 单遍选取最新版本

历史选择改为每个配置单遍遍历合格版本，仅保留最大版本号，避免为 `rollback --list` 与 `--last` 为每个配置收集和排序全部历史版本。单个配置所需额外空间不随其历史条目数增长。继续使用原文件资格和元数据检查、配置名顺序及同时间选择规则。指定版本和守护候选摘要路径沿用既有行为。

### WP-17 管理总览进程常驻内存

管理员和只读账号的总览复用既有 `GET /api/status` 的 `procRssBytes`。正数以一位小数显示 MiB，缺字段、空值和零值显示暂无采样。界面无需为 RSS 新增请求、轮询或额外服务端采集。

### WP-63 与 WP-91 WebDAV SNI 用例监听冲突重试

合并后沿用同期已提交的同一套 [WebDAV TLS 夹具端口重选](#wp-63-与-wp-91-webdav-tls-夹具端口重选)。只有目标地址与 `AddrInUse` 同时确认时才重试，首次启动之外最多重试 2 次。

### WP-92 发布工作流复用 Unix 归档管理资源

标记发布和手动发布的工作流由独立 Linux 作业构建一次管理台，校验固定工具并执行锁定离线的管理台门禁。两个归档作业通过同一制品 ID 获取管理台资源，下载时校验制品完整性。Linux、FreeBSD 和 macOS 的 tar 调用 `--admin-ui-dir`，Windows 归档沿用不携带管理资源的布局。真实 GitHub 发布运行、容器镜像管理资源接线及完整平台安装验收仍待完成。

### 2026-12-01 并发修订与本地清单读取

以 `609e2a4` 为基线完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，306 处验收引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`609e2a4` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46674818045)

本轮以 `609e2a4` 为基线的 macOS arm64 锁定离线工作区通过 3,096 项，失败 0 项，忽略 22 项。独立 Pebble 回环 9 项、原生严格 Clippy、严格 Rustdoc、无默认特性编译与模块清单检查通过。

以 `609e2a4` 为基线的管理台通过 153 项 Rust 宿主测试、Wasm 全目标严格 Clippy 和锁定离线发布构建。Wasm 原始大小为 14,513,009 字节，gzip 为 1,508,495 字节，较该基线增加 22,575 字节（1.52%）。面板回环、管理设置回环和目录目标冲突时保留旧产物的 CLI 用例均通过。

合入同期主线 `bb9765c` 后，89 项原生定向测试及 155 项管理台测试通过，原生与 Wasm 全目标严格 Clippy、格式、工作流及锁定离线发布构建通过。Chrome 通过真实本地管理监听验证同一外观字段的并发保存后，旧表单只提交一次，收到 412 即撤下，磁盘保留并发保存值。对同源日志刷新注入 503 后保留旧样本及级别，403 后清除来源清单和样本。初次读取与两次显式刷新各发一次请求。

合流版 Wasm 原始大小 14,655,161 字节，gzip 为 1,521,820 字节，较 `bb9765c` 增加 23,346 字节（1.56%）。离线目录仅增加发布前的目标类型检查，清单功能复用既有请求和快照。生产加载时延与吞吐量仍待实测。79 个工作包的索引逐项同步，328 处验收引用均有效。

### WP-07 管理监听端点冲突校验

设置保存使用生产绑定解析比较启用的 HTTP 和 HTTPS 管理端点。短地址 `:端口` 按实际 IPv4 回环解释，与显式回环端点相同。同端点或同族同端口的通配绑定冲突时拒绝。不同的非通配回环地址、地址族或端口不会因本项校验被拒绝。校验无需试绑。

### WP-11 离线目录发布目标预检

离线导出在发布 `openapi.json` 或 `API.md` 前先检查两条目标路径的类型。既有目录等不兼容类型导致导出提前失败，避免替换另一份旧产物。通过检查后，两个产物分别发布，各自沿用原子替换。

### WP-29 停用面板外观分字段修订

停用面板的外观 `GET` 可返回 `X-FerrumGate-Panel-Appearance-Revision`，包含以句点分隔的五段 64 字符小写十六进制修订，分别对应标题、副标题、描述、桌面列数和移动列数。原 JSON 响应继续适用。外观 `PUT` 可选接收 `revision`，只校验此次提交字段对应的原值。格式非法或显式 `null` 返回 400，修订失配返回 412，面板已启用返回 409。

管理台需要有效修订才允许编辑，确认后发送发生变化的字段并携带修订。旧客户端可省略修订。409 或 412 会撤下旧编辑并要求重新读取，成功后重新读取外观。

### WP-40 与 WP-82 DDNS 已保存记录刷新

同一任务刷新已保存记录时，读取期间隐藏旧表。连接失败、429 或 502 至 504 后恢复并标注上次成功的脱敏快照，沿用筛选和页码。首次失败时只显示错误。权限、资源或配置错误及无效响应清除快照，切换任务也清除旧记录。成功刷新替换记录，并按匹配项数量收拢页码。

### WP-60 与 WP-84 Docker 镜像标签展开

镜像行继续显示前三个标签。最新成功清单中的镜像可在浏览器展开其余已加载标签，每页最多 50 条，一次展开一行并与层历史互斥。更改筛选或刷新清单会关闭展开。展示与翻页复用原快照。

### WP-67 与 WP-84 挂载目录名称排序

本地挂载根清单和已读取的一层子目录可各自选择原始顺序、名称升序或降序。比较使用可展示基名且忽略大小写，比较相等时保留原序，无法展示的名称排在末尾。更换排序回到第一页，重读恢复原序。筛选、分页及条目操作沿用已加载数据的原始索引，操作仍须匹配排序后的当前页。

### WP-70 与 WP-85 本地归档加密状态筛选

本地归档清单按已有加密标志筛选全部、已加密或未加密项目。筛选保持原顺序，分页只统计匹配项。切换筛选回到第一页并清除当前预检或核验。刷新保留筛选及有效页码，旧快照可继续筛选，归档操作仅在最新读取成功后提供。

### WP-09 与 WP-85 日志来源刷新快照

同一已观测来源重新读取时，或连接失败、429 和 5xx 后，保留并标记上次成功的最多 25 条记录及级别筛选。成功后替换，切换来源或刷新来源清单时清除旧记录。401 或 403 同时清除样本、选中来源及来源清单。404 或无效响应清除样本。查询仍由管理员手动发起。

### 2026-12-01 运行规则与诊断能力

以 `bb9765c` 为基线复核 90 份 Markdown、79 个工作包和 27 个模块。主表与本地索引逐项一致，315 处基线引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。

基线远端 CI 的 15 个作业中 14 个通过。工作区测试、离线 API、严格 Rustdoc、固定 Pebble v2.10.3 下载及 ACME 回环、锁定离线管理台测试与 Wasm 严格门禁、构建矩阵均通过。供应链日志仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。标签触发的真实发布仍待验收。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46678550779) · [供应链日志](https://github.com/houseme/ferrumgate/actions/runs/46678550779/job/142753150054)

候选变更集用例 2 项、管理系统回环 16 项和离线 API 目录 13 项通过。管理台通过 152 项 Rust 宿主测试、Wasm 严格 Clippy 与 Trunk 发布构建。Wasm 原始大小为 14,464,818 字节，gzip 为 1,506,862 字节，较 `bb9765c` 增加 8,388 字节（0.56%）。生产加载时延和吞吐量仍待实测。

候选 Chrome 的六场验收均通过，390 像素视口无横向溢出，零脚本异常。启用网络诊断时，管理员和只读账号在两种入口初次展示均未请求能力，点击读取和刷新分别发送一次 GET。页面展示样例的 3 个并发任务、17 个保留任务、99 行输出及 8 秒超时，省略解析器地址，验收未收到 UDP 请求。停用或未配置时无需加载控件或发起读取。性能的 60 秒和 24 小时窗口各实际请求一次，切换指标复用原响应。macOS 实测展示缺测，独立合成的 37.25% 样本按 0 至 100% 量尺显示。管理员在原设置 GET 中读取变更生效规则，只读账号界面隐藏该区。

候选打包套件 19 项通过。新的回归通过真实 `xtask package build` 调用，以测试夹具替代 Cargo，验证 Linux 和 Windows 目标在空输出目录下按平台文件名生成二进制，以及 `--dry-run` 不产生输出。

合入同期主线 `a650be8` 后，190 项受影响原生用例通过，含离线 CLI 14 项、Web 监听 21 项、管理库 94 项、系统回环 16 项、设置 12 项、网关管理 14 项与打包 19 项。管理台通过 157 项 Rust 宿主测试、Wasm 严格 Clippy 和 Trunk 发布构建。Wasm 原始大小为 14,728,662 字节，gzip 为 1,531,878 字节，较 `a650be8` 增加 10,058 字节（0.66%）。格式、工作流、模块清单、Linux 与 macOS 的严格 Clippy 和最小特性编译、严格 Rustdoc 均通过。

实际合并版 macOS tar 解包后的二进制及全部管理台资源与打包输入逐字节一致，解包后的 `fgate check` 使用网关前缀通过管理资源校验。

从解包后的二进制和资源启动，Chrome 复验六场均通过，零前端错误，四个验收产物的 SHA 校验通过。逐项功能断言与候选一致。未配置网络诊断的 Unix 场景，合并版记录 14 条 API 响应，候选版为 15 条，两次均没有网络诊断请求。

### WP-05 访问策略预检复用同步风险判断

`POST /api/system/access-path/check` 仅在候选为 `PUT /api/system/settings`，且 `body` 省略、为 `null` 或对象仅含 `lanOnly`、`forceHTTPS` 已知策略字段时，在当前请求处理器同步计算风险。这类候选无需取得监听预检的阻塞名额，不读跳链登记，也不执行套接字试绑。包含监听字段或其他字段的候选继续经过原有阻塞路径。类型、会话、来源和风险口径保持原规则。同步预检不会保存设置或验证 TLS 可达性。

### WP-07 与 WP-85 已配置参数的变更生效规则

系统页的管理员运行参数面板复用按需 `GET /api/system/settings` 响应，在九项已展示参数旁显示服务端 `effects` 声明的变更生效规则。界面区分即时、需要确认、需要重启、仅启动时读取，以及旧响应未提供和未知规则。该数据描述字段变更策略，当前进程实际采用的值仍需从对应运行状态核对。

### WP-69 与 WP-83 主机内存使用率历史

性能页从已有的 `GET /api/perf/overview` 响应读取 `hostMem` 百分比时序，沿用 60 秒、1 小时、24 小时窗口和已有分页，图表量尺固定为 0 至 100%。有效的零值与缺失、无效或超范围读数分别展示。切换指标无需再次请求。

### WP-71 与 WP-85 网络诊断能力

仅当已有 `GET /api/status` 将 `nettools` 标为启用时，系统页显示按需能力面板。管理员和只读账号点击后使用既有 `GET /api/nettools/settings`，展示已识别的 DNS（UDP）能力、解析器是否已配置、并发任务上限、保留任务上限、每任务输出行上限和查询超时。界面省略解析器地址，读取无需发出 DNS 查询或创建诊断任务。

### WP-92 发布二进制交接路径

`xtask package build --out <目录>` 为每个目标显式构造 `<目录>/<target>/fgate`，Windows 使用 `fgate.exe`。即使目标子目录尚未创建，复制阶段也使用与后续发布归档一致的路径。原先把未创建的目标目录当成文件会导致发布归档阶段找不到二进制。真实标签触发与跨平台编译仍待验收。

### 2026-12-02 目录核对与管理清单连续性

以 `a650be8` 为基线完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，328 处验收引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`a650be8` 的真实确认回环测试在夹具写入待确认状态时遇到 `pending-state transaction busy`，工作区作业失败，后续离线 API 目录、Rustdoc 和 Pebble 回环跳过。管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46681153367)

以 `a650be8` 为基线的隔离工作树在 macOS arm64 上通过 3,101 项锁定离线工作区测试，失败 0 项，忽略 22 项。真实确认回环通过，生产连接和代际断言保持原样。独立 Pebble 回环 9 项、原生严格 Clippy、严格 Rustdoc、无默认特性编译及模块清单检查通过。

以 `a650be8` 为基线的隔离工作树通过 15 项离线 API 目录测试，覆盖同长度的内容差异与缺失产物。管理台通过 161 项 Rust 宿主测试、全目标 Wasm 严格 Clippy 和锁定离线发布构建。Wasm 原始大小为 14,830,755 字节，gzip 为 1,539,274 字节，较该基线增加 17,454 字节（1.15%）。Chrome 在真实本地管理监听初次读取后注入 503 和 403，两种清单均在 503 时保留原数据、403 时清除，挂载旧条目按钮保持隐藏。每个入口均只发初次读取和两次显式刷新。

合入同期主线 `80c9d00` 后，89 项原生定向测试及 163 项管理台测试通过。原生与 Wasm 全目标严格 Clippy、格式、工作流和锁定离线发布构建通过。实际 CLI 导出全部可用模块后通过 `--all-modules --check` 核对。Chrome 使用合流版复验两个快照的 503 与 403 路径，结果一致。79 项工作包索引逐项同步，350 处验收引用均有效。

合流版 Wasm 原始大小为 14,903,926 字节，gzip 为 1,549,057 字节，较 `80c9d00` 增加 17,179 字节（1.12%）。排序、查找和请求范围展示复用已加载数据，旧快照保护沿用原刷新次数。生产加载时延和吞吐量仍待实测。

### WP-04 与 WP-91 确认回环夹具锁重试

真实确认回环夹具去掉冗余的待确认状态改写。测试中仍需登记候选或改写期限时，仅在非阻塞事务锁返回明确的 `WouldBlock` 时重试，最多尝试 20 次，每次间隔 25 毫秒，累计等待最多 475 毫秒。其他错误直接返回，原 HTTP 连接、来源、时限和权限判断继续受原用例覆盖。

### WP-11 离线目录只读核对

`fgate api-docs <目录> --check` 使用导出的同一渲染器，以字节核对现有 `openapi.json` 与 `API.md`。目标缺失、类型不符或内容不同均失败。模块选择沿用导出参数，`--check` 与 `--list-modules` 互斥。Unix 以 `NOFOLLOW` 和 `NONBLOCK` 打开目标并核对常规文件类型。检查只读取现有产物。

### WP-11 与 WP-85 API 请求声明范围

API 目录展开操作后，可在路径和查询参数、请求正文及顶层字段显示规范已声明的数值开闭区间、字符串长度和数组项数。排除边界兼容 OpenAPI 3.0 布尔形式和直接数值形式。界面省略默认值、样例和正则。展示使用现有目录响应。

### WP-29 停用面板外观原值预览

确认保存前，外观预览分别展示每个发生变化的字段原值及规范化后的候选值。清空有明确提示，多行描述保留换行。仍在同一外观修订时才能确认保存。

### WP-40 与 WP-82 DDNS 活动记录刷新

活动记录复用已保存记录的快照规则。手动刷新期间隐藏旧表，同一任务遇到连接失败、429 或 502 至 504 时恢复并标记上次成功结果。权限、资源或配置错误及无效响应清除快照，切换任务或清单中不再有该键时也不继续显示旧记录。刷新沿用原筛选和页码，成功后按新结果收拢。

### WP-60 与 WP-84 Docker 镜像本地排序

镜像清单默认使用原顺序，也可按大小或关联容器数量降序。未知负值排末，相等时保留原顺序。排序与筛选组合后每页最多 50 条。更改排序回到第一页并收起标签及层历史，刷新保留排序，操作只使用已加载的清单。

### WP-67 与 WP-84 挂载根清单刷新快照

同一挂载读取根清单时保留原基名、类型及排序条件和页码。刷新期间，或连接错误、408、429、500、502 至 504 后，可继续查看上次成功的清单并看到旧数据提示。旧快照暂停元数据、子目录与下载操作，清除先前已读的条目详情。权限、资源及无效响应清除快照。成功读取替换快照及收拢页码，切换挂载不沿用旧数据。

### WP-70 与 WP-85 本地归档名称查找

备份归档清单可在已加载项目中按显示基名进行不区分大小写的片段查找，与加密状态条件同时应用。筛选保持原顺序再分页。更改搜索回到第一页并关闭旧预检和核验，刷新保留搜索并收拢页码。旧快照可查找，归档操作仍要求最新读取成功。

### 2026-12-02 工作包复核与功能交付

以 `80c9d00` 的生产装配为基线，核对 79 份工作包、管理入口、默认与可选编译路径及对应测试。5 项通过工作包验收，6 项有本地运行或回环验收，7 项有组件与本地验收，61 项部分实现。剩余功能及依赖继续以[主方案状态表](GATELY_PARITY_PLAN_ZH.md#17-进度跟踪表)为准。

| 依赖顺序 | 可并行推进的下一批工作 |
|---|---|
| P0 配置与管理 | WP-04 将写前登记接到具备恢复路径的配置写入，再推进 WP-05 的批量动作与确认。WP-10 补管理和访客译文，WP-12 的浏览器 Passkey 流程可独立推进。 |
| P1 数据面 | WP-20/21 的多监听与 WP-31 的证书装配可独立推进。WP-32 的目录签发仍需衔接生产监听、证书索引和 WP-41 DNS。先完善 WP-34/35/36 的监听和配置交接，再验 WP-37 Linux 防火墙。 |
| P2 网络自动化 | WP-44/45/46 在 WP-43 的进程生命周期基础上分别接线。WP-42 的内置转发和实机 NAT 验收与上述监督工作并行。 |
| P3 生产防护 | WP-50 的持久化先支撑共享查表，WP-51 仍依赖 WP-37 的 Linux 接线。WP-52 的生产事件及日志接入和 WP-55 的站点 WAF 执行可独立推进。 |
| P4/P5 运维与界面 | WP-62 的出站解析、WP-68 的渠道配置写入和 WP-71 的诊断能力可独立推进。WP-82、WP-84 和 WP-85 随已交付接口接入写操作，WP-83 的连接和访客图表依赖 WP-28 的生产数据。 |
| P6 发布 | WP-92 的真机发行物、WP-91 的浏览器门禁和 WP-95 的 Windows SCM 可并行。先验收 WP-93 的签名产物，再接 WP-94 的可信更新。 |

### WP-10 通知渠道测试本地化

测试通知标题和正文已补齐九种译文。渠道显式语言优先，其次使用构建档位支持的服务端语言，最后回退简体中文。匹配不到投递目标时跳过语言解析。每种语言目录首次访问时只解压和建表一次，后续查询共享目录。其他管理及界面文案仍按 WP-10 逐步接入。

### WP-22 主动断开站点

目录站点使用 `siteType: "close"` 时，HTTP/1.1 在发送响应前关闭连接，HTTP/2 重置当前流。站点统计和访问日志记录 444。固定文本及上游返回的 444 仍沿用普通 HTTP 响应语义。普通站点复用已有路由快照、协商和连接池，断开路径无需访问上游。WP-26 的拒绝策略和 HTTP/3 另有接线与验收。

### WP-31 停用上传证书批量删除

`POST /api/ssl/certs-delete` 要求 `ssl:write`，请求为 `{"keys":["…"]}`，最多 500 个互不重复的证书键。每条必须为已停用、无部署目标的上传证书，并且规范化后的键无冲突。接口在现有阻塞名额下整批校验，通过后按原始配置的比较交换条件暂存一次。冲突或任何不符合条件的条目阻止整批保存。测试使用真实管理接口核对权限、历史版本和活动 TLS 选证。

### WP-40 与 WP-42 DDNS 使用 STUN 映射

同时启用 DDNS 和 STUN 时，DDNS 可按规则键或无歧义的唯一名称引用 `{STUN_<规则>_IP}`、`{STUN_<规则>_PORT}`、`{STUN_<规则>_ADDR}`。映射变化先发布快照再发事件。相同映射不重复发布。规则键优先于名称，出站限制生效时清除可用映射。回环用例使用两个不同 UDP 映射和模拟 DNS 提供商。真实 NAT 和 DNS 提供商仍待联调。

### WP-50 封禁状态持久化

在 `guard.json` 中设置 `settings.enable` 和 `settings.persistBans` 为 `true` 可启用本地封禁状态持久化。默认使用内存表。状态文件为 `guard/bans.json`，Unix 权限为 `0600`。文件上限 32 MiB，封禁和违规记录各最多 32,768 条。首笔变更默认合并 2 秒再落盘，延迟保存失败后重试，停止接收事件后在排空期刷盘。文件通过同目录临时文件和原子重命名发布。启动恢复未过期的条目，已有违规历史满额时仍可登记新封禁。当前生产来源为管理登录失败事件，数据面执行和防火墙待接。

### WP-60 Docker 镜像元数据

`GET /api/docker/images/{id}` 接受完整 SHA-256 摘要，要求 `docker:read`，按既有 Unix socket 的四个并发读名额与三秒期限调用 Engine。响应上限 256 KiB，只保留身份、平台、创建时间和大小。先根据完整摘要核对 Engine 返回的身份，再返回元数据。离线 OpenAPI 与 Unix socket 夹具覆盖此路由，真实 Engine 联调待验。

### WP-81 管理列表页容量

端口转发和协议分流列表使用共享分页控制，可分别保存 20、50、100 或 200 行，默认 50 行。更改页容量或刷新后保留有效页码，越界时收拢。搜索回到第一页。翻页复用现有清单快照，仅渲染当前切片。Chrome 实测涵盖 125 条转发规则和 64 条协议分流规则。刷新后两页各自保留所选页容量，翻页、调整容量和搜索均未新增列表请求。

### WP-90 与 WP-91 核心构建依赖隔离

构建矩阵的 `minimal` 与 `no-default` 变体读取锁定的全目标普通依赖与构建依赖图。出现功能清单中的可选模块 crate 时门禁失败。另修正一个确认回环测试的夹具竞争，只在确认状态事务锁暂忙时有界重试，生产确认逻辑沿用原契约。

### WP-92 与 WP-95 部署默认启动

镜像入口执行 `fgate run` 并使用镜像内 `FERRUMGATE_CONFIG_DIR`。OpenWrt 默认和 UCI 端口覆盖使用 `fgate run --config-dir`。紧凑的 `:端口` 形式改为明确的 IPv4 回环地址。显式 TOML 覆盖保留旧入口。打包测试核对生成的启动命令，Docker 镜像发布、OpenWrt 实机安装及对应管理台制品仍待验证。

### 本轮本地验证与性能边界

整合 `4983f8a` 后使用 Rust stable 1.100.1，在 arm64 macOS 上执行锁定离线工作区测试，3,118 项通过、22 项按现有条件忽略。独立管理台宿主测试 165 项通过，工作区与 Wasm 严格 Clippy、格式及工作流检查通过。竞态复现后，将三个 IP 列表用例的缓存目录按测试实例隔离。同期主线已包含相同的确认夹具修复，一并纳入交付基线。独立编译确认最小构建、仅 DDNS 和仅 STUN 三条路径。Docker 和 OpenWrt 启动参数通过真实 `fgate` 回环验证，镜像构建、OpenWrt 真机安装和真实 Docker Engine 另行验收。主线基线供应链仍报告已知的 `RUSTSEC-2023-0071`。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46684645783)

性能对照使用相同工具链和默认特性的 `dev` 构建，对比 `80c9d00` 和整合前候选。普通 HTTP/1.1 代理转发同机固定后端，16 条长连接，每轮预热 2 秒、采样 6 秒。Rust 客户端逐请求检查 200 状态和 20 字节正文，四轮均无错误。A1/B1/B2/A2 依次为 32,563、30,865、30,324、25,708 请求每秒。两次基线相差约 21%，因此这组数据不足以判断候选的吞吐或尾延迟变化。浏览器验收已确认翻页、修改页容量和搜索复用已有清单，未发出新增列表请求。

### 2026-12-02 诊断任务与启动状态

以 `56c03df` 为基线复核 90 份 Markdown、79 个工作包和 27 个模块。主表与本地索引一致，362 处基线引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。

基线远端 CI 的 15 个作业中 14 个通过。通过项包括完整工作区测试、离线 API、严格 Rustdoc、Pebble 下载与 ACME 回环、锁定离线管理台测试和严格 Wasm 门禁、可选特性隔离及最小构建依赖检查。供应链日志仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。发布工作流尚无当前版本的标签或手动运行记录。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46689964873) · [供应链日志](https://github.com/houseme/ferrumgate/actions/runs/46689964873/job/142794516469)

本轮受影响的原生验收通过 140 项。默认构建通过 121 项，包括离线 API 目录 15 项、网络诊断 1 项、性能 1 项、完整语言档 19 项及通知 85 项。仅简中档另通过 19 项，通知文档用例忽略 1 项。国际化目录的 4 个键通过校验。macOS 全目标严格 Clippy、最小特性编译、严格 Rustdoc、格式、工作流与模块清单检查均通过。

管理台通过 169 项 Rust 宿主测试、Wasm 严格 Clippy 与 Trunk 发布构建。使用同一工具链从 `git archive` 导出的 `56c03df` 精确源码重建，基线 Wasm 原始大小为 14,998,409 字节，gzip 为 1,556,460 字节。本轮原始大小为 15,132,181 字节，gzip 为 1,567,138 字节，增加 10,678 字节（0.69%）。生产加载时延和吞吐量仍待实测。

Chrome 六场均通过，直连 TCP 与 Unix 网关的三种场景各验证 26、19 和 15 条同源响应。浏览器所用 `fgate` 与最终默认特性原生测试构建的二进制逐字节一致，四项验收产物的 SHA 校验通过。Wasm 使用 gzip 协商，390 像素视口无横向溢出，零前端异常。总览的 UTC 启动时间与原状态响应一致。两种入口的真实进程 CPU 历史分别对 60 秒和 24 小时窗口各发一次 GET，切换指标复用现有响应。另用 128.25% 的合成样本验证多核量尺。

网络诊断使用真实回环完成的任务，夹具只在准备阶段发出一次本地 UDP 包。显式读任务摘要和刷新各发一次 GET，读取期间未发出 UDP 查询，页面未展示主机名、IP、任务标识或输出。空任务和停用场景符合各自状态。

### WP-17 管理总览进程启动时间

两类管理会话的总览复用既有 `GET /api/status`。经过时间使用原单调计算结果，进程启动时刻单独读取墙钟 `startedAt`。界面用 UTC 表示时刻并保留语义时间标记，缺少值或时间格式无效时显示未记录。新增显示无需请求或启用轮询。

### WP-69 与 WP-83 FerrumGate 进程 CPU 历史

性能页从既有 `GET /api/perf/overview` 读取真实采样的 FerrumGate `procCpu` 百分比。macOS 与 Linux 可提供该采样，沿用 60 秒、1 小时和 24 小时窗口以及现有分页。量尺在同一窗口跨页固定，至少 100%，并覆盖多核进程超过 100% 的样本。界面区分真实零值、缺测和无效值，切换指标复用当前响应。

### WP-71 与 WP-85 网络诊断任务摘要

状态已报告网络诊断启用后，两类管理会话可从系统页显式读取既有 `GET /api/nettools/tasks`。界面使用固定大小的计数模型汇总最近任务，不保留逐项清单。一次响应接受最多 216 项，统计总数、DNS 任务及运行中、完成、失败、取消和未知状态。不展示任务标识、查询名、解析器地址、日志、结果正文或错误详情。读取无需发出 DNS 查询、写入任务或自动轮询。

### WP-10 与 WP-68 默认备份完成通知本地化

生产备份完成事件沿用默认模板及既有渠道语言选择。事件包含非空 `filename` 与 `target` 参数时，标题和正文两条文案均提供九种非源语言译文，并依已编译语言档位回退到简体中文。参数值按事件原样渲染。自定义模板、覆盖过的消息文本、缺少参数的事件及其他通知继续使用既有渲染行为。

### WP-92 发布 Linux 作业预装目标标准库

Linux 发布作业安装稳定 Rust 及其五个归档构建目标的标准库，覆盖 Linux musl 的 x86_64、aarch64、armv7，Windows GNU 与 FreeBSD 的 x86_64。工作流列表已与实际 `xtask package targets` 输出逐项核对，并通过工作流语法检查。Zig 版本仍待固定，真实交叉链接和标签发布待验收。

### 2026-12-02 平台回退与运行接线

以 `56c03df` 复核 90 份 Markdown、79 个工作包、27 个模块和 131 条展开后的依赖。5 项完成、6 项有本地运行或回环验收、7 项有组件和本地验收、61 项部分实现。剩余顺序沿用[主方案](GATELY_PARITY_PLAN_ZH.md#171-推荐执行顺序)。通用写前登记、批量生效、多监听、目录 ACME 与发布签名仍是跨包前置。

### WP-04 与 WP-85 回退已生效守护设置

Unix 目录模式的直连同源管理员可在确认窗口内回退已生效但未确认的独立守护设置。管理台显示候选版本和重启提示，再发送带 `If-Match` 的 `POST /api/system/confirm/rollback`。已生效候选使用 `active-` 版本前缀。服务端在事务锁内核对实际生效阶段、精确版本以及当前文件内容，持久登记成功后返回 `restartScheduled`，沿用原有排空与同 PID 重启。启动前恢复原配置。原有待重启候选仍可在线撤销，`fgate rollback --pending` 仍只登记下次启动回退。

### WP-13 与 WP-85 API 令牌撤销

管理员在令牌清单按名称和稳定 ID 核对后，可通过原有 `DELETE /api/tokens/{id}` 撤销此 ID 的当前凭据。确认界面说明同 ID 轮换的影响。取消时不发出写请求。成功后移除列表项，响应不明确时清除当前快照并要求重新读取。Chrome 回环验收覆盖同 ID 并发轮换、撤销后凭据立即失效、其他令牌继续可用，以及只读会话与 Bearer 撤销被拒。

### WP-17 按需时钟偏差估算

可在管理进程启动环境设置 `FERRUMGATE_CLOCK_URL`，例如 `https://time.example.org/clock`。服务只在管理员触发系统自检时向该固定地址发送一次 HEAD。接受受信 TLS 及显式 IP 回环 HTTP，URL 省略凭据、查询和片段。采样限 3 秒和一个并发名额，使用请求往返时间中点估算偏差。拒绝缓存 `Age`、无效或重复 `Date`、非成功响应及采样期间的本机时钟跳变。未设置、受限出站、演示模式及采样失败均保留未采样状态。运行时开启 `restrictOutbound` 后，新自检立即停止发出采样请求。

### WP-21 目录监听最低 TLS 版本

目录 HTTPS 监听使用 `minTls` 选择最低版本。空值和历史 `1.0`、`1.1`、`1.2` 配置统一使用 TLS 1.2 及以上，`1.3` 只协商 TLS 1.3。未知值在保存和加载时校验，非法重载保留当前配置。合法 SIGHUP 后的新连接使用新最低版本，现有 TLS 连接可继续处理请求。

### WP-31 关闭自动续签时刷新文件证书

关闭目录配置的 ACME 自动续签后，既有证书调度仍刷新活跃快照中的本地文件和 fnOS 证书来源。证书和私钥分别限制为 1 MiB，缺失、内容无效或不在有效期时保留上一份已加载证书。证书链变化才发布新索引。修改磁盘 `ssl.json` 中的证书路径后需重载才采用该路径。Unix 回环验收使用实际调度和 SIGHUP 验证选证。

### WP-44 显式托管 frpc

在 `frp.json` 顶层启用 `manageClients`，并配置绝对路径 `settings.frpcPath`。管理进程校验程序及目录权限，使用既有监督器托管最多 32 个启用客户端。生成的 frpc TOML 在私有目录原子发布。只读管理状态提供运行数量和实例状态，凭据不进入状态。`restrictOutbound` 开启时停止子进程，解除后恢复，关停时在期限内排空。frps、在线安装、写入热应用和对真实 frp 的联调仍待验。

### WP-50 与 WP-34 可选转发封禁

`guard.json` 中 `settings.enforcePortForwardBans` 显式设为 `true` 时，目录模式的活跃 TCP/UDP 端口转发按实际套接字来源查询同一封禁表。默认关闭。TCP 在接入时判定，既有流沿原路径排空。UDP 在接收与转发路径沿用会话策略复核。管理与 Web 监听各自保留既有策略。IPv4 单地址和规范 IPv6 `/64` 查找沿用无锁快照的哈希索引，其他 CIDR 按地址族缩小候选范围。

### WP-62 Cron HTTP 自定义 DNS

Cron 发起 HTTP 调用时读取最新 `dnsServers` 和 `restrictOutbound`。有解析器配置时，支持 IP 或 IP:端口，主机名的 A/AAAA 查询共享同配置解析器及其缓存，设置变化后重新选择解析器。空清单沿用系统解析。直接查询不支持的 DoH 配置时报告失败，代理端名字解析由代理负责。真实回环测试核对 HTTP Host、解析器切换、出站限制及后续定时请求的缓存复用。

### WP-92 发布镜像复用管理台制品

镜像发布从 Unix 归档共用的管理台构建任务按制品 ID 下载，摘要不符即失败。BuildKit 使用命名上下文将管理台及 gzip 文件装入 `runtime-with-ui`，入口指向固定资源目录。默认自定义目标仍可单独生成。三种 Linux 架构的最终阶段使用占位后端完成资源导出，并用真实 `fgate check` 验证资源。各架构完整后端构建、标签发布和 OpenWrt、fnOS 资源接线仍待验。

### 本轮回环与构建验证

Rust stable 1.100.1、arm64 macOS、锁定离线工作区测试 3,129 项通过、22 项按已有条件忽略。管理台 Rust 测试 169 项通过。工作区与 Wasm 严格 Clippy、格式、工作流和差异检查通过。无默认特性、仅 FRP、仅 guard、仅 Cron 均可编译。离线 OpenAPI 目录 15 项通过，回退路由指纹与快照已更新。

本轮以真实回环和结构化上限验证运行路径。时钟采样按需且有界。转发封禁默认为关闭，开启时 IPv4 单地址与常见 IPv6 `/64` 使用无锁哈希查找。Cron 定时调用验证复用相同解析器的缓存。生产吞吐、尾延迟、真实远端 frp、fnOS 实机与正式标签发布仍待验。基线 CI 14 个作业通过，供应链仍报告 `RUSTSEC-2023-0071`。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46689964873)

### 2026-12-02 管理状态与清单详情

以 `56c03df` 为基线在隔离工作树完整复核 90 份 Markdown、79 个工作包和 27 个模块。核对主计划 362 处验收引用及本地索引 12 处状态说明差异。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，14 个启动后台任务。

`56c03df` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46689964873)

### WP-04 启动恢复返回守护期限代际

启动恢复在同一确认状态锁事务内，由已发布并同步的原状态字节生成守护期限代际。Unix 非演示实例直接使用该结果启动计时，无需二次取得确认锁。到期处理仍在锁内重新核对代际、期限与当前候选字节。

### WP-11 离线目录与 HTTP 封装分离

离线导出和核对与在线 OpenAPI 共用实际管理路由注册及元数据构建。CLI 直接使用目录产物，跳过 HTTP 路由最终封装和在线响应 gzip。在线目录继续走原 HTTP 路由和压缩路径。

### WP-29 面板复制删除后的清单状态

确认复制或删除面板时，界面撤下旧选择、外观详情及确认内容。成功后仅重新读取清单一次，保留原筛选。授权或资源状态变化、冲突、网络错误及无法验证的回执使旧清单停止使用，界面提示重新登录或手动刷新。400 或 429 等明确拒绝可继续展示清单，旧详情保持关闭。

### WP-40 与 WP-82 DDNS 任务时间选项

活动任务运行面板从现有脱敏响应展示生效的 `interval`、`forceInterval` 和 `httpTimeout`。已保存摘要展示配置原值，间隔或 HTTP 超时为 0 时表示自动，强制同步周期为 0 时表示关闭定期强制同步。缺少单一字段时显示未知，完全缺失时省略该区块。读取沿用现有 GET。

### WP-60 与 WP-84 Docker 镜像平台详情

用户显式选择有效镜像行时，管理台调用已有 `GET /api/docker/images/{id}`，核对返回的完整标识，仅展示有界的系统、架构与变体。缺失和无效数据各有状态提示。平台详情与层历史及标签展开互斥。刷新、筛选、排序或关闭后丢弃旧结果，仍有效的 401 或 403 清除关联快照。

### WP-67 与 WP-84 挂载子目录刷新快照

同一挂载和父目录重新读取时保留先前成功的子清单。暂时读取失败后，旧快照继续显示并标记，保留筛选、排序和页码，暂停旧条目元数据及下载操作。权限、资源、无效响应或切换父目录清除旧结果。成功后替换快照并收拢页码。子目录继续独立于根清单按需读取。

### WP-70 与 WP-85 本地备份字节大小排序

归档清单按已加载的字节大小本地升序或降序排序，默认沿用服务端顺序，同大小时保留顺序。筛选后排序再分页。切换排序回到第一页并清除当前预检与核验，刷新保留有效页码。旧快照继续允许本地排序。

### WP-68 与 WP-84 通知记录尝试和结果统计

通知历史显示已有尝试次数，区分实际为零与未提供。已发送、待补推、已丢弃和存在时的未知结果计数基于本次查询加载的最多 200 条记录。计数跨分页保持，复用现有筛选请求。

### 本轮验收与性能证据

默认构建的实际 CLI 通过全部可用模块的离线导出与只读核对。新增用例对照在线和离线目录，验证 OpenAPI 与 Markdown 逐字节一致。守护回滚通过确认状态锁竞争单测及 Unix 排空重启回环测试。

Chrome 通过隔离管理监听验证挂载子目录首次读取、503 保留只读快照和 403 撤下快照，全程仅发送一次根清单读取和三次显式子目录读取。Docker 镜像使用受控的浏览器夹具，平台详情首次点击前没有请求，点击后仅一次。现有 Docker Unix socket 集成用例单独验证后端映射。真实 Engine 联调与生产吞吐仍待实测。

基线 `56c03df` 与本轮候选均用相同 stable 工具链重新编译锁定的 Wasm 发布构建，以 `gzip -n -9` 生成配套资产。原始 Wasm 从 14,998,057 字节增至 15,145,598 字节，gzip 从 1,556,901 字节增至 1,572,774 字节，增加 15,873 字节（1.02%）。排序与计数复用已加载数据。离线 CLI 省去在线响应准备，CLI 耗时待单独测量。

在 arm64 macOS stable 上运行锁定离线工作区测试，3,119 项通过、22 项按既有条件忽略。管理台 172 项 Rust 宿主测试、Wasm 全目标严格 Clippy、锁定离线发布构建、原生与管理台格式检查及工作流检查均通过。主计划 376 处执行记录引用、本地索引 377 处执行记录引用均可解析。

工作区全目标严格 Clippy、严格 Rustdoc、9 项 Pebble 显式回环用例、无默认特性的 `fgate` 检查和 24 项可选模块清单一致性均通过。

合入同期主线 `3daf122` 后，八个功能提交的代码补丁一致。管理台 176 项宿主测试、Wasm 全目标严格 Clippy 和离线发布构建通过。合流版 Wasm 为 15,278,424 字节，gzip 为 1,584,486 字节。Chrome 在新版制品上复验 Docker 详情和挂载子目录，并用本地配置验证活动与已保存的 DDNS 时间选项，已保存摘要仅发一次请求。

在 `3daf122` 上重新构建的基线 gzip 为 1,567,123 字节，加入本轮功能后增加 17,363 字节（1.11%）。合流工作区 3,121 项测试通过，22 项按既有条件忽略。

再次合入 `beec77f` 后，八个功能提交的补丁仍一致。含手动回退、离线目录、Docker、DDNS、备份与存储入口的 62 项定向原生测试通过，实际 CLI 再次通过全模块目录导出与只读核对。管理台 180 项宿主测试通过。两个同期主线提交中的状态说明和验收引用均已保留，最终主计划及本地索引分别复核了 395 和 396 处执行记录引用。

最终合流版原生与 Wasm 全目标严格 Clippy、管理台锁定离线发布构建、两套格式检查和工作流检查通过。最终 Wasm 为 15,395,662 字节，gzip 为 1,594,500 字节。

### 2026-12-02 配置分区采样与发布工具链

以 `beec77f` 为基线复核 90 份 Markdown、79 个工作包及 27 个模块，确认 381 处基线验收引用有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。

上一提交 `3daf122` 的 CI 有 12 个作业通过、2 个取消、1 个供应链失败。管理台锁定离线门禁通过，原生工作区测试取消，离线目录、严格 Rustdoc 及 Pebble 回环跳过。`beec77f` 的 CI 有 11 个作业通过、2 个取消、2 个失败。原生工作区同样取消，管理台固定工具下载收到 HTTP 618，UI 测试和构建随后跳过。两次供应链日志均只报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。没有当前版本的公开发行记录或标签发布。[上一提交 CI](https://github.com/houseme/ferrumgate/actions/runs/46696457218) · [基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46697324567)

候选受影响原生用例通过 166 项，包括离线 API 目录 15 项、性能 CLI 1 项、性能库 45 项、国际化目录 19 项及通知 86 项，另有 2 项文档用例忽略。管理台通过 174 项 Rust 宿主测试、Wasm 严格 Clippy 和 Trunk 发布构建。Wasm 原始大小 15,250,479 字节，gzip 为 1,575,827 字节。

候选 Chrome 在直连 TCP 和 Unix 管理入口分别验证 21 条预期同源响应，覆盖管理员与只读账号。三个历史窗口的真实配置分区读数与 `statfs` 对照值相差不足 1 个百分点，量尺为 100%，切换指标不发送 GET。合成样本另验证零值、缺测与异常值区分。390 像素视口无横向溢出，零脚本异常。

合入同期主线 `93aafb6` 后，266 项受影响原生用例通过，失败 0 项，忽略 2 项文档用例。通过项包括 CLI 29 项、性能与配置 110 项、管理兼容性 3 项、完整与仅简中语言档各 19 项及通知 86 项。管理台通过 181 项 Rust 宿主测试、Wasm 严格 Clippy 与 Trunk 发布构建。Wasm 原始大小为 15,397,087 字节，gzip 为 1,594,808 字节，较 `93aafb6` 的执行记录增加 308 字节（0.02%）。macOS 与 Linux 的严格 Clippy 和最小特性编译、严格 Rustdoc、格式、工作流、模块清单和国际化目录 6 个键检查通过。

实际合并版 macOS tar 解包后，二进制与全部管理资源均与打包输入逐字节一致，解包后的 `fgate check --gateway-prefix /fgate` 通过管理资源校验。

使用合并版 tar 解包产物启动后，Chrome 在两种管理入口各验证 21 条预期同源响应，包含 3 次合成样本刷新。三个真实历史窗口均采用 0 至 100% 量尺，与操作系统对照值相差不足 1 个百分点。切换指标不发 GET，390 像素视口无横向溢出，零脚本异常。验收 JSON 与候选逐字节一致，四个验收产物的 SHA 校验通过。Linux 浏览器和线上负载性能仍待实测。

### WP-10 与 WP-68 默认备份失败通知本地化

备份失败事件使用原默认描述与默认投递模板，且非空 `target`、`error` 参数齐全时，标题和正文提供九种非源语言译文。语言沿用渠道设置和编译档位，缺少译文时回退简体中文，事件参数原样渲染。自定义模板、替换过的消息文本、缺参事件和其他通知沿用原有渲染行为。

### WP-69 与 WP-83 配置分区用量历史

Unix 生产采样在已有阻塞采样工作中打开配置目录描述符并进行一次 `fstatvfs`，以 `(f_blocks - f_bfree) / f_blocks × 100` 计算该分区使用率。目录不可达、容量为零、读数无效或运行于非 Unix 时记为缺测。结果通过已有性能概览 `hostDisk` 百分比时序返回，无需枚举整个主机的分区或返回路径。管理台复用时间窗口和分页，使用固定 0 至 100% 量尺，区分零值、缺测与无效读数。读取视图无需新增采样或请求。

### WP-91 固定管理台工具下载的重试

基线管理台作业在固定版本 Trunk 和 wasm-bindgen CLI 的安装步骤收到 HTTP 618，`curl` 退出 22。常规 CI 与发布工作流的工具下载均加入有界全错误重试。每个下载最多重试 3 次，保留单次 60 秒上限和 120 秒重试启动预算。HTTPS、固定 SHA-256 和失败退出继续适用。[基线管理台日志](https://github.com/houseme/ferrumgate/actions/runs/46697324567/job/142821067017)

以实际下载脚本在本地回环 TLS 验证，原脚本收到 618 即失败。新脚本在下一次返回 200 时成功，持续 618 共尝试 4 次后失败，错误 SHA-256 继续被拒绝。

### WP-92 发布工作流固定 Zig 版本

Linux 发布作业从 Zig 官方下载站获取 x86_64 Linux 的 Zig 0.17.0，按固定 SHA-256 校验后解包，并核对 `zig version`，通过后才加入作业工具路径。下载使用同一有界重试策略。真实标签发布与 FreeBSD 等跨目标的完整链接仍待验收。[Zig 下载索引](https://ziglang.org/download/index.json)

本机使用 Zig 0.17.0 和 cargo-zigbuild 0.24.1，对小型 Rust 程序实测三个 Linux musl 目标及 Windows GNU x86_64 链接。FreeBSD 标准库本机尚未安装，完整发布工作流未运行。

### 2026-12-02 管理凭据与有界运行

以 `93aafb6` 为起点复核 90 份 Markdown、79 个工作包、27 个模块和 131 条展开后的依赖。5 项完成、6 项有本地运行或回环验收、7 项有组件和本地验收、61 项部分实现。多监听、通用配置确认与批量应用、目录 ACME 签发、真实隧道服务与签名交付仍有待完成的依赖或验收。

### WP-12 与 WP-85 管理台 Passkey 登记与删除

管理员可在安全浏览器上下文登记设备凭据，完成浏览器 WebAuthn 创建和管理密码验证后提交。界面重新读取同一管理入口的凭据清单。密码登录已启用时，可按当前记录确认删除，服务端保留现有会话撤销、同源、密码验证及最后一个 Passkey 保护。界面 Passkey 登录及密码登录切换仍待接入。

### WP-15 命令行在线回退守护设置

Unix 可执行 `fgate rollback --pending --restart --yes` 为当前处于确认窗口的独立守护设置登记在线回退。命令成功表示回退请求已持久登记。运行实例核对启动代际、等待阶段与磁盘候选字节后排空并同 PID 重启，启动恢复负责还原原文件。确认、候选被替换及过期仍按状态机处理。原有 `--pending` 保持下次启动回退语义。

### WP-17 公网地址缓存和并行刷新

`GET /api/system/public-ip` 读取上次完成的快照，网络刷新期间也可立即读取。多个刷新请求共用一轮后台查询，发起请求断开后任务继续并发布结果。IPv4 和 IPv6 同时启动，每个地址族保留成功或失败的独立结果，共用约 30 秒的并行预算。10 秒缓存期使用单调时钟。由此避免浏览器刷新重复发出查询，也避免读取接口等待外部网络。

### WP-27 目录站点来源并发上限

目录站点的 `rateLimit.maxConns` 可按实际套接字来源限制同时处理的请求。站点和域名别名共用计数。超限立即返回 429 和 `Cache-Control: no-store`。普通请求由响应流持有名额，流结束、错误或断开时释放，WebSocket 由转发任务持有名额。原有速率限制和每站最多 10,000 个来源桶保留。相同配置与稳定键的重载沿用计数，测试覆盖流式响应、取消、重载与 WebSocket。

### WP-39 与 WP-32 旧版 ACME 挑战与续签参数迁移

从旧 TOML 迁移时，HTTP-01 写入数字端口并保留默认 Let's Encrypt staging CA。DNS-01 保留现有可表达的解析器参数和传播超时，续签阈值写入目录模式实际读取的字段。迁移在发布前复用目录 ACME 预检，拒绝不可表达的动态端口或 TLS 端口冲突。需重新配置的凭据、定制信任、部署目标和旧订单状态在迁移报告中标注。目录签发仍待生产接线。

### WP-46 显式托管 Cloudflare Token Connector

`cloudflared.json` 顶层设置 `manageTunnel: true` 并使用可信绝对程序路径时，可托管一个启用的 Token Connector。子进程使用固定参数和空白配置，指标监听仅回环。清空继承环境后通过子进程环境传递规范化令牌，进程状态接口只返回运行和失败摘要。启用 `restrictOutbound` 后停止连接器，解除后可恢复，退出时排空。Quick Tunnel、Ingress 写操作、安装与真实 Cloudflare 联调仍待完成。

### WP-50 业务站点可选封禁

`guard.json` 的 `settings.enforceWebBans` 默认关闭。显式启用后，已匹配的目录业务站点在鉴权、限流和站点动作前按实际 TCP 对端查询共享封禁表，命中返回 403 和 `Cache-Control: no-store`。Web 重载复用同一封禁表。管理、ACME 独立监听及未匹配站点继续沿原有路径。回归覆盖默认放行、来源判断、管理可达及重载后的状态。

### WP-68 停用 Webhook 草稿

生产管理 API `POST /api/notify/channels` 可创建停用的 Webhook 草稿。请求要求 `notify:write`，上限 8 KiB，接受名称、类型 `webhook`、`config.url` 及可选分组和备注。服务端生成键，采用启用 TLS 验证的默认 POST，响应遮掩端点。写入先核对当前配置字节再追加，发生并发配置变化时返回 409。创建草稿不发送通知。

### WP-92 OpenWrt 可选打包管理台

`xtask package openwrt --admin-ui-dir <资源目录>` 可将已有的管理台制品装入 `/usr/share/ferrumgate/admin-ui`。OpenWrt 和 Unix tar 使用同一个校验与暂存实现，对资源类型、大小和目录访问使用相同限制。`procd` 在资源存在时附加 `--admin-ui-dir`，仍支持 UCI 端口覆盖。Docker 打包环境使用固定摘要的 apk-tools v3。真机安装和正式标签发布仍待验。

### 本轮验证与性能范围

以 `93aafb6` 为底座的工作区锁定离线回归在 Rust stable 1.100.1、arm64 macOS 上通过 3,143 项，22 项按既有条件忽略。严格 Clippy、格式、工作流和差异检查通过。无默认特性、仅 Cloudflare Tunnel、仅 guard 和仅通知模块分别通过编译。合入 `9576d4e` 后管理台 182 项测试、Wasm 严格 Clippy 通过。Chrome 虚拟认证器通过真实 `fgate` 回环验证 Passkey 的登记、取消、错误密码拒绝、删除和会话失效。

OpenWrt 使用固定摘要的 Alpine 打出 arm64 `.ipk` 和 `.apk`。夹具使用占位后端和实际管理台资源，两个安装包的解包资源与原构建逐字节一致，`fgate check` 验证两者，回环请求验证 APK 解包后的压缩 Wasm 响应。真实 OpenWrt 安装与发布工作流接线另行验收。

公网地址并行刷新在暂停时钟回归中验证完整轮次上限为 30 秒，以及缓存读取和发起方取消时的查询复用。站点并发测试持有真实流与 WebSocket，验证名额释放和重载连续性。生产吞吐和尾延迟仍待实测。基线 CI 有 14 项作业通过，供应链作业延续已知 RSA 公告失败。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46698342396)

### 2026-12-02 审计与运维清单检视

以 `93aafb6` 为基线在隔离工作树完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，状态表的 394 处验收引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面。显式托管 frpc 接入后，15 个可选模块启动后台任务。

`93aafb6` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46698342396)

### WP-04 启动次数回退原因保留

启动恢复达到允许的启动次数上限时，在恢复任何配置文件前持久化回退决定和 `Boots` 原因。恢复中断后再次启动时，即使确认期限已过，也沿用已登记的启动次数原因。旧状态继续按原规则读取。

### WP-08 与 WP-85 有界审计查询结果

审计查询按保留文件及文件中的记录由新到旧读取。达到请求条数后不再保留额外记录，继续统计所有命中项以返回准确总数。文本过滤在已匹配时省略后续字段转换。原过滤条件及响应字段继续适用。

### WP-29 导航面板本地名称排序

面板清单支持保存顺序和名称升序。排序与现有关键词及状态筛选一起使用，按界面显示名称排序，大小写归一后相同的项沿用保存顺序。默认保持保存顺序，切换排序会清除旧选择。

### WP-40 与 WP-82 DDNS 记录差异定位

已保存与活动记录对比页支持在浏览器按新增、移除和已更改筛选，保持响应顺序及每页最多 50 条。切换条件回到第一页，手动重新对比保留筛选并收拢页码。活动和已保存记录清单展示已有脱敏记录标识，便于定位差异。读取继续使用现有接口。

### WP-60 与 WP-84 Docker 镜像创建时间与大小

镜像平台详情在同一次按摘要读取的结果中展示创建时间和镜像大小，仍校验完整镜像标识。只显示包含明确时区的有效 RFC3339 时间。大小沿用现有字节单位，实际为零与未提供分别标示。界面继续复用原有按需请求。

### WP-67 与 WP-84 当前挂载分组查找

当前挂载清单展示已有 `group` 字段，空值和旧响应缺少该字段时统一显示未分组。已有关键词查找同时匹配显示分组，保留原顺序和每页最多 50 条。清单不发起额外读取。

### WP-68 与 WP-84 通知尝试次数排序

通知历史在已加载的完整查询窗口内按尝试次数升序或降序排序，再分页。默认显示最新记录优先，任一方向下未知次数排在数值之后，并列时保留新到旧。切换排序回到第一页，显式查询和刷新保留排序选项。排序不新增请求。

### WP-70 与 WP-85 明文归档预检结果筛选

本地明文归档预检可按新增、替换、相同和保留账户筛选。默认显示完整结果并保留各类原顺序，切换筛选或发起新预检回到第一页。界面区分空分类，每页最多 50 条，复用已校验的最多 256 个安全配置基名。

### 本轮集成验收与体积

使用 arm64 macOS 上的 Rust stable 1.100.1 验证。14 项审计定向测试、183 项管理台宿主测试、Wasm 全目标严格 Clippy、锁定离线 Wasm 发布构建、原生与管理台格式检查及工作流检查通过。

Chrome 使用隔离管理监听验证真实审计入口在请求 1 条时保留完整 3 条命中计数。真实挂载清单可按现有分组筛选。Docker 与通知历史使用本地拦截夹具，验证镜像详情只在显式点击后请求一次，通知历史可跨页按尝试次数排序，切换时复用现有请求结果。

相同工具链的 Wasm gzip 从基线的 1,594,500 字节增至 1,612,259 字节，增加 17,759 字节（1.11%）。本次查找、排序和筛选使用已加载的清单数据。审计查询的保留记录数由请求页大小限制，仍读取保留日志并计算总数。生产吞吐、时延和真实 Docker Engine 联调待实测。

Chrome 同时验证了真实面板列表由保存顺序切换为名称升序，并在刷新后保持排序。DDNS 用隔离的当前与已保存配置验证了记录标识与新增筛选。两个本地操作均未增加对应的清单或差异请求。启动次数回退回归在第二个文件恢复失败后复核了已经恢复的第一个文件和持久化的回退原因。运行中的守护超时与手动回退回环均通过。

锁定离线工作区测试 3,133 项通过，22 项按既有条件忽略，工作区全目标严格 Clippy 通过。最终主计划和本地索引分别复核了 410 和 411 处执行记录引用。

以 `9576d4e` 更新主线后，八个功能补丁仍一致。合流版通过 80 项定向原生测试、原生全目标严格 Clippy、184 项管理台宿主测试、Wasm 全目标严格 Clippy、格式和工作流检查。首次工作区全量验收的严格 Rustdoc 检查亦通过。同期配置分区遥测、备份失败通知及发布流程的证据已保留，两份计划分别重新核对了 416 和 417 个执行记录引用。

合流版锁定离线发布构建通过，原始 Wasm 为 15,557,697 字节，gzip 为 1,612,727 字节。

再次整合 `5cb774f` 时，同时保留启动次数回退与在线重启请求的持久化标志。回滚和管理 API 的 44 项定向原生测试、33 项确认状态单元测试、185 项管理台宿主测试及严格 Wasm Clippy 在该版本通过。新的在线回退回环和启动次数原因保留回归均通过。同期 Passkey、OpenWrt 打包及其他管理状态说明一并保留。

### 2026-12-02 网络速率与单次诊断

以 `9576d4e` 为基线复核 90 份 Markdown、79 个工作包与 27 个模块。主表与本地索引一致，400 处基线验收引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收及 7 项通过组件验收。119 条显式依赖展开 WP-84 编号区间后为 131 条，两种口径均无环。

基线远端 CI 有 12 个作业通过、2 个取消、1 个供应链失败。管理台的固定工具下载与锁定离线 Wasm 门禁通过，原生测试作业取消，后续离线 API、严格 Rustdoc 及 Pebble 下载与回环步骤跳过。供应链实日志仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。当前实现尚无远端标签或手动发布运行。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46702010775) · [供应链日志](https://github.com/houseme/ferrumgate/actions/runs/46702010775/job/142837824189)

整合前，国际化目录的 8 个键通过检查，Release 工作流语法检查通过。其余验收以合并版为准。

合入同期主线 `aacda63` 后，177 项受影响原生用例通过，失败 0 项，忽略 2 项文档用例。通过项包括 CLI 17 项、系统采样 4 项、性能 46 项、审计 3 项、国际化 19 项及通知 88 项。管理台通过 188 项 Rust 宿主测试、Wasm 严格 Clippy 与 Trunk 发布构建。macOS 与 Linux 的严格 Clippy 和最小特性编译、严格 Rustdoc、格式、工作流、模块清单及国际化目录 8 个键检查均通过。

Wasm 原始大小为 16,068,538 字节，gzip 为 1,660,970 字节，较 `aacda63` 的执行记录增加 48,243 字节（2.99%）。实际 macOS tar 解包后的二进制及全部管理资源与打包输入逐字节一致，解包后的 `fgate check --gateway-prefix /fgate` 通过管理资源校验。

从合并归档解包产物启动后，Chrome 在直连 TCP、预配置可信 Unix 网关及未登记 Unix 网关分别验证 29、29 和 27 条预期同源响应，零前端异常。前两种入口的管理员每种记录类型各提交一次 A 或 AAAA，POST 均返回 200，手动读取各发一次 GET 并返回 200，自动读取为零。未登记网关与只读账号的查询写请求实际返回 403，未发出 UDP。非法输入未发出请求，四个成功查询仅向回环夹具发送四个 UDP 包。

两类会话均验证性能概览三个窗口的 5、60、300 秒步长。macOS 的网络速率显示缺测，合成样本另验证零值、小正值及 B/s、KiB/s、MiB/s。切换指标不发 GET。

### WP-10 与 WP-68 DDNS 任务失败通知本地化

DDNS 的默认整轮失败事件在使用原描述及默认模板、且恰好包含非空 `task`、`taskKey`、`error` 时，标题与正文提供九种非源语言译文。语言选择和回退继续沿用渠道配置与编译档位。原事件参数与遮蔽规则保持适用。单条记录失败、自定义模板、替换描述和缺参事件继续使用既有渲染规则。

### WP-69 与 WP-83 网络收发速率历史

Linux 系统采样按冒号解析 `/proc/net/dev` 的设备记录，从接收和发送的首列累计字节数计算整体速率。短行或字节计数无效时跳过。容器环境读取进程所在的网络命名空间。管理台复用已有 `netRxBps`、`netTxBps` 时序和 60 秒、1 小时及 24 小时三个窗口，自动选择 B/s、KiB/s 或 MiB/s，并在同一窗口各页沿用同一量尺。切换指标和翻页复用现有响应。

### WP-71 与 WP-85 管理台单次 DNS 查询

网络诊断已启用的实例可由管理员显式提交一个普通 ASCII 域名的 A 或 AAAA 查询。界面通过现有 `POST /api/nettools/run` 使用部署已配置的 UDP 解析器，随后手动读取 `GET /api/nettools/tasks/{id}`。界面按当前任务识别响应，只投影最多 16 条匹配记录类型的规范 IP 地址及任务状态。任务名、解析器地址、原始日志和结果文本省略。自动轮询、批量查询和选择解析器的操作仍待接。

### WP-92 发布工作流验证模式

手动触发 Release 时可选布尔输入 `validate_only`，默认关闭。开启时仍构建管理资源、各平台归档和多架构镜像，归档继续作为工作流制品保留。该模式跳过容器注册表登录且不推送镜像。默认手动和标签触发继续沿用原发布路径。实际 GitHub Actions 验证模式运行待验收。

### 2026-12-02 管理监听与运行兼容

以 `aacda63` 为起点复核 90 份 Markdown、79 个工作包、27 个模块和 131 条展开后的依赖。5 项完成、6 项有本地运行或回环验收、7 项有组件和本地验收、61 项部分实现。通用确认与批量应用、多监听、目录 ACME 签发、远程挂载写入及签名发布仍有跨包缺口。

### WP-04 与 WP-07 固定回环管理监听守护保存

支持 Unix 目录实例的直连同源管理员暂存单一固定回环 HTTP 管理监听地址。设置保存只接受监听字段变更，并检查固定地址、启动方式和临时试绑。启动参数覆盖监听及声明式应用启动形态不提供此操作。候选地址等待重启前可撤销。实际启动绑定失败时，守护事务核对本次启动代际和文件内容，持久登记回退再同 PID 重启并恢复原监听。成功启动后从新来源使用现有版本化确认入口。

### WP-12 与 WP-80 管理台 Passkey 登录

管理台登录表单可在支持的安全浏览器上下文使用 Passkey。浏览器按现有管理 API 请求挑战并提交原生 WebAuthn 断言，然后读取会话状态。密码与 TOTP 继续作为现有登录方式。Unix 网关只为两个精确的 Passkey 登录 POST 路由复用临时同源授权，保留既有主机和端口校验。Passkey 登记共用相同的原生浏览器适配。密码登录切换仍待界面接入。

### WP-17 显式公网查询源

`FERRUMGATE_PUBLIC_IPV4_URL` 与 `FERRUMGATE_PUBLIC_IPV6_URL` 可分别选择固定的 HTTPS 查询地址或显式回环 HTTP，值为 `off` 时关闭该地址族。省略时沿用既有默认源，非法显式值关闭查询。每个响应正文最多读取 1,024 字节，一次源请求和读取共享 10 秒期限，地址族刷新仍共用 30 秒预算。发起及进行中的请求均受实时出站限制。缓存读取不发出请求，地址族错误不包含配置 URL 或响应原文。

### WP-30 导入 Nginx 断开站点

无条件独立的 Nginx `server` 级 `return 444;` 可导入 `close` 站点，预览无写入，普通导入保存为停用。带路径作用域、未解析 include 或影响执行顺序的规则仍报告人工确认范围。回归通过生产管理导入和 SIGHUP 验证启用后 HTTP/1.1 不发送响应，同监听器的其他站点继续可用。

### WP-30 导入 Lucky 配置

`POST /api/import/lucky`（`import:write`）接收 JSON 请求体 `{files: [{name, data}], apply, enable}`。`data` 为文件内容：以 `{` 开头视作明文 JSON 文档，否则按 base64 解码；单个 `.lkcf`、明文 JSON 或 Lucky「备份配置」导出的整站 zip 均可，一次最多 64 个文件，请求体沿用管理 JSON 的 4 MiB 上限。解密覆盖 2.x 的 AES-256-CBC（PKCS#7，明文可再 gzip）与 3.0 的 `LKCF`（CRC16 头 + CRC32 载荷 + AES-256-GCM，尾部签名忽略；zstd 压缩位暂不支持），明文上限 64 MiB；zip 只读取 `.lkcf`/`.json` 成员，跳过目录与 macOS 元数据，限 256 条目、单条 32 MiB、解压后合计 128 MiB。

Web 服务部分把 `ReverseProxyRuleList` 的每条监听规则映射为监听器（沿用 ListenIP/ListenPort/EnableTLS/Network/TLSMinVersion/AutoOptionsFirewall）与站点：`ProxyList` 的反向代理、重定向（`redirect`/`url`，保留路径）与固定文本（`textoutput`）子规则，`DefaultProxy` 作为兜底站点（域名 `*`，排在具名站点之后）。与 Nginx 导入共用同一规划器：落在既有监听器套接字上的规则合并进该监听器，域名冲突的站点跳过，未通过配置校验的监听器或站点按条报告原因，HTTP/3 监听的站点标为需人工迁移。站点用户在保存前以 bcrypt 散列；认证无法迁移（没有站点用户，或只有代理站点支持的认证）的站点停用并在报告中说明；第三方登录身份、全局 IP 白名单、SNI 分流类型与 `ProxyProtocolTrustedCIDRs` 逐项给出人工确认提示。

默认只预览；`apply` 保存为停用，`enable` 保留 Lucky 的启用状态（API 令牌的请求一律停用并说明；启用时端口已被占用的规则保持停用）。Web 服务自身关闭时只统计规则数并报告「该功能模块已关闭，未导入」，不写入也不开启模块；属于其他模块的文档列出未处理的顶层字段。响应按文件分组列出各模块报告（found/imported/warnings 与站点级明细）。回归用 Lucky 3.0.0 的真实导出样本核对 v2 解密，端到端覆盖预览、v1/v2/zip 上传、启用后经 SIGHUP 提供服务（代理、固定文本、重定向、兜底与迁移用户的 Basic 认证）以及重复导入不产生重复数据。

### WP-39 迁移并续用现有 ACME 证书

旧 TOML 迁移可从符合私有文件权限的 `identity.pem` 读取现有证书链、私钥和签发配置档，复用已有域名、密钥匹配和有效期校验，并拒绝将多余 SAN 扩展到目录模式。证书包读入有 1 MiB 上限，校验失败在写入目标之前报告。通过校验的证书由目录模式选用，旧订单和账户继续留在源目录。回环演练无需连接 CA。

### WP-45 EasyTier 显式用户态托管

`easytier.json` 可显式启用一个用户态实例，要求可信绝对程序路径与显式数字私网、ULA 或回环 TCP 对等端。固定参数限制默认监听、TUN、UPnP、STUN 和自动建连能力，RPC 限回环。管理 API 返回脱敏进程状态，子进程不继承宿主环境。EasyTier 和 Cloudflare Connector 共用有界监督器，遵循全局出站策略和排空。真实节点互通与其他组网程序接线待验。

### WP-52 业务站点本地密码失败事件

仅启用相应 Guard 事件规则时，目录业务站点发布 `web.auth.failed`。事件来自本地 Basic 密码验证拒绝或通过同源校验的登录表单密码拒绝，只携带规范化的实际 TCP 对端地址。管理登录失败仍使用独立事件。缺少凭据、同源校验失败和上游返回的 401 不触发此事件。

### WP-67 本地挂载无覆盖改名

Linux、Android 和 Apple 平台支持 `POST /api/storage/files/{key}/rename`。权限为 `storage:write`，请求上限为 16 KiB，只操作活动、启用、可写的本地挂载，两个相对路径分别限 4,096 字节。服务端通过目录描述符打开父目录，校验符号链接、文件类型和保护路径，使用操作系统原子不覆盖改名。目标已存在返回 409。两个请求竞争同一目标时只有一个成功，目录创建与改名共用四个阻塞名额。

### WP-92 OpenWrt 发布制品接线

Linux 发布作业复用已经构建的 amd64、arm64、arm 二进制和由既有摘要校验步骤提供的管理台制品。打包后把六个 IPK 和 APK 作为独立制品上传。使用固定打包环境、可区分的占位二进制和实际 Wasm 制品执行工作流打包步骤，六个输出通过解包及内容核对。正式标签、实际发布二进制和 OpenWrt 真机安装仍待验。

### 本轮验证与性能边界

Rust stable 1.100.1、arm64 macOS 上完成新增生产入口的回环验收。覆盖守护监听绑定失败后的同 PID 恢复、ACME 已有证书续用、Nginx 断开站点、公网查询上限、组网托管排空、业务密码失败事件和文件并发改名。锁定离线无默认特性及仅 EasyTier、guard、storage 各自编译通过。同步了受支持平台和其他 Unix 平台各自的离线 API 指纹。

管理台结合 Chrome 虚拟认证器验证直连和 Unix 网关前缀的 Passkey 登录，并实测密码与 TOTP 回退。合入 `37593a9` 后管理台 190 项测试和严格 Wasm Clippy 通过。OpenWrt 工作流打包步骤生成六个安装包，解包后验证占位二进制及真实管理台资源。生产吞吐与尾延迟、正式标签发布及 OpenWrt 真机安装仍待实测。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46703699336)

### 2026-12-02 管理登录与按需运维

以 `aacda63` 为基线在隔离工作树完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，状态表的 425 处验收引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，16 个启动后台任务。

`aacda63` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46703699336)

### WP-09 与 WP-85 固定来源日志导出

管理员成功读取某个已观测白名单来源的当前记录后，可从同源链接显式下载 CSV 或 JSONL。导出复用现有日志流式接口和固定来源，只选该来源的全部保留记录。本地级别筛选只作用于页面样本。导出已取消时，读取端在打开日志快照前退出。

### WP-11 与 WP-85 API 目录按权限域筛选

API 目录从规范已声明的权限中提取权限域，按整域精确匹配，逗号组合权限中的各域可分别命中。该条件与现有关键词、方法、模块、完整权限要求及令牌支持筛选叠加，在浏览器使用已加载目录。刷新保留仍然存在的选项。

### WP-12 与 WP-85 管理台 Passkey 登录

以主线已有的显式 Passkey 登录入口为基础，在启动浏览器验证器之前核对当前管理域、必需的用户验证、有界挑战期限及允许凭据列表。用户触发后调用已有 `POST /api/login/passkey/begin`，通过浏览器 WebAuthn 完成用户验证并获取断言，核对浏览器返回的凭据标识后，再提交至 `POST /api/login/passkey/finish`。页面进入或刷新时不会自动发起认证提示。现有密码与 TOTP 登录继续可用。

### WP-15 守护回滚在线重启登记状态

`fgate rollback --list` 继续显示当前独立守护候选阶段和下次启动回滚登记。在 Unix 上，匹配的已激活独立候选另有持久化在线重启请求时追加登记提示。该提示以磁盘登记为准，运行实例在线与领取情况不在该输出中推断。

### WP-17 与 WP-85 诊断预览模块明细

系统诊断从同一次预览的白名单 `modules.json` 读取最多 64 个模块的安全标识、分组和启用三态。只有条目标识唯一且三态数量与摘要相符时，才以折叠明细展示。异常只隐藏模块明细，其他摘要和下载流程照常可用。界面省略文件原文，使用现有预览请求。

### WP-40 与 WP-82 DDNS STUN 记录引用

活动任务、已保存任务摘要和已保存清单通过现有响应提供 `recordsReferenceStun`。该字段检查现有记录模板，发现合法 STUN 引用时为真，完整检查未发现时为假，旧响应省略或未能在预算内确认时显示未知。界面在运行及保存摘要中显示配置引用状态。检查范围限于模板，输出省略规则标识和映射值。

### WP-67 与 WP-84 本地挂载根目录新建

管理员在启用且可写的本地挂载取得明确的当前根清单后，可预览并确认新建一个合法单段目录。操作通过现有 `POST /api/storage/files/{key}/mkdir` 提交该基名作为 `path`。只有成功标志和回显路径精确匹配时，界面才重新读取根清单一次。权限失败或无法核实写入结果时要求显式重读再操作。

### WP-68 与 WP-84 管理台停用 Webhook 草稿

管理员可填写渠道名称与掩码地址，检查并确认后用现有 `POST /api/notify/channels` 暂存停用 Webhook 草稿。界面核对回执的标识、名称、类型及停用标志。保存不会测试发送。连接失败、冲突或回执不明时暂停重复提交，由用户显式读取已有渠道并核对同名数量。

### 本轮集成验收与体积

在 arm64 macOS 使用 Rust stable 1.100.1。锁定离线工作区 3,149 项测试通过，22 项按既有条件忽略。195 项管理台宿主测试、原生与 Wasm 全目标严格 Clippy、严格 Rustdoc、锁定离线发布构建、原生与管理台格式检查和工作流检查通过。

Chrome 通过本机真实管理入口和虚拟验证器登记、退出并重新使用 Passkey 登录。进入登录页时没有触发认证请求，点击后各发送一次 begin 和 finish。可写挂载预览无写入，确认后发送一次创建并刷新根清单一次。Webhook 保存只发一次管理写请求，返回清单中的条目为停用并遮蔽地址。固定来源日志导出验证了同源地址、附带下载标头和来源范围。另验证诊断模块明细、管理 API 权限域筛选和 DDNS 当前与已保存 STUN 引用。诊断和 API 筛选继续复用现有请求。

以基线 `aacda63` 的同工具链发布制品比较，Wasm gzip 从 1,639,539 字节增至 1,695,145 字节，增加 55,606 字节（3.39%）。取消的导出在打开日志快照前退出，权限域筛选和诊断模块明细使用当前已加载数据。生产延迟、真实验证器和 Webhook 服务商验收仍待完成。

首次合流到 `37593a9` 时，八个功能补丁一致。60 项定向原生测试、198 项管理台宿主测试、原生与 Wasm 严格 Clippy 和锁定离线发布构建通过。该合流制品的 Wasm gzip 为 1,715,937 字节。

再次合入 `b2dfedb` 时沿用主线已交付的 Passkey 登录器，本轮将浏览器调用前的参数与凭据核对接入同一实现。其他七个功能补丁一致。新主线管理监听、存储无覆盖改名和 OpenWrt 发布说明完整保留。主计划与本地索引分别复核了 461 处执行记录引用。

最终合流的定向原生测试 62 项、管理台宿主测试 199 项、原生与 Wasm 全目标严格 Clippy、锁定离线发布构建均通过。Chrome 再次通过真实管理入口验证 Passkey、目录创建、停用草稿和日志导出。最终 Wasm gzip 为 1,714,760 字节。推送前合入的 `f45220c` 只涉及发布测试，生产源码和浏览器制品与上述验收一致。

### 2026-12-02 多监听与受控运维

以 `e24c9dc` 为整合基线复核 90 份 Markdown、79 个工作包、27 个模块和 131 条展开后的依赖。5 项完成、6 项有本地运行或回环验收、7 项有组件和本地验收、61 项部分实现。通用批量应用、监听拓扑热变更、目录 ACME 签发、跨文件系统上传及正式发布签名仍有缺口。

### WP-05 端口转发批量启用预检

管理访问路径预检可处理现有端口转发批量启用候选。服务读取当前保存的规则并复用启用校验和监听编译器，只试绑新启用的端点，每种传输最多 64 个。独立阻塞名额同时保留已试绑句柄来检测候选内冲突，TCP 试绑不进入监听状态。已启用规则无需重复试绑，预检不写配置与历史。批量暂缓执行和确认仍待接入。

### WP-12 与 WP-85 守护密码登录切换

停用密码登录前，管理员须在同一管理入口通过浏览器原生验证当前已登记的 Passkey，再使用当前管理员密码明确确认。服务继续保留最后一个 Passkey 保护。恢复密码登录使用当前管理员会话和密码，允许 Passkey 清单暂时不可用。真实 Chrome 验证覆盖直连和带前缀 Unix 网关、取消、错误密码、停用后 Passkey 登录及恢复后密码登录。

### WP-15 直接定位指定回滚版本

`fgate rollback --config <配置> --version <版本>` 直接检查目标归档的文件类型，省去枚举、排序和读取同配置的其他历史。确认提示显示实际配置名和版本。符号链接、目录和不存在的快照不能作为目标。实际恢复继续复核归档文件并写入历史。

### WP-20 与 WP-21 固定拓扑目录多监听

目录配置可启用最多 64 个 Web 监听器。多监听使用明确且互不冲突的端口，单监听可继续使用端口 0。进程在全部端点绑定后才报告就绪，首个端点保持既有就绪地址。HTTP 与 TLS 可分别配置，各自使用对应路由、选证、会话和按监听器归属的统计。多监听共用一个活动连接预算，每个监听器最多保留一个已接受但等待名额的套接字，等待支持期限和排空。单监听接入不经过共享信号量。

Unix SIGHUP 在监听键、绑定地址、TLS 模式和顺序固定时一次发布全部 Web 配置。拓扑变化需重启，任一候选不合法时保留已生效配置和在途连接。双端口回环覆盖明文、TLS、统计隔离、重载、排空和小预算下的共享名额。HTTP/3、同端口协议混合和入站 PROXY 仍待接入。

### WP-32 目录证书续签状态

受保护证书清单和管理台显示续签原因、已配置的自动续签，以及当前目录签发器可用状态。调度与列表共用续签判断。DNS、IPv4 和 IPv6 SAN 以各自类型比较，规范化通配域名、尾随点和等价 IP 写法。每次判断复用已解析的证书事实。目录签发仍待生产接入。

### WP-45 Tailscale 显式用户态守护

`tailscale.json` 可显式启用一个可信 Unix 用户态守护进程，使用绝对程序路径、私有持久状态目录及独立控制套接字。目录租约拒绝同时托管同一状态，子进程不继承宿主环境。管理端只读展示脱敏进程状态；全局出站限制或关停时停止进程。接线范围为守护进程启动、监督和排空，真实注册、节点互通及 NetBird 生产监督仍待完成。

### WP-50 受保护解封与一致分页

`DELETE /api/guard/bans?target=IP_OR_CIDR` 要求 `guard:write`，记录管理审计并返回实际移除数量。CIDR 仅移除包含于目标范围内的记录，重复请求返回零。启用持久化时沿用有界批量写入和重试，生产数据面立即读取更新后的内存封禁表。分页和总数取自同一次读取，避免并发解封造成不一致，也避免同一请求重复排序。

### WP-67 同文件系统流式上传

受支持的平台可用 `POST /api/storage/files/{key}/upload?path=...` 向活动、启用且可写的本地挂载上传。接口要求 `storage:write`，使用两个独立名额、固定大小分块以及现有上传字节和进度限制。正文在受保护的配置目录以私有文件接收，收全并同步后再次核对目标父目录身份。使用操作系统的无覆盖原子改名发布。目标存在返回 409，跨文件系统返回 501，超限返回 413。普通取消或失败清理未发布文件。强制终止进程可能留下私有暂存文件。回归检查部分上传不可见、竞争目标保留原文件、断连清理和父目录被替换。

### WP-93 离线签名制品清单

`xtask sign bundle` 使用明确列出的制品、签名密钥、口令文件及独立可信公钥，生成规范校验清单和签名。工具验签并逐个验证摘要后，以同一个新目录发布 `checksums.txt` 和 `checksums.txt.minisig`，拒绝替换已有目录。Minisign 明文密钥兼容官方格式，公钥衍生和已加密密钥的校验仍按既有契约。临时测试密钥完成 Minisign 0.12 与 Rust 的双向验证。正式签名制品和运行时信任注入仍待接入。

### 本轮验证与性能边界

锁定 Rust 工作区和裁剪构建使用 stable 1.100.1 与 arm64 macOS。回环覆盖双端口明文及 TLS、共享连接名额、原子重载与排空、有界流式上传、批量启用预检、持久解封及专属 Tailscale 进程管理。验证用配置与进程夹具位于临时目录，真实 Tailscale 节点互通、目录签发和正式发布仍待验。

管理台 200 项测试与 Wasm 严格 Clippy 通过。整合发布制品的 Wasm 为 16,663,162 字节，低于 16 MiB 上限，gzip 后为 1,721,830 字节，并通过 `fgate check` 资源核验。生产吞吐和尾延迟仍待实测。

工作区全量首轮通过 3,161 项，9 项失败，22 项按既有条件忽略。备份、管理认证、公网地址和 Guard 回环单独复跑通过。端口转发夹具改走真实 HTTP 登录，证书夹具补齐原证书的 IP SAN，相关测试随后通过。两处修正均为测试代码。上传离线 API 指纹按实际导出更新，已核对原生与可移植两种形态。

### 2026-12-02 审计分页与诊断任务管理

以 `37593a9` 为基线复核 90 份 Markdown、79 个工作包及 27 个模块。主计划与本地索引一致，432 处基线引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收及 7 项通过组件验收。119 条显式依赖展开 WP-84 编号区间后为 131 条，两种口径均无环。

基线远端 CI 有 13 个作业通过、2 个失败。管理台、严格 Wasm 门禁和七个构建变体均通过。原生工作区只有发布镜像资产契约用例失败。该用例仍按已改名的 “Build and push” 步骤文本分段，收到空值并触发 `unwrap()`。后续离线 API、严格 Rustdoc、Pebble 下载及回环跳过。供应链实日志只报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。当前实现仍无真实标签发布。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46706844076) · [原生测试](https://github.com/houseme/ferrumgate/actions/runs/46706844076/job/142855207000) · [供应链日志](https://github.com/houseme/ferrumgate/actions/runs/46706844076/job/142855206880)

### WP-08 审计接口匹配分页

既有管理员接口 `GET /api/audit` 支持独立的非负 `offset`，默认 0。服务从新到旧扫描保留日志，一次过滤类别、文本和时间范围，跳过指定数量的匹配项，只保留所请求页，同时计算全部匹配的 `total`。偏移超出结果范围时返回空页及完整总数。请求额度、会话权限和 `limit` 上限沿用原规则。管理台目前仍沿用已加载记录的本地分页。

### WP-10 与 WP-68 DDNS 单条记录失败通知本地化

DDNS 的单记录失败事件在使用原描述及默认模板，且恰好提供非空的 `task`、`taskKey`、`record` 与 `error` 四项时，标题及正文提供九种非源语言译文。事件参数与遮蔽规则继续适用。整轮失败沿用既有三参数文案，自定义模板、替换描述和缺参事件走原行为。

### WP-69 与 WP-83 网络速率基准连续性

Linux 网络速率按排序后的同一组接口计算各自累计字节差，再合计为收发速率。接口集合发生变化、任一接口计数回退、合计溢出或时间间隔无效时，两个速率均记录为缺测，并以当前有效接口快照建立新基准。没有接口读数时保留上次基准。现有采样的接口快照直接转为基准，无需额外采样或保留第二份向量。

### WP-71 与 WP-85 管理台取消或移除 DNS 查询

管理员核对并确认后，界面只向当前查询发出一次既有 `DELETE /api/nettools/tasks/{id}`。尚未读取终态的任务收到成功回执时只提示请求已受理，仍通过手动读取确认结果。已读取终态的记录删除成功后清除当前状态。404 同样清理已消失的记录。取消确认不发请求，界面不自动重发操作或轮询。

### WP-91 与 WP-92 发布镜像步骤契约测试

发布镜像回归按固定的 Docker 构建 action 识别步骤，不依赖展示名称。测试继续核对共享管理资源的制品 ID、摘要校验和容器构建上下文，并覆盖 `validate_only` 的登录、推送和构建输出条件。真实 GitHub Release 构建仍待验。

### 本轮合并验收与包体

合并版 `b3cabe8` 同时覆盖本轮与同期提交 `f45220c` 的发布工作流断言。在 arm64 macOS 使用 Rust stable 1.100.1 验证，严格 Clippy、最小特性编译及严格 Rustdoc 通过，Linux x86_64 交叉严格 Clippy 及最小特性编译通过。

离线 API 目录 15 项、合并打包用例 25 项、管理台宿主测试 191 项、Wasm 严格 Clippy 和 Trunk 发布构建均通过。国际化目录 10 个键通过校验，仅简体中文语言档 19 项通过。完整语言档的通知测试通过 89 项，忽略 1 项文档用例。格式、工作流和模块清单检查通过。

实际 macOS 归档解包后的二进制及管理台资源与打包输入逐字节一致，解包后的 `fgate check` 通过。Wasm 原始大小为 16,088,753 字节，gzip 为 1,669,478 字节，较上轮的 1,660,970 字节增加 8,508 字节（0.51%），原始文件仍低于每项资源 16 MiB 的上限。线上负载和真实 GitHub Release 仍待验收。

使用合并版 `b3cabe8` 的实际解包产物启动后，Chrome 在直连 TCP、已登记 Unix 网关及未登记 Unix 网关分别验证 28、28 和 19 条预期 API 响应。前两种入口的管理员验证取消运行中的任务、移除已取消任务和移除已完成任务，每次显式确认仅发一次 DELETE 并返回 200，撤销确认时不发请求。管理员手动读取已取消或已完成状态，移除后的独立读取返回 404。三个入口的只读会话及未登记网关的管理员发送 DELETE 均返回 403，样例任务保持原样。

验收使用 gzip 资源，390 像素视口无横向溢出、零脚本异常。页面没有自动轮询，测试未发送外网请求。独立 Pebble ACME 回环 9 项通过。

完整工作区执行 `cargo test --workspace --locked --offline --no-fail-fast -- --test-threads=4`，退出码为 0。253 组测试结果合计 3,167 项通过、0 项失败，22 项按既有可选环境或文档用例条件忽略。

### 2026-12-02 管理查询与本地归档操作

以本地合并基线 `f5d247b` 复核两端已交付范围，核对 90 份 Markdown、79 个工作包及 27 个模块。467 处基线验收引用有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收及 7 项通过组件验收。119 条显式依赖展开 WP-84 编号区间后为 131 条，两种口径均无环。

### WP-04 浏览器确认候选本地时限

主动确认从发出 offer GET 时开始按浏览器单调时间计时，以服务端剩余整数秒为准且最多 600 秒，覆盖往返延迟。界面为当前候选设置一个清除计时器，并在打开 WebSocket 前复核时限，防止后台标签页延迟计时回调后继续提交。到期或时钟不可用时清除候选，后续确认需显式获取新 offer。服务端既有阶段、代际、来源与期限校验继续执行。

### WP-08 与 WP-85 管理台审计服务端分页

管理员显式应用类别、UTC 日期和关键词后，以每页 15 条及 `offset` 查询保留日志。关键词按 UTF-8 编码，最多 128 字符，拒绝控制字符。翻页沿用已应用条件，刷新重读当前页。读取失败会标记并保留最近成功的快照，401 或 403 清除快照。轮转后当前页越界时提示，并提供显式返回首页。原时间边界与权限规则继续适用。

### WP-09 与 WP-85 日志精确级别查询

日志查询与导出新增 `exactLevel`，与旧最低级别 `level` 条件取交集，并在结果上限前筛选。固定来源面板由管理员点击“读取所选级别”后查询，最多保留 25 条脱敏摘要。界面标明实际查询级别，同一来源及同一级别的暂时错误可保留上次快照。未知级别可在全部记录中显示，选择列表只提供固定的已知级别。已有导出链接继续导出该来源的全部保留记录。

### WP-11 与 WP-85 OpenAPI 清除筛选

API 目录可一键清除关键词、HTTP 方法、模块、完整权限、权限域和令牌支持六项筛选并回到第一页。清除复用已加载的目录，不发新请求。

### WP-70 与 WP-85 管理台确认手动本地备份

管理员从新鲜的生效状态和归档清单核对本地目标及空闲状态，再显式确认调用既有 `POST /api/backup/run`。页面提示当前保留策略可能在创建时清理旧归档。一次确认只提交一次。收到可核实的成功结果后，分别重读状态与清单各一次。结果不明确时提示手动刷新并核对归档，避免重复提交已可能持久化的备份。

### WP-92 fnOS 打包可选管理资源

`xtask package fpk --admin-ui-dir <目录>` 可在 Unix 主机暂存管理资源到 FPK 工程内的 `app/server/admin-ui/`。复用 tar 和 OpenWrt 的已验证资源固定成员及描述符校验，接收五项必需资源和可选 gzip 伴随文件，遵循每项 16 MiB、整包 64 MiB 上限。先在同级隔离目录验证候选工程，资源无效时保留原暂存工程。是否携带管理资源由显式输入决定。

完整打包在目标目录内的私有工作目录运行 `fnpack build ferrumgate`。默认从 `PATH` 查找 `fnpack`，可用 `--fnpack` 显式指定。仅将生成的常规非空 `ferrumgate.fpk` 按原发行文件名发布。根据上游实际构建的产物校验日志修正 fnpack 1.2.3 固定摘要。CLI 子进程夹具验证产物缺失或为符号链接时保留旧包。官方 CDN 在本机解析失败，使用官方 fnpack 构建 FerrumGate FPK、设备安装及正式标签发布仍待验收。[上游构建日志](https://github.com/wangwanjie/gately/actions/runs/46474357885/job/142044385970)

### WP-80 与 WP-92 管理台 Wasm 交付体积

本轮初次发布构建的原始 Wasm 为 17,007,149 字节，gzip 为 1,746,412 字节。其中名称段占 12,927,741 字节，导致原始文件超出单项资源 16 MiB 上限。中间的 Cargo 符号裁剪试验将原始大小降为 4,084,960 字节，同时触发特性元数据警告。

该轮最终 `xtask ui-build` 在 Trunk 构建后使用固定版 `wasm-bindgen --remove-name-section` 重新生成 Wasm。仅在生成的 JavaScript 与 Trunk 输出逐字节相同后，才替换待发布的 Wasm，再压缩和发布。精确构建为 4,079,408 字节，gzip 为 1,272,274 字节。验证确认没有名称段，保留一份 `target_features`，其余段与原始同输入产物逐字节一致。单项资源上限沿用 16 MiB。

### 本轮本地验收

上一轮交付提交 `2eb8254` 的远端 CI 有 14 个作业通过，供应链因 `RUSTSEC-2023-0071` 失败。[上一轮 CI](https://github.com/houseme/ferrumgate/actions/runs/46713083680)

最终管理台通过 205 项 Rust 宿主测试、Wasm 严格 Clippy、Trunk 及固定工具后处理的完整发布构建。macOS 归档解包后的二进制及全部管理资源与输入逐字节一致，`fgate check` 通过，fnOS 暂存工程的管理资源也通过逐字节核对。独立 Pebble 回环 9 项、离线 API 目录 15 项及可选构建变体均通过。macOS 与 Linux 严格 Clippy 和最小特性编译、严格 Rustdoc 均通过。

完整原生工作区测试通过 3,171 项，失败 0 项，忽略 22 项。该全量运行早于最后一批 fnpack 测试，最终 `xtask` 单独通过 85 项，含打包用例 27 项。

从最终归档解包启动后，Chrome 在直连 TCP 和 Unix 网关分别验证 35 和 27 条预期 API 请求，零外网请求、零前端错误，390 像素视口无横向溢出。两个入口的管理员均验证审计共 38 条匹配，偏移依次为 0、15、30 和 15。日志精确级别分别返回 2 条警告与 25 条错误，较早的警告仍可读。两类会话清除 API 目录筛选时均未重读目录。直连管理员确认备份发出 1 次 POST，成功后 2 次 GET，磁盘新增 1 个归档。只读会话的创建请求返回 403。

真实直连浏览器确认验收读取 4 次 offer。三种候选到期场景均未发额外读取或 WebSocket，第四次显式获取的新候选经 1 条真实版本化 WebSocket 确认成功。Unix 网关的 offer 请求返回 403，未打开 WebSocket。线上吞吐量、官方 fnOS 设备安装和正式标签发布仍待验收。

### 2026-12-02 回滚代际与运维预检

以 `e24c9dc` 为基线在隔离工作树完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，状态表的 458 处验收引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，17 个启动后台任务。

`e24c9dc` 的工作区测试作业中，`demo_mode_refuses_writes_and_sensitive_reads_for_everyone` 在停止管理测试进程时未通过退出成功断言。离线 API 目录、Rustdoc 和 Pebble 回环随后跳过。管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46711970630) · [工作区作业](https://github.com/houseme/ferrumgate/actions/runs/46711970630/job/142873788215)

### WP-04 活动手动回退版本绑定启动代际

活动守护候选的手动回退版本同时绑定候选标识、启动计数、生效时间与期限。重新挂载候选后，旧版本返回 409。仍在同一启动代际的已登记回退请求可按已有规则重试。待重启候选继续使用原版本契约。

### WP-09 日志导出按读取块取消

日志导出的阻塞读取在读取块之间检查取消。即使尚未解析出完整日志行，也可停止读取。普通日志及 gzip 解压后的读取都使用同一取消边界。

### WP-12 与 WP-85 管理台恢复密码登录

主线提供经过 Passkey 连续性验证的密码登录开关。恢复成功后，管理台重新核对当前会话。若需强制改密、角色变化或无法核对会话，则清除旧视图状态并通过原会话入口重新加载。

### WP-40 与 WP-82 DDNS 活动 STUN 引用筛选

活动任务清单直接展示已有 `recordsReferenceStun`，按已配置、未配置和未知进行筛选。旧响应缺失及 `null` 均归入未知。筛选与关键词组合，保持原排序及分页。切换条件回到第一页，手动刷新保留条件并收拢页码。本地筛选无需再次读取。

### WP-60 与 WP-84 Docker 容器端口摘要

容器详情使用同一标识在已读取清单中的端口数据，仅展示容器端口、宿主机发布端口及协议。按端口和协议去重，省略地址，并区分未发布、缺少数据和空列表。显示最多 50 项并标示省略数，继续使用现有请求。

### WP-67 与 WP-84 本地挂载根条目改名

支持原子无覆盖改名的平台，在活动可写本地挂载的根清单响应中提供 `renameAvailable`。管理员从当前页选择元数据已核对的根条目，检查源与目标两个合法单段基名后显式确认。界面通过已有 `POST /api/storage/files/{key}/rename` 发送 `from` 和 `to`。成功标志及两个名称均精确回显时只刷新根清单一次。权限变化、冲突或结果不明时停用旧条目操作，提示显式重新读取。

### WP-68 与 WP-84 通知渠道按需清单

通知页只有在用户显式读取或刷新时，才以现有 `notify:read` 请求 `GET /api/notify/channels`，使用最多 100 条的遮蔽清单。界面只显示名称、分组、固定类型标签及启用状态。按名称、类型或分组本地筛选并分页。草稿保存后清单由用户自行刷新。

### WP-70 与 WP-85 上传明文归档只读预检

管理员选择非空且不超过 64 MiB 的明文 ZIP 后，须确认上传并预检。浏览器以 File 作为原始请求体，向固定同源入口 `POST /api/system/restore/preflight?compare=true` 发送 `application/zip`。服务端继续验证 ZIP 和明文格式，界面复用现有差异分页。结果用于只读预检，恢复执行保持独立。取消或离页中止上传，失败后需重新选择并确认。

### WP-03 管理长连接的退出排空

在本机复现上一轮 CI 的演示进程退出失败。收到关闭信号后，管理监听原先等待 HTTP 长连接自行断开。连接等待与外层超时均为三秒，保持存活的空闲连接可能让外层先返回错误。管理连接现在接收同一排空信号，使用 Hyper 的优雅关闭，在途请求仍有三秒收尾。外层为连接限期后的清理留出一秒。退出测试在失败时会报告实际退出状态。

### WP-80 与 WP-91 管理台发布制品大小门禁

集成构建的未剥离 Wasm 触及管理服务的 16 MiB 单文件上限，名称段约占 13.2 MB。绑定生成完成后，构建工具只移除 Wasm 调试名称段，保留目标特性等其余段。运行时上限沿用原配置。构建工具在压缩原始资产和发布制品前均检查单文件上限，恰好达到上限可用，超限时拦截发布。

### 本轮集成验收

在 arm64 macOS 使用 Rust stable 1.100.1。首次锁定离线工作区测试 3,166 项通过、22 项按既有条件忽略，复现 1 项演示进程退出失败。修复后重跑 `fgate` 与全部网关测试，129 项通过、9 项按既有条件忽略，包含该演示进程和空闲长连接回归。原生全目标严格 Clippy、严格 Rustdoc、208 项管理台宿主测试和 Wasm 全目标严格 Clippy 已通过。

正式 `xtask ui-build --offline` 与两个构建边界用例通过。只移除绑定完成后的名称段时，原始 Wasm 为 4,143,735 字节，gzip 为 1,289,100 字节。相同工具链的基线 gzip 为 1,714,760 字节，这一候选减少 425,660 字节（24.82%）。

Chrome 在正式制品和本机管理服务上验证密码登录恢复、可写根目录原子改名、ZIP 上传预检及渠道清单。密码恢复和改名仅在确认后发写入，改名成功仅刷新一次根清单。选择 ZIP 不会上传，确认后仅调用预检接口，当前配置保持原值。通知渠道在显式读取后才请求，本地筛选不增加请求。

整合 `9c96f50` 后，密码登录沿用主线的受控切换入口，本轮保留恢复成功后的会话核对。最终版本通过 65 项定向原生测试、207 项管理台宿主测试、原生与 Wasm 严格 Clippy、正式离线构建及四条浏览器回环。此前失败的演示进程退出用例和空闲长连接回归均通过。最终原始 Wasm 为 4,156,597 字节，gzip 为 1,294,744 字节。制品核对确认保留 `target_features`。主计划与本地索引的执行记录引用各 490 处均已复核。

### 2026-12-02 主线验收与工作流

以 `b48902f` 为主线复核 79 个工作包和 27 个模块。24 个可选模块具有编译及管理入口，运行由各模块的配置和平台条件决定。合流保留主线的管理连接排空、守护回滚代际控制及按需运维实现。多监听、目录 ACME、存储及签名能力的实际边界见对应工作包。

- WP-08 的审计队列饱和用例先等待写线程取走并暂停首条记录，再填满队列，验证丢弃计数和落盘总数。
- WP-31 的单项上传证书操作同时核对原始键和运行时规范化键。如果多个条目归到同一键，返回 409。单项与批量删除的回归用例都核对配置字节未发生变化。
- WP-91 的 CI 格式作业在拉取请求中对比基线和测试合并提交，在分支推送中对比推送前后的提交。手动触发及新引用使用当前提交的差异。
- WP-92 的镜像标签与归档共用发布版本。预发布版本生成带预发布标识的版本标签，稳定版本保留自动 `latest`。准备推送但没有版本标签时会提前失败。正式发布和实机安装沿用工作包的外部验收记录。

两轮依赖更新将 `pkcs8` 的直接要求升至 0.11，并吸收可兼容的锁文件更新。独立管理台锁文件无需调整。锁定依赖审计仍报告 `openidconnect 4.1.0` 引入的 `rsa 0.9.10` 公告 RUSTSEC-2023-0071，以及 `chrono 0.4.45` 的维护状态。

### 2026-12-02 配置核对与运维预检

以本地合并基线 `b05b972` 复核 90 份 Markdown、79 个工作包及 27 个模块，490 处基线验收引用有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收及 7 项通过组件验收。119 条显式依赖展开 WP-84 编号区间后为 131 条，两种口径均无环。

### WP-04 与 WP-85 已登记回退的状态复核

管理台在确认回复为 `restartScheduled` 后只保留当前已核对候选的标识。管理员手动刷新时，界面区分原候选、另一候选、无候选和无法关联的状态。响应不用于推断恢复完成。读取或操作返回 401、403 时清除保存的引用。状态核对没有轮询或自动重发回退请求。

### WP-05 批量端口转发启用预检界面

管理员可从已保存规则列表选择至多 500 条有效的停用规则，再显式提交候选给既有 `POST /api/system/access-path/check`。候选描述批量启用，请求不会保存配置或启用规则，后端继续使用生产监听解析和受限试绑。界面最多接受 128 项预检结果，只展示已知类型及规范化的 TCP/UDP 监听端点。

### WP-10 与 WP-68 默认性能告警本地化

性能告警事件使用原默认描述和默认通知模板且必需参数齐全时，标题与正文提供九种非源语言。正文显示规则、指标、比较方向、阈值及当前值。用于核对事件形状的规则键和可选对象、以及扩展字段不会加入新正文。语言仍沿用渠道设置和编译档位，自定义模板及旧事件继续按原规则渲染。

### WP-15 按配置列出近期回滚版本

`fgate rollback --list-config CONFIG` 在现有配置目录内只读显示选定配置最近 30 个归档版本与字节数。有更早版本时明确提示。与管理历史共用 4,096 条元数据扫描上限，并遵循内置的私有配置排除规则。命令不打开可写配置存储、不改变目录权限，也不读归档正文。该选项与历史选择、待确认回滚、重启及自动确认选项互斥。

### WP-17 与 WP-85 诊断模块状态筛选

管理员可在已读取并通过总数量和标识核对的诊断预览内，按全部、启用、停用或未编译筛选模块明细。过滤由浏览器在本地执行，不重新读取预览或诊断 ZIP。

### WP-31 与 WP-82 证书续签状态筛选

证书页在现有清单上提供全部、需续签、需续签且签发不可用、过期筛选及计数，并与文本搜索组合，每页最多 50 条。仅显式表明自动续签启用且签发不可用的响应，才进入对应的不可用组。旧响应缺少签发状态时保留其已有续签及过期信号。操作复用现有已读数据。

### WP-67 与 WP-84 挂载根文件确认重命名

当前活动可写本地挂载根清单必须明确返回 `renameAvailable: true` 才显示改名操作。管理员确认实际根条目及目标单段名称。对于普通文件，提交前再核对源文件的类型、大小和修改时间，与已核对值一致才调用既有 `POST /api/storage/files/{key}/rename`。目录保持主线的根条目确认流程。服务端原子拒绝覆盖已有目标。源文件复核与服务端改名是两次操作，接口不支持按源版本执行条件写入。成功后重新读取根清单一次。

### WP-93 验证模式运行离线签名契约

手动 Release 的 `validate_only` 模式运行六项锁定离线 Rust 签名 CLI 测试。夹具使用临时加密私钥，签名后删除该私钥及密码材料，再使用独立公钥校验，并确认篡改时拒绝。本机六项通过。实际 GitHub 工作流触发、正式签名及密钥交付仍待验收。

### WP-80 与 WP-92 当前管理台制品构建

整合 `f8e78ad` 后，`xtask ui-build` 沿用主线的单次 Trunk 构建，在绑定完成的 Wasm 上直接移除 `name` 自定义段，再生成内容指纹及 gzip。此过程保留其他段的原有字节，包括 `target_features`。输入受 64 MiB 上限约束，裁剪后的 Wasm 和其他部署文件遵循单文件 16 MiB 上限。上轮通过锁定 `wasm-bindgen` 重新生成绑定的体积及浏览器验收仍归属该轮制品。

### 本轮合并验收

以 `9e66745` 为合并验证版本。15 项离线 API 检查、219 项管理台 Rust 宿主测试和 Trunk 正式构建通过。严格 Clippy 覆盖 macOS 和 Linux x86_64 工作区以及管理台 Wasm，两端工作区均通过无默认特性编译。

正式发布构建的 Wasm 为 4,312,749 字节，gzip 为 1,345,905 字节，均低于 16 MiB 单文件上限。产物没有 `name` 段，保留一段 `target_features`。发布工作流的静态检查通过。

合并版工作区命令完成 253 组，记录 3,185 项通过、5 项超时失败、22 项按既有条件忽略。管理台、备份、管理登录、Nginx 导入及 FRP 实例的五项超时分别用原测试二进制复跑通过。两轮共 3,190 个不同用例通过。Pebble 首轮通过 8 项，超时的 DNS01 使用同一二进制串行复跑通过。合并前候选的完整工作区测试记录为 3,178 项通过、4 项超时、22 项忽略。

合并前的 Chrome 回环复验通过。WP-05 覆盖直连 TCP、已登记 Unix 网关和未登记 Unix 网关，WP-04 覆盖已登记回退的真实回复。合并版的打包进程一度停在 macOS 动态加载器 `_dyld_start`。主机恢复后，用逐字节相同的 `xtask` 二进制副本完成 macOS tar 打包。解包后二进制和整个管理台资源目录逐字节一致，使用解包后的 `fgate check` 校验通过。

合并版解包制品通过 Chrome 回环验收。

- WP-05 在直连 TCP、已登记 Unix 网关和未登记 Unix 网关分别检查 20、20、18 个 API 响应。权限符合预期，预检未改写配置。
- WP-04 在直连 TCP 发送一次回退 POST（200）、三次入口或显式状态 GET 和一次确认提议 GET。没有打开 WebSocket，原配置字节恢复。Unix 网关未发送写请求。独立夹具验证了同一候选的状态核对与 403 后清除引用。
- WP-67 只改变源文件修改时间时没有发送改名 POST。普通文件与目录成功改名各执行一次 POST 并刷新一次清单。目标冲突返回 409 且保留原内容，只读账号收到 403。
- WP-31 和 WP-17 在两种入口各检查 18 个 API 响应。53 条证书分成 50 和 3 条两页，2 条需续签、1 条需续签且签发不可用、1 条过期。管理员每个入口仅请求一次诊断并读取到 27 个模块，只读账号收到 403。两项本地筛选均未增加请求。

上述浏览器夹具没有外部请求或前端异常。

语言检查覆盖 12 个键。合并前候选分支的相同本地化实现，在全语言和仅简体中文构建中分别通过 7 项目录测试和 1 项性能告警相关测试。

上一轮交付提交 `6fbfda1` 的远端 CI 通过 14 个作业，共 15 个。供应链作业因既有的 `RUSTSEC-2023-0071` 失败。[上一轮 CI](https://github.com/houseme/ferrumgate/actions/runs/46718071373)

### 2026-12-02 演示边界与按需配置

以 `b48902f` 为基线在隔离工作树完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，状态表的 486 处验收引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，18 个启动后台任务。

`b48902f` 的工作区 Test 步骤被取消，后续离线 API 目录、Rustdoc 和 Pebble 回环均跳过。管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46719002675)

### WP-05 转发批量预检复核配置原稿

批量启用端口转发完成试绑并释放临时套接字后，以常规文件流式读取再次核对最初已保存配置的精确字节。发现配置变化时返回固定 409，丢弃该次预检结论。此路径不写入配置。

### WP-07 与 WP-85 已保存管理访问配置

管理员运行参数面板通过现有设置读取，展示已保存的管理 HTTP 和 HTTPS 监听地址、仅内网访问、强制 HTTPS 及各字段生效规则。地址文本只接受语法有效的形式，空值按原默认或未配置状态展示。读取不试绑或应用配置。

### WP-09 与 WP-17 演示日志导出边界

演示模式拒绝系统、Web 服务、证书和端口转发的日志导出，普通日志预览继续使用现有读取规则。真实进程回归覆盖系统日志导出、上传恢复预检、挂载改名和上传、通知渠道写入的拒绝，以及普通日志预览。

### WP-17 与 WP-85 公网地址缓存按族状态

管理台从既有手动公网缓存读取中区分 IPv4 和 IPv6 的三种状态：暂无记录、已有缓存、上次刷新未取得地址。界面只使用地址是否存在和相应错误键是否存在，省略实际地址和错误原文。读取缓存无需发起出站请求。

### WP-31 与 WP-32 续签配置与签发器状态

管理台从现有证书响应分别展示证书有效期、续签原因、自动续签配置和目录签发器可用性。续签策略沿用单独的显式读取。刷新期间及连接错误、429 或 5xx 后保留并标记对应的成功快照，401、403、404 或无效响应清除该快照。

合并后，证书清单继续由 `GET /api/ssl/certs` 提供，续签策略通过 `GET /api/ssl/settings` 按需读取。页面保留四项独立状态，并提供带计数的全部、需续签、需续签且签发不可用、过期筛选。筛选可与文本组合，切换后返回第一页，每页最多 50 条。判定签发不可用须同时满足明确开启自动续签且明确无签发器。切换筛选不发送请求。

### WP-40 与 WP-82 DDNS 按需时间默认值

DDNS 设置页在用户点击读取或刷新时，通过现有 `GET /api/ddns/defaults` 展示检查间隔和下限、强制同步间隔、HTTP 超时及 Webhook 超时。界面只使用数值字段，省略返回中的 URL。失败时撤下旧结果，操作无需修改设置或执行探测。

### WP-67 与 WP-84 本地挂载根单文件上传

管理员从当前已读取的可写本地根清单选择单个文件。仅在响应提供有效 `uploadMaxBytes` 时开放上传，服务端按平台、同设备暂存及可写条件报告上限。显式确认后，以浏览器 File 直接作为请求体，向既有 `POST /api/storage/files/{key}/upload?path=…` 发送 `application/octet-stream`。目的地使用经校验且编码的文件基名，沿用原子无覆盖发布。只有 HTTP 201、成功标志及路径和文件长度精确匹配时才刷新当前根一次。结果不明时要求显式重读。

### WP-68 与 WP-84 启用通知规则匹配预览

管理员从通知规则清单选中稳定键合法的已启用规则，可选已有事件与固定级别，显式调用 `POST /api/notify/rules/{key}/preview`。界面核对响应回显的事件和级别后显示匹配或未匹配。切换选项、规则或刷新清单时清除旧结果。预览只计算规则条件。

### 本轮集成验收与体积

在 arm64 macOS 使用 Rust stable 1.100.1。管理台 216 项宿主测试、Wasm 全目标严格 Clippy 和正式锁定离线发布构建均通过。合入 `f8e78ad` 后，八个功能补丁保持一致，管理台构建的 65 个输入文件逐字节一致。同期依赖、证书单项操作、审计夹具及工作流说明已保留。

正式制品原始 Wasm 为 4,246,807 字节，gzip 为 1,325,670 字节。与 `b48902f` 的同工具链 gzip 制品相比增加 30,926 字节（2.39%）。根目录上传沿用浏览器 File 请求体，页面不整档物化。仅明确支持的可写根清单执行已有许可内的能力检查，查询与预览没有引入自动请求。生产吞吐和延迟仍待实测。

首轮并行的原生全量测试在网络工具 ping 用例停滞后停止。已产出 2,289 项通过、9 项失败、9 项忽略，失败表现为超时或连接重置。演示用例以同一二进制单独复跑通过。合流版锁定离线编译、原生全目标严格 Clippy 通过。串行定向的 `fgate`、转发、存储、备份、离线目录、管理回环、面板和登录共 67 项全部通过。首轮失败的 9 项均在合流版本单独或串行复跑通过，包含演示进程退出和权限边界。这次本机全量工作区门禁仍待完整重跑。

Chrome 通过正式制品和实际本机管理程序验证已保存的管理监听与内网约束、DDNS 按需时间默认、通知规则匹配预览以及可写根目录上传。选择文件和选择预览条件均未触发请求。确认上传发起单次 POST，回执匹配后根清单仅刷新一次。通知预览发起一次纯检查。

### 2026-12-02 运行配置核对与管理查询

以合并基线 `d40845c` 继续推进，保留 `ba49f07` 的演示模式边界、已保存管理访问配置、公网缓存按族状态、证书状态和按需运维能力，以及 `f0be90e` 已验收的候选回退复核、转发批量预检、续签筛选和根条目改名。

### WP-05 转发预检冲突后重新读取规则

既有批量启用预检返回 409 时，管理台清除先前读取的停用规则清单及已选项。管理员须显式重新读取并重新选择，才能再次预检。界面不自动重读或重发请求。连接错误或其他状态保留现有选择。整个预检沿用原权限及来源规则，不保存配置。

### WP-07 与 WP-14 已保存停用模块与当前状态对照

管理员可显式读取 `GET /api/system/settings` 中的 `disabledModules`，再用 `GET /api/status` 的模块清单核对。页面只列出运行中却已配置停用、当前停用但未在设置中列为停用的已编译模块。比较验证模块标识、状态和清单上限。读取失败或数据不完整时提示无法对照。普通运行参数读取不附带状态请求。结果用于区分已保存设置与当前状态，不推断模块停用原因，也不修改设置。

### WP-09 与 WP-85 按已读取级别导出日志

管理员成功读取固定来源的所选级别后，页面按相同来源和级别生成同源 CSV 和 JSONL 下载链接，使用现有 `exactLevel`。已成功读取全部级别时沿用原导出链接。切换尚未应用的级别、读取中或快照已失效时隐藏导出。下载查询覆盖对应来源及级别的保留日志，下载不使用预览的条数上限，仍受原有导出限制约束。演示模式仍禁止导出。

### WP-10 与 WP-68 默认性能告警结束本地化

默认性能告警结束通知为生产 `PerfRecovered` 事件提供九种非源语言的标题、正文及五种结束原因译文，覆盖触发条件解除、请求量不足、规则修改、停用与删除。仅在原默认描述、默认模板和完整的生产参数结构成立时启用。存在指标元数据时，正文可显示规则名称和指标，否则只显示结束原因。新正文省略内部规则键、对象及扩展字段，原自定义或旧事件模板继续沿用。

### WP-11 与 WP-85 OpenAPI 传输方式筛选

OpenAPI 目录在已有成功快照上增加本地传输方式筛选。正数 `x-upload-max-bytes` 优先归为上传，其余由 `x-stream` 的真值、假值或缺失分别归为流式、普通或未声明。分类只取实际规范声明，不通过路径猜测。传输方式可与其他筛选组合，变更回到第一页，一键清除也复位。操作不重新加载规范。

### WP-17 与 WP-85 公网缓存最近查询时刻

管理员及只读账号可在同一次显式 `GET /api/system/public-ip` 缓存读取中看到最近查询的 UTC 时刻。界面校验日期与 UTC 偏移，省略缺失或无效的 `checkedAt` 并显示未记录，IPv4 和 IPv6 的原有状态可独立显示。读取不发起查询，不展示公网地址或错误原文。

### WP-70 与 WP-85 备份保留候选筛选

生效策略和已保存策略的预览结果分别保留本地筛选及分页状态。可按归档名称及加密格式筛选，格式取已通过原有校验的 `.zip` 与 `.zip.enc` 文件名。变更筛选回到第一页，每页最多 50 条并保留最旧优先顺序。筛选结果显示匹配数量，原总字节数仍覆盖整批候选。筛选与翻页不发请求，管理员下载继续使用原入口。

### 本轮实现验收

233 项管理台 Rust 宿主测试与 Wasm 严格 Clippy 通过。macOS 和 Linux x86_64 严格 Clippy、macOS 和 Linux x86_64 无默认特性编译、严格 Rustdoc、15 项离线 API 检查、格式、工作流静态检查和模块清单检查均通过。

本地化检查覆盖 20 个键。两项性能告警结束模板测试通过，全语言及仅简体中文构建各通过 7 项语言目录测试。

原生全量工作区测试在 macOS 动态加载器 `_dyld_start` 反复停滞后中止，已完成 183 组，记录 2,741 项通过、2 项断言失败及 9 项按既有条件忽略。全量编译开始时译文仍在调整，两条断言使用了旧编译产物。用最终译文重新编译并完整运行两个受影响 crate，共 111 项通过、0 项失败、1 项忽略。STUN 客户端用逐字节相同的测试二进制副本独立复跑通过 7 项，之后 STUN 通知与路由套件启动仍停滞。剩余全量用例留待远端 CI 校验。

Trunk 正式发布构建通过。Wasm 原始大小为 4,438,927 字节，gzip 为 1,390,175 字节，均低于 16 MiB 单文件上限。与上轮已验证的 1,345,905 字节 gzip 制品相比增加 44,270 字节（3.29%）。实际 macOS tar 解包后二进制和全部管理台资源与源文件逐字节一致，解包后的 `fgate check` 通过。

从归档解包制品运行 Chrome。直连 TCP 和 Unix 网关各检查 26 个同源 API 响应，无外部请求或前端异常。变更尚未应用的日志级别时，导出链接隐藏且不发请求。显式读取后，实际 WARN CSV 与 JSONL 均为 2 条，ERROR JSONL 为 42 条，预览仍最多显示 25 条。每次下载只发一次 GET。匿名请求返回 401，只读账号没有导出控件，仍可访问其权限内的脱敏响应。证书清单在两类会话下均显示 53 条，分为 50 和 3 条两页。需续签、需续签且签发不可用、过期计数分别为 2、1、1，本地筛选未额外发请求。

转发预检场景分别在直连 TCP、已登记 Unix 网关和未登记 Unix 网关检查 22、20、18 个 API 响应，零前端异常。直连夹具注入一次 409 后，旧规则、结果和提交入口消失，没有自动 GET 或 POST。显式重读后选择仍为空，重新选择后的真实预检返回 200。原生测试另行触发并验证了配置变动导致的 409。已登记 Unix 网关验证实际占用和空闲端点，未登记 Unix 网关及只读账号收到 403。

### 2026-12-02 运维筛选与配置预检

以 `ba49f07` 为基线在隔离工作树完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，状态表的 504 处验收引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，18 个启动后台任务。

`ba49f07` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46727601887)

### WP-05 批量转发候选方法校验

对批量启用端口转发的候选路径 `/api/portforward/rules-enable`，管理预检在进入专属探测与阻塞预算前，以固定 400 拒绝非 `PUT` 候选。有效候选继续使用已有权限、试绑和配置原稿复核。

### WP-13 与 WP-85 API 令牌权限域筛选

令牌清单对已加载的授权元数据提供精确权限域和读写能力筛选。空域不限制，`*` 可匹配全域授权，域和能力须来源于同一授权条目。写权限计入相应域的读取能力。筛选只读取已有元数据，并提示因授权条目截断造成的不完整结果。实际端点权限仍由请求时的服务端规则决定。

### WP-31 与 WP-32 证书来源及到期筛选

证书清单按精确来源及到期状态筛选，可与关键词叠加。状态区分未到期、尚未生效、过期和未知，0 天仍属于未到期，旧响应缺少剩余天数时归入未知。变更条件回到第一页，刷新保留条件并收拢页码。筛选复用已有元数据，实际部署状态仍由相应运行入口判断。

合并后，来源、到期、续签和关键词可以独立组合。过期只在到期筛选及其计数内，续签筛选保留需续签和需续签且签发不可用及各自计数。ACME 配置标识仍最多展开 6 项，与已签发 SAN 分开。每页最多 50 条并保留原快照刷新及页码调整规则，筛选和展开均复用已读响应。

### WP-40 与 WP-82 DDNS 已保存任务分组条件修改

`PUT /api/ddns/tasks-group` 可对单一任务键附上 `expected`，包含已保存的名称、备注和分组三个原值。服务端在已有配置版本比对路径核对规范化的原值，失配或键歧义返回 409。旧客户端省略 `expected` 时沿用原批量契约。管理台管理员从已保存摘要核对并显式确认新分组。提交后清除旧可写摘要及保存清单，冲突或结果不明时要求按同键重读。

### WP-62 与 WP-84 Cron 排程预检结果核对

管理台沿用按需 `POST /api/cron/parse`，展示计算参考时刻及用户提交的 IANA 时区，未指定时显示活动调度时区。回执最多列出五个规范 UTC 时间，须严格晚于参考时刻并递增，`nextRun` 须与首项一致，兼容空结果。首项明确标为下次触发。

### WP-63 与 WP-64 文件服务保存及运行模式对照

FTP、FTPS 和 WebDAV 的已保存策略面板从同一次现有设置读取中取得窄化的运行状态及传输模式。服务运行且两侧模式均已知时显示一致或不同。旧响应缺少运行状态时仍展示保存策略。读取省略路径、监听、凭据和原始错误，无需额外获取状态。

### WP-71 单次 ICMP 交换时限

无特权 ICMP 套接字设为非阻塞后连接，随后发送和收包共用一次超时。Ping 与端口探测回归使用明确受拒的回环目标，分别验证拒绝发生在发送或连接前。生产诊断路由继续沿用现有入口。

### WP-85 与 WP-94 发布缓存状态区分

系统页独立展示最近检查结果、已缓存版本对比及有效 `autoCheck` 策略。刷新失败后保留上次成功的版本数据并标明，旧响应缺少自动检查字段时显示未报告。手动读取继续使用原只读缓存接口。

### 本轮集成验收与体积

在 arm64 macOS 使用 Rust stable 1.100.1。回环 Ping、LAN 扫描和端口探测的 8 项定向用例全部通过，拒绝列表用例未发送探测。222 项管理台宿主测试、Wasm 全目标严格 Clippy、正式锁定离线发布构建及格式检查通过。

Chrome 通过真实本机管理服务验证 DDNS 仅在确认后发送一次写请求，请求包含当前任务的原名称、备注和分组，读回保存值与新分组一致。Cron 预检验证 UTC 起算点、提交时区与下一次触发。令牌筛选用脱敏夹具验证同一授权域上的读写匹配及无额外请求。

正式制品原始 Wasm 为 4,282,824 字节，gzip 为 1,337,729 字节。相同工具链的 `ba49f07` gzip 基线为 1,325,670 字节，增加 12,059 字节（0.91%）。列表筛选复用已加载数据，生产吞吐和延迟仍待实测。

本机完整工作区的锁定离线测试构建通过。串行首轮已记录 94 项通过，包含真实 DDNS 管理接口回归。网关测试进程随后停在启动阶段，因此停止该隔离进程并试用同字节的临时测试副本。完整工作区结果仍待取得。


### 2026-12-02 管理导航与配置可见性

以 `1d02865` 为基线在隔离工作树完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，状态表的 520 处验收引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，18 个启动后台任务。

`1d02865` 的工作区测试、离线 API 目录、严格 Rustdoc、Pebble 回环、管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体均通过。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46734735747)

### WP-05 单规则转发启用预检

已有单条 `PUT /api/portforward/rules/{key}/enable` 的启用候选接入原批量 TCP/UDP 候选端点试绑，并沿用共享探测预算和试绑后的配置原稿复核。原访问路径风险继续附在预检结果中。预检只评估候选。实际保存仍走独立请求。

### WP-08 与 WP-85 管理审计保留记录搜索

管理员可显式提交最多 128 个字符且不含控制字符的关键词 `q`，与现有类别及 UTC 日期条件共同查询保留记录。刷新复用已提交的搜索，后端按现有审计接口查询和计数。页面另行保留仅在已加载样本内匹配的搜索，两种搜索范围分别标注。

### WP-10 与 WP-80 管理导航语言

管理台导航和语言选择器提供简体中文及 English，覆盖 23 个路由的静态导航标签。选择在浏览器本地记忆，存储值无效或不可用时回退简体中文。切换仅重绘导航及选择器，无需请求服务。业务页面译文仍按现有进度交付。

### WP-34 与 WP-82 已保存转发默认策略

转发页显式点击读取或刷新时，通过现有 `GET /api/portforward/settings` 显示已保存的模块开关、TCP 限额、目标与首次数据超时、UDP 空闲时间及总预算。单来源限额为零时按规则连接上限的一半且至少为一解释。界面只展示配置策略，运行状态由各自的读取入口负责。暂时读取失败保留上次快照，权限或无效响应清除。

### WP-40 与 WP-82 管理台创建停用 DDNS 草稿

管理员可填写固定任务键、名称及现有允许的提供商标识，核对后显式调用 `POST /api/ddns/tasks` 创建停用草稿。只发送这三个字段，回执须匹配提交键才提示保存。冲突或结果不明时使用同键手动核对。界面撤下旧可写摘要及保存清单，活动快照继续沿用原读取。

### WP-66 与 WP-84 File Browser 实例详情

管理台在已读取实例清单的当前页提供显式详情。通过验证实例键，展示配置开关与进程状态的差异、重启次数、配置认证模式及 WebDAV 启停。缺失字段照原缺失处理。换页或刷新清除当前详情。详情复用已加载数据，省略账号、令牌、路径、PID 和原始错误。

### WP-72 与 WP-84 网络唤醒详情快照一致性

全局策略与单设备配置就绪状态分别在用户操作时读取，两种读取串行。发现当前策略与旧设备结果冲突时，撤下旧结果并提示手动重读。全局读取返回 401、403 或 404 时清除设备选择。暂时读取失败不把旧快照显示为新结果。读取仅用于查看配置就绪状态。

### WP-95 Windows 服务安装预览

Windows 的 `fgate service install --dry-run` 复用实际安装的参数验证和引用规则，输出预计的 SCM 注册声明、目录 ACL 和失败恢复配置。预览只输出文本，实际 SCM 注册和文件变更由正式安装路径执行。Windows 实机安装仍待验证。

### 本轮离线与回环验收

在 arm64 macOS 使用 Rust stable 1.100.1 执行完整的锁定离线工作区串行测试，3,182 项通过，22 项按既有条件忽略。

端口转发占用端点的后台回环测试、服务 CLI 测试及 231 项管理台测试通过。Windows MSVC 目标的 `fg-service` 全目标交叉检查通过，Unix 专用管理器测试已按平台限定，调整后服务模块 31 项测试通过。管理与服务模块的严格 Clippy、管理台 Wasm Clippy、离线发布构建、工作区和管理台格式、工作流检查及 Git 差异检查通过。

使用隔离配置在 Chrome 验证了导航语言记忆、审计关键词查询、停用 DDNS 草稿确认持久化、按需读取转发策略、File Browser 详情复用清单以及模拟出站策略变化后失效的唤醒就绪详情。浏览器观察到语言切换和 File Browser 详情打开各自不增加请求，唤醒策略刷新不触发设备唤醒。

与 `1d02865` 的同工具链离线构建比较，发布 Wasm 从 4,282,824 字节增至 4,376,576 字节（+2.19%），gzip 从 1,337,729 字节增至 1,367,848 字节（+2.25%）。本轮未测生产数据面吞吐或延迟。


### 2026-12-02 运维详情与只读对照

以 `735545e` 为基线在隔离工作树完整复核 90 份 Markdown、79 个工作包和 27 个模块。主计划与本地索引逐项一致，状态表的 534 处验收引用均有效。状态为 5 项完成、61 项部分实现、6 项通过本地回环验收和 7 项通过组件验收。119 条显式依赖展开 WP-84 的编号区间后为 131 条，两种口径均无环。24 个可选模块接入生产管理面，18 个启动后台任务。

复核 `735545e` 时，管理台、可选特性隔离、模块检查、格式、Clippy 和 7 个构建变体已通过。工作区 Test 仍在运行，离线 API 目录、Rustdoc 和 Pebble 回环尚未开始。供应链作业仅报告 `RUSTSEC-2023-0071`，依赖限制、许可与来源检查通过。[CI](https://github.com/houseme/ferrumgate/actions/runs/46740334416)

### WP-05 与 WP-34 管理台单规则转发预检

管理员可从已读取清单选择键合法且唯一的停用规则，显式调用同源 `POST /api/system/access-path/check`。请求只包含已有单条 `PUT` 启用候选，一次最多一个在途请求。界面仅显示绑定不可用项数量及访问路径变更风险，省略地址和错误原文。刷新清单清除旧结论，冲突时提示刷新。预检只评估候选。

### WP-11 与 WP-85 API 目录传输声明筛选

管理台按已有 OpenAPI 的 `x-stream` 和 `x-upload-max-bytes` 分为流式响应、限额上传、同时声明两者及无相关声明四类。该条件与原有筛选组合，使用已加载目录。标签表达规范声明，筛选无需执行接口或重新读取。

### WP-40 与 WP-82 DDNS 草稿公开配置核对

停用草稿保存成功、冲突或回执不明时保留最后一次公开提交。管理员通过原按键读取手动核对同一任务。界面仅比较名称、提供商、停用状态及记录数是否为零，一致时显示核对结果，失配时只列差异字段名称。读取由显式操作触发。

### WP-60 与 WP-84 Docker 容器标识及创建时间

容器详情显示已核验的完整容器标识，并从同一完整标识的已加载清单读取关联镜像 SHA-256 和创建时间。镜像摘要须符合规范，创建时间显示为 UTC，缺失或无效内容显示未提供。界面复用已有详情与清单请求。

### WP-62 与 WP-84 Cron 单任务详情

从已读取的任务清单按需打开单任务详情，查看任务类型、安全分组和下次触发。已有下一次 UTC 时间须通过格式核验，停用、未安排和无效时间分别显示。执行记录按最新优先显示最多 20 条，详情直接使用已有任务响应。

### WP-67 与 WP-84 已保存挂载名称和分组筛选

已读取的本地挂载清单可在浏览器按名称或分组查找，与仅显示未加载的条件组合。保持原响应顺序，每页最多 50 条。改动条件回到第一页，手动重读保留筛选。最多 128 字符的关键词只匹配展示名称和分组，不随请求发送。

### WP-69 与 WP-83 告警规则触发条件

性能页在现有告警规则清单显示已声明的比较符、有效阈值与指标单位。页面以读取到的元数据为依据，缺失或不识别的内容按原缺失提示处理。

### WP-70 与 WP-85 备份保留候选对照

生效策略与已保存策略的两次显式保留预览均成功后，按精确归档基名去重，显示仅生效、仅已保存及共有的数量。界面标记两份结果来自独立读取。读取中、失败或重读已保存策略时隐藏旧对照，复用两份已加载结果。

### 本轮定向测试与回环验收

Rust stable 1.100.1 锁定离线测试中，管理台 240 项通过，转发、DDNS、备份和计划任务后端的 8 项定向集成测试通过。管理台 Wasm 严格 Clippy、离线发布构建、工作区和管理台格式、工作流检查及 Git 差异检查通过。

Chrome 使用真实本地实例验证三个流程。管理员预检停用转发规则时发现回环端口占用，只向预检端点发出候选请求，刷新清除结果。按传输声明筛选实际 OpenAPI 目录时没有重新加载目录或访问所列操作。确认创建停用 DDNS 草稿后，界面仅在点击重读时读取同一任务并确认四个公开字段。

相对 `735545e` 的同工具链离线构建，发布 Wasm 从 4,376,576 字节增至 4,438,265 字节（+1.41%），gzip 从 1,367,848 字节增至 1,390,229 字节（+1.64%）。本轮改动集中在管理台，未测生产吞吐或尾延迟。

### 2026-12-02 同端口传输与运行验证

以 `f8e78ad` 为整合基线核对 90 份 Markdown、79 个工作包、27 个模块和 131 条展开后的依赖。5 项完成、6 项有本地运行或回环验收、7 项有组件和本地验收、61 项部分实现。通用批量应用、监听拓扑热变更、目录 ACME 实际签发和运行时可信发布校验仍有缺口。

### WP-05 Web 监听批量启用预检

管理 access-path 预检支持现有 `PUT /api/webservice/listeners-enable` 候选。预检使用保存时的批量编辑规则、活动拓扑校验和启动地址投影，并与端口转发共用试绑逻辑。只试绑此次新启用的 TCP 端点，已启用端点无需重新绑定。回环覆盖精确地址占用、未知键及停用最后一个监听器。预检保留原配置、历史和已运行的站点，批量执行和确认仍待接线。

### WP-17 单次后端连通性探测

受保护的探测接口按输入选择一次 TCP 连接或一次 HTTP(S) HEAD。HEAD 直接使用连接池并采用既有可信 TLS，跳转响应原样作为状态结果返回。失败归类保持固定，响应不含上游正文或响应头。IPv6 地址使用明确的括号形式。真实回环以 302 验证仅建立一次 TCP 连接并只发送一次 HEAD。

### WP-21 同端口明文与 TLS

目录 TLS 监听器可显式指定 `plainHttp: "redirect"` 或 `"serve"`。旧布尔 `true` 对应跳转，`false` 和空值保持关闭。启用时按 TCP 首字节区分 TLS 和明文，受原连接期限与排空约束。明文跳转复用已匹配站点的同 authority 目标，GET/HEAD 返回 301，其他方法返回 308。未知域名和断开站点保持原语义。固定拓扑 SIGHUP 可更新模式，其他业务监听与 TLS 无需重启。

### WP-32 目录 DNS-01 参数预检

目录离线预检覆盖 DNS-01 的合法域名标识、重复规范化、提供商及凭据结构、解析器、传播期限和签发网络设置，并复用已有邮箱、配置档和 EAB 参数校验。迁移中待补机密仍可通过结构检查，错误不显示机密原值。回归使用未接受连接的本机 CA 夹具。目录签发和订单恢复仍待生产接入。

### WP-40 忙时合并 STUN 同步

同一 DDNS 任务只有一轮在执行。调用提供商期间收到多个引用的 STUN 映射事件时，合并为一次待处理同步，重新读取最新配置和映射。任务级唤醒避免全局唤醒开销，后续执行保留失败退避。阻塞提供商夹具验证只写入原映射和最新映射。

### WP-50 受保护手工封禁

`POST /api/guard/bans` 要求 `guard:write`，接受明确来源目标，默认 24 小时并支持永久封禁。创建与解封共用一个写入名额，并沿用已配置的数据面消费者、审计与批量持久化。规范化后的范围覆盖回环或启动配置的受信代理时拒绝，包含 IPv6 网段及 IPv4 映射形式。回环验证权限、重复永久封禁、保护规则、审计及重启保留。

### WP-62 计划任务显式 DoH

Cron HTTP 的自定义解析器可使用 `doh@主机` 或明确的 HTTPS 地址，DoH 通过可信 TLS 和 HTTP/2 发送 DNS 请求。命名的 DoH 源可由系统 DNS 引导解析自身地址，引导范围和等待有上限。任务地址继续使用配置的解析器，实时出站限制在引导前生效。过滤会输出 DoH 请求 URI 的 Hickory 调试与跟踪事件。回环 TLS 夹具验证不可信证书被拒及缓存复用。IPv6 字面量 DoH 地址仍待接入，命名服务可经 IPv6 访问。

### WP-93 可选标签制品签名

只有 `v*` 标签推送且配置独立可信公钥时，发布工作流才运行安装包签名。签名任务按同一次运行的精确制品 ID 下载，并验证摘要，再为 13 个安装包生成和验证独立签名清单。手动和验证构建保留未签名制品。工作流签名步骤在临时密钥环境演练，覆盖缺失制品、公钥不匹配及凭据暂存清理。真实标签发布、升级端信任注入及镜像签名仍待验。

### 同端口这一批的验证范围

共享产物在复验时被另一构建替换，另有部分旧用例在主机繁忙时超时。改用完全独立的中间和可执行产物目录后，Web 监听预检的精确占用地址回环和 4 项 Guard 回环通过。修订的探测夹具使用保存的管理会话，独占产物通过单次 HEAD、同端口传输和离线 DNS-01 预检。

以 `9c96f50` 为底座的工作区全量通过 3,187 项，22 项按既有条件忽略。锁定编译和严格 Clippy 使用 Rust stable 1.100.1、arm64 macOS。保留 `b48902f` 已验的管理台根条目改名及发布体积方案。整合版 207 项管理台测试和 Wasm 严格 Clippy 通过。本轮提交不改变管理台源码或 UI 构建器，主线已记录发布 Wasm 为 4,156,597 字节。生产吞吐和尾延迟仍待实测。

经过主线锁定依赖更新之后，继续复验受影响的双协议监听、预检、管理回退、DDNS、Cron、Guard、离线 API 目录和签名制品。真实远端 ACME 签发、启用发布密钥的实际标签运行及生产压测仍待验。

### 2026-12-02 运行边界与模块交付

从主线 `ba49f07` 与同端口交付 `1a6a64d` 复核 90 份 Markdown、79 个工作包和 27 个模块。按生产入口、组件证据与缺失验收更新状态。5 个工作包已完成，6 个通过本地运行或回环验收，7 个通过组件验收，61 个部分实现。

### WP-05 Web 预检复核配置原稿

`POST /api/system/access-path/check` 对 Web 监听批量启用候选试绑后，再按原始字节核对已保存配置。同长度替换也返回 409。端口转发保留同一复核，共用试绑过程中只绑定新增套接字。预检不增写历史。

### WP-06 启动配置应用体积预检

使用 `fgate --apply` 或 `FERRUMGATE_APPLY_DIR` 时，读取每个 JSON 文件沿用存储的 64 MiB 单文件上限，补齐的末尾换行计入最终体积。发现超限或无效 JSON 时在发布前停止。回归检查恰好达到原始上限但仍需补换行、以及源文件已经超限的情况，前序文件和历史保持原样。

### WP-17 Linux 进程状态读取

Linux 下诊断和指标使用的完整进程统计从一次 `/proc/self/status` 读取获取 RSS 与线程数。管理状态接口的单字段采样仍只解析 RSS。macOS 实时 RSS 仍待接入。

### WP-27 目录代理有界 gzip

目录反向代理可显式设置站点 `"compression":{"enabled":true}`。客户端协商 gzip 后，响应体已知大小为 256 字节到 64 KiB 的可压缩 HTTP/1 上游成功响应可转换。最多 8 个并发候选，预读与等待编码共用 20 毫秒期限。预读超时会先重放此前接收的字节，再继续原始传输。编码超时则发送完整原始响应。只有 gzip 更小才替换响应。身份、条件请求、范围、升级、转换限制、签名、Cookie、已编码响应和事件流保留原语义。保留既有 `Vary` 值并补充实际协商字段。

### WP-34 目录 UDP 共享会话预算

`portforward.json` 的 UDP 监听器共用 `settings.max_udp_sessions`。零或省略使用 1024，超过 4096 的配置可读且运行时按 4096 执行。池满时丢弃新会话的数据报。已有会话沿用原路径，结束后归还名额。兼容显式的每监听器上限，旧 TOML 保留既有设置。只有生效预算变化时需要重启。

### WP-40 STUN Webhook 独立投递

显式启用且模板引用映射的 DDNS Webhook 可在相应 STUN 规则变化时投递，即使 DNS 记录未引用该规则。规则名和键均可匹配，支持 JSON 对象中的替换变量。每个任务保留最多一个待处理记录触发和一个待处理 Webhook 触发，执行前重新读取配置和映射。同轮至多投递一次，单独的 Webhook 不执行 DNS 探测或重置提供商退避，仍受实时出站策略约束。

### WP-50 受保护防护自检

显式启用的 Guard 提供 `GET /api/guard/selfcheck`，要求 `guard:read`。接口返回策略概要、容量、拒绝数和持久化计数，可区分仅内存、启用持久化但未写入和读写异常。复用两路管理读取名额。结果不包含本地路径，调用不触发防火墙命令。

### WP-70 加密备份上传预检

Unix 管理员会话可向 `POST /api/system/restore/preflight` 上传加密归档，通过单个 `X-Backup-Password` 请求头提交最多 512 个 UTF-8 字节。沿用 64 MiB 上传上限、单路工作名额和 scrypt 预算。无权限和演示会话在处理请求体前被拒。校验只返回摘要或脱敏差异。真实恢复写入和远端目标仍待接入。

### WP-17 与 WP-80 首次使用场景选择

首次启动时，管理台在引导状态明确等待场景选择时提供记录和跳过操作。提交前重新核对引导状态，处理其他会话已完成的情况。操作沿用现有管理员接口，只记录引导进度。场景到模块设置的应用仍待接入。

### WP-92 使用显式模板打包 fnOS

`cargo run --locked -p xtask -- package fpk` 接收 `--binary`、`--version`、`--target` 与 `--out`。提供完整 fnOS 项目的 `--template-dir`、指向 fnpack 1.2.3 的 `--fnpack`，可选 `--admin-ui-dir` 加入已验证的管理台制品。仅在有独立可信摘要时用 `--fnpack-sha256` 显式替换固定摘要。工具在隔离目录运行，生成非空常规安装包后才替换目标。

使用经摘要校验的真实 fnpack、临时模板和占位二进制生成 x86 及 ARM FPK，解包检查原始和 gzip 管理台资源并运行 `fgate check`。内置生命周期模板、发布流水线和 fnOS 真机安装仍待验收。

### 运行边界本地验收

在 arm64 macOS 使用 Rust stable 1.100.1。工作区格式、全目标严格 Clippy、核心 feature 构建和工作流检查通过。实际进程回环覆盖代理 gzip、慢响应原样回放、UDP 共享会话池和加密上传预检。最终代码通过 TOML 与同目录 JSON 合用的旧容量核算回归和 10 项 UDP 端到端测试。状态索引的 79 行与主方案一致，131 条展开依赖无环，522 处验收引用可定位。

管理台通过 218 项宿主测试、Wasm 严格 Clippy 和正式发布构建。Chrome 直连全新实例，验证初始改密后的场景多选、跳过以及另一会话已处理时的重读。发布 Wasm 为 4,266,667 字节，gzip 为 1,333,512 字节，较 `ba49f07` 同工具链归档增加 7,842 字节。生产吞吐与尾延迟仍待实测。

两次工作区全量测试均报告现有 FRP 安装夹具的本机可执行探测失败，分别发生在 frps 和 frpc。相应安装路径未被本轮功能修改。

### 2026-12-02 控制面边界与运行指标

从 `af71810` 主线与 `31c83d3` 交付复核 90 份 Markdown、79 个工作包和 27 个模块。功能实现与运行验收记录在各工作包。5 项完成，6 项通过本地运行或回环验收，7 项通过组件验收，61 项部分实现。

### WP-04 启动回退同步重试

已登记的守护设置回退若在发布归档后未能同步目录，下次启动会核对精确归档字节或原始缺失状态。匹配时先同步配置目录，再移除回退记录，并保留原回退原因。注入失败回归同时覆盖有原文件和原文件缺失。

### WP-05 批量预检约束请求方法

Web 监听和端口转发的批量启停候选只接受 PUT 语义。管理员在正式预检入口提交其他方法会收到 400。校验在获取试绑名额前完成。

### WP-23 目录代理上传读空闲

目录反代可设置 `clientIdleReadSecs`，接受 0 到 3600 秒，零值沿用原路径。读取流式上传时只在等待客户端下一帧时计时。已知长度不超过 256 KiB 且用于上游重试的缓冲上传复用逐帧期限。超时返回 408，并中止上游未完成的请求体。HTTP/1.1 关闭本连接，HTTP/2 保留同连接其他流。上游总等待期限独立生效。

### WP-34 已保存的 UDP 启动预算

`GET /api/portforward/settings` 原 JSON 保持兼容。响应头 `x-ferrumgate-saved-udp-max-sessions` 为已保存值，`x-ferrumgate-saved-udp-startup-limit` 为同一配置投影的启动上限。零值投影为 1024，超过最大值投影为 4096。仅保存等效预算时不新增重启提示。此处的投影不读取活动监听器预算。

### WP-42 STUN 管理指标

受保护的 `GET /api/metrics` 按需读取活动 STUN 快照。要求 `metrics:read`，指标标签使用规则键，省略地址及名称。暂停出站并清除活动状态后，相应序列从抓取结果消失。真实 NAT 环境与内置转发仍待验。

### WP-52 防护规则运行计数

`GET /api/guard/jails` 为已装配规则提供事件类型、计入次数和实际封禁次数。每条装配规则独立使用原子计数，规则重新装配时重新计算。停用和未支持的规则没有运行计数，响应省略来源地址、日志目标与过滤器。

### WP-63 共享文件服务 单根账号只读策略

`PUT /api/fileusers/{name}/read-only` 要求 `fileusers:write`，接受严格 JSON 的 `readOnly` 布尔值。沿用配置条件保存与历史策略，实际改动在重启后生效。命名挂载依然使用逐挂载策略，批量应用仍待接入。

### WP-17 与 WP-80 确认关闭首次引导

管理台可显式确认关闭引导。取消保留未提交的场景草稿。确认关闭前重读引导状态，如果已被其他操作关闭，界面直接刷新。正式回执通过校验后更新状态，既有场景和清单记录仍可留在配置中。

### WP-93 整目录离线签名校验

Unix 的 `xtask sign verify-dir --dir <目录> --public-key <受信公钥文件>` 可离线验收完整发布目录。先校验规范签名清单，再流式核对所有列出文件的 SHA-256。目录必须平铺且成员完整，额外文件、缺失文件、符号链接及验收期间被替换或改写的工件会导致拒绝。已用临时签名钥验证两份本地 FPK 和一份 tar，加入额外文件时拒绝。

### WP-13 等主线增量

`af71810` 前的主线增量还包括令牌完整权限过滤、证书来源及有效状态过滤、DDNS 条件分组、Cron 预览时刻校验、文件服务当前与已保存 TLS 对照、ICMP 交换超时，以及独立显示手动更新失败与保留缓存。文档和状态索引已同步。

### 控制面本地验收

arm64 macOS 使用 Rust stable 1.100.1。工作区格式、全目标严格 Clippy、状态表与本地索引一致性检查通过。原生正式入口通过 106 项网关测试，包含 HTTP/1.1 流式及缓冲上传空闲超时、分帧续传和 HTTP/2 多流。同时通过 15 项管理 API 文档、22 项 Web 管理、4 项防护、1 项转发管理、2 项 STUN、4 项 WebDAV 及 36 项确认状态测试。

管理台通过 225 项宿主测试、Wasm 严格 Clippy 和正式离线发布构建。Chrome 通过关闭引导的三组新实例回环。发布 Wasm 为 4,313,800 字节，gzip 为 1,350,278 字节。打包和签名共 81 项本地测试通过。生产吞吐、真实网络和系统部署继续按各工作包验收。

前轮 CI 的格式、Clippy、管理台、模块检查和七种构建变体完成。全量测试作业被取消，供应链检查报告失败。[前轮 CI](https://github.com/houseme/ferrumgate/actions/runs/46733285342)

### 2026-12-02 运行接线与查询预算

以 `e154f5b` 与 `1d02865` 的合流为基线。复核 90 份 Markdown、79 个工作包、27 个模块及 131 条展开依赖。状态为 5 项完成、6 项通过本地运行或回环验收、7 项通过组件验收、61 项部分实现。

### WP-04 与 WP-05 管理监听只绑定预检

单管理端口预检与管理 HTTP 守护保存复用只绑定的 TCP 套接字。试绑期间保留端口，检查结束立即释放。回环检查同时验证不能重复绑定、没有连接建立以及释放后可启动真实监听。

### WP-21 目录监听地址族

目录监听器的 `network` 支持 `tcp4` 和 `tcp6`。校验显式地址与地址族是否一致，空地址按该族采用默认地址。TCP6 的启动和批量预检均使用 IPv6-only，允许实际 IPv4 监听绑定同一端口。已绑定监听的有效地址族策略发生变更时需要重启。

### WP-33 目录本机证书部署预检

`fgate check --dir` 会校验已启用证书中显式 `type: local` 的部署目标。目标目录必须为安全的绝对真实目录，不得与配置目录、活动静态站点或其他已启用部署目录重叠。证书名与私钥名允许一起省略或成对指定且名称不同。原有遗留占位条目仍可读取，运行模式将目标错误记为告警并继续使用已加载证书。目录模式的证书发布仍待实现。

### WP-40 与 WP-41 提供商 HTTP 期限

已配置的 DDNS 任务将 `httpTimeout` 应用于 DNS 提供商响应头和响应体的总期限。默认 20 秒，最大 600 秒。不同任务复用连接池。响应体超时时保留已接收到的 429 `Retry-After`。慢响应体和限流回归均使用本地 HTTP 夹具。

### WP-50 CIDR 查询上界

封禁快照按地址族和已有前缀长度索引。IPv4 查询最多 33 次散列表查找，IPv6 最多 129 次，读取不加锁也不申请内存。回归使用 8,192 条不重叠网段，并覆盖旧 CIDR、IPv4 映射和过期边界。生产吞吐和尾延迟另行验收。

### WP-60 容器进程摘要

`GET /api/docker/containers/{id}/processes` 要求 `docker:read`，沿用显式 Unix socket 和既有 4 个读取名额。向 Engine 发送固定列选项并返回 `pid`、`parentPid`、`residentBytes`。整体期限为 3 秒，响应上限为 256 KiB 和 1,000 行。实际临时容器验证 Engine 返回所需三列，管理 API 使用 Unix socket 夹具验证权限、限额和脱敏。可选 API 的两份指纹记录相应路由。

### WP-17 与 WP-80 记录本机自检引导项

管理员可从首次引导手动记录本机自检完成。界面使用已授权的 `network-check` 完成项，重新核对状态并验证写入回执。Chrome 验证真实自检与手动记录、重载恢复，以及其他操作已经写入时跳过重复提交。

### WP-94 升级工件信任接线

升级组件读取构建期独立公钥 `FERRUMGATE_SIGNING_PUBKEY`，校验声明的 Minisign 签名，再按严格格式解析归档校验和。声明签名的下载或校验失败、规范清单重复字段均在请求归档前拒绝。未声明签名的早期发布继续遵守原版本门槛。通过本地临时公钥和归档验收，真实发布的可信钥配置及在线安装路由仍待接入。

### 运行接线验收

arm64 macOS 使用 Rust stable 1.100.1。工作区格式、全目标严格 Clippy、管理 API 快照和状态索引检查通过。定向的网络、DDNS 和 DNS 套件通过 439 项，包括只绑定套接字、提供商慢体、429 退避和大封禁表查询。集成套件通过 107 项网关、15 项管理 API 目录、1 项本机部署预检和 1 项 Docker 管理回环。可移植 API 指纹用同一生产导出剔除两个平台专属存储路由得出，此规则已复现两份基线指纹。

管理台在独占环境通过 226 项宿主测试、Wasm 严格 Clippy、正式离线发布构建和两条 Chrome 直连流程。发布 Wasm 为 4,321,536 字节，gzip 为 1,352,785 字节。签名升级组件通过 16 项测试，另以构建期临时公钥验证默认接线。真实签发、部署、在线安装和生产负载仍按工作包验收。

此前的供应链 CI 在 `cargo deny` 报出既有的 `RUSTSEC-2023-0071`，该次依赖限制、许可和来源检查通过。[供应链作业](https://github.com/houseme/ferrumgate/actions/runs/46733285342/job/142950414976)

### 2026-12-02 运行与运维入口

以 `0627e2e` 与 `735545e` 的合流为基线，复核 90 份 Markdown、79 个工作包、27 个模块和 131 条展开依赖。5 项完成、6 项通过本地运行或回环验收、7 项通过组件验收、61 项部分实现。

### WP-04 与 WP-15 在线回退登记期限

`fgate rollback --pending --restart` 在持有设置写锁且核对当前候选原稿后判定期限。到期时拒绝首个登记，保留已保存文件和归档。已登记且仍匹配同一启动代际的请求可以在截止后重试同步。

### WP-21 额外 HTTP 监听

目录监听条目的 `httpPort` 可配置额外端口。TLS 主监听默认将该端口跳转至配置的对外 HTTPS 端口或实际 TLS 端口，保留请求路径与查询。GET 和 HEAD 使用 301，其余使用 308。显式 `httpPortMode: "serve"` 时按 HTTP 服务。额外路径沿用主监听的共享连接预算、任务和排空。主 Web 与转发端口先绑定，额外端口冲突时记录原因并继续服务主端口。固定拓扑可重载服务模式，改变绑定拓扑需要重启。变更预检纳入新增额外端口。

### WP-33 与 WP-39 迁移本机证书部署草稿

`fgate migrate` 将旧 TOML 的本机部署目标映射为停用的目录草稿。相对目标按旧配置文件位置解析，保留默认或已配置的证书与私钥文件名和原目标顺序。迁移检查目标与配置、报告输出和静态站点根的冲突。测试覆盖迁移后的离线复检、冲突拒绝和缺失目录不被创建。目录模式自动发布仍待启用。

### WP-42 STUN 自检摘要

已配置的 STUN 模块为受保护的管理员会话 `POST /api/system/selfcheck` 提供 `stun.module` 与 `stun.rules`。复用现有逻辑的网络采样和已发布快照，返回活动通道数和就绪数。回环依次验证限制出站、映射就绪和再次暂停。

### WP-52 WebDAV 与 FTP 失败事件

Guard 的显式规则可接收两类文件服务的 `fileauth.failed` 事件。实际提交并完成凭据校验失败时，事件按实际 TCP 对端归因，两种来源共用五秒去重窗口。缺失或不能解析的凭据、空凭据及 WebDAV 账号库异常继续走各自的本地限制。回环及白名单地址在去重前排除。SMB 运行接线和系统防火墙仍按工作包验收。

### WP-60 Compose 项目摘要

`GET /api/docker/compose/projects` 须具有 `docker:read`。经显式配置的 Unix socket 查询 Engine，固定按 Compose 项目标签过滤，聚合合法项目与服务名称、运行和总容器数。统一使用 4 个读取名额、3 秒、4 MiB 和 1,000 条输入上限。返回不含工作目录、配置路径和任意标签。临时容器验证了真实 Engine 标签筛选，管理接口通过实际进程的 Unix socket 夹具验证。两种可选 OpenAPI 指纹均已更新。

### WP-12 与 WP-85 撤销全部管理会话

账号系统页提供管理员的显式二次确认。调用受保护的 `POST /api/account/sessions/revoke` 后按返回结果清理当前管理会话，并回到登录入口。作用域覆盖本实例已签发的管理员和只读管理会话。Chrome 在两个管理员会话和一个只读会话上验证撤销与重新登录。取消时不发送操作。

### WP-93 与 WP-94 发布工件本机验签

`fgate verify-release <工件> --checksums <清单> --signature <签名>` 以受信构建期公钥验证单个本地工件，亦可用 `--public-key` 显式提供独立公钥。CLI 与打包工具共用规范清单、Minisign 验证和流式 SHA-256。Unix 打开工件时拒绝链接及非普通文件，复核读取时文件代际。真正标签推送的原生制品构建与签名作业使用同一公钥设置。真实标签发布和跨平台制品运行仍待验收。

### WP-94 准备已验签的升级二进制

Linux 和 macOS 上可用 `--prepare-binary` 将发布包里的根可执行文件流式写入一个新文件。目标路径须位于已有且仅所有者可写的目录下。指定 `--inspect-layout` 和 `--expect-target` 后，命令先完成签名与摘要验证，再扫描同一份私有归档副本。完整归档和可执行文件目标校验通过后，以 `0700` 权限原子发布并拒绝覆盖。压缩档上限 128 MiB，布局与提取共用 272 MiB 解压量、1,024 成员及 15 秒解析限制。

```sh
fgate verify-release fgate_v1.0.0_linux_amd64.tar.gz \
  --checksums checksums.txt --signature checksums.txt.minisig \
  --inspect-layout --expect-target linux-amd64 \
  --prepare-binary ./fgate.candidate --json
```

JSON 回执的 `preparedBinary` 指向按命令指定路径发布的候选文件，操作者可将其用于后续独立部署流程。

### 运行与运维验收

arm64 macOS 使用 Rust stable 1.100.1。工作区格式、严格 Clippy、工作流静态检查和状态索引校验通过。通过 109 项网关测试，覆盖额外端口、固定拓扑重载、冲突隔离与批量预检。15 项管理目录、2 项证书部署目标与迁移、Docker 管理回环、4 项防护回环、2 项 STUN、2 项本地发布验签和 16 项真实回退流程通过。另通过 37 项确认状态定向测试。

管理台通过 236 项测试、Wasm 严格 Clippy、正式离线发布构建和真实多会话浏览器验证。发布 Wasm 为 4,430,498 字节，gzip 为 1,386,414 字节。离线验签还用构建期临时公钥及真实 tar 工件验证，生产吞吐和尾延迟仍待实测。

### 2026-12-02 回滚恢复与选择性读取

以 `f9e2f39` 为本轮基线，保留此前合并的管理台、运行配置核对和按需运维能力。

### WP-04 已恢复守护设置的持久化续接

当启动发现独立守护设置已登记回滚，且当前设置已与归档原稿精确匹配时，恢复流程同步父目录，再移除回滚登记并同步删除。原稿可能是保留格式的完整字节，也可能是应当不存在的文件。续接沿用已持久记录的回滚原因，跳过再次写入设置。与候选及原稿均不匹配的较新保存继续保留。

### WP-05 单条端口转发启停预检

既有管理员预检 `POST /api/system/access-path/check` 接受确切的 `PUT /api/portforward/rules/{key}/enable` 候选。请求体只接受布尔 `enable`，规则键与存在性沿用实际保存逻辑的校验。启用变更仅试绑新增的 TCP 或 UDP 监听。目标状态相同则无风险项，停用变更校验配置后不试绑。计算后复核保存文件的精确原始字节，变化时返回 409。请求沿用原权限、来源与阻塞预算，不保存配置或改变运行监听。

### WP-09 与 WP-85 固定来源日志向前读取

管理员可在已成功读取的来源和级别上显式读取更早记录。请求沿用 `GET /api/logs` 的 `before`，以当前页首条有效序号为独占上界，每次最多 25 条。返回记录须保持已应用级别且序号严格递增并低于游标。缺少有效游标、空页、旧快照或级别尚未应用时不能继续读取更早页。重新读取所选级别回到最近记录，导出仍按已应用的来源与级别读取保留日志。

### WP-10 与 WP-68 默认 Web 上游健康通知本地化

Web 服务上游不可用及恢复事件使用原默认描述及模板，且恰有非空站点和上游参数时，可按渠道语言渲染九种非源语言的默认标题和正文。正文表达站点及一个上游节点的状态，省略后端地址和扩展字段。自定义模板以及不符合该事件结构的消息沿用原语义。

### WP-17 Prometheus 采样阻塞预算

受保护的 `GET /api/metrics` 使用专用的两个采样名额，在共享阻塞任务池中读取进程指标并序列化 Prometheus 文本。名额耗尽立即返回固定 503 `metrics busy`。进程计时起点、已有指标及 Prometheus 表示继续复用。

### WP-31 与 WP-82 ACME 配置标识与证书标识

证书页从现有 `GET /api/ssl/certs` 分开显示已签发证书的身份标识和 ACME 已配置域名或 IP。后者只展示识别为 DNS、通配域名、IPv4 或 IPv6 的值，最多列 6 项，更多有效项只显示总数。缺失或无有效值时显示未提供，其他证书来源省略该区域。展开详情不增加请求，不修改证书或发起签发。

### WP-69 与 WP-83 性能概览指定单指标

`GET /api/perf/overview` 新增可选 `metric`。显式指定时必须是一个既有时序键，空值、未知键或重复参数返回 400。服务只构建所选时序，沿用原时间窗、步长和告警输出。省略参数继续返回完整概览，管理台仍用同一完整响应复用指标切换。

### WP-70 备份保留预检候选详情

Unix 本地备份新增 `GET /api/backup/retention-preview?details=true` 可选详情。每个候选包含名称、创建时间、可用大小及是否超过保留数量和时长的标志。详情按原候选顺序返回，候选和总字节数均取自同一次有界扫描。默认 GET 及预检拟保存策略的 POST 沿用原响应，预检不删除归档。

### 本轮实现验收

以 `9610728` 为本轮实测快照。235 项管理台 Rust 宿主测试、Wasm 严格 Clippy 和 Trunk 正式发布构建通过。macOS 与 Linux x86_64 的工作区严格 Clippy、无默认特性编译和 macOS 严格 Rustdoc 通过。15 项离线 API 检查通过，既有规范指纹一致。备份候选详情的可选参数另有路由模型。格式、差异和工作流静态检查通过。

本地化检查覆盖 24 个键，全语言及仅简体中文的语言目录测试各通过 7 项。真实本地 `backup_cli` 和 `portforward_admin` 测试通过。

正式制品 Wasm 原始大小为 4,454,050 字节，gzip 为 1,394,902 字节，均低于 16 MiB 单文件上限。相较上轮已验证的 gzip 制品增加 4,727 字节（0.34%）。实际 macOS tar 解包后二进制和管理台资源与源文件逐字节一致，解包后的配置检查通过。

从最终 tar 解包制品运行 Chrome。直连 TCP 和 Unix 网关各检查 22 个同源 API 响应，没有外部请求或脚本异常，夹具配置逐字节一致。两类会话均可查看 53 张证书，将已签发 SAN 与 7 个归属 ACME 配置的标识分开展示，展开后最多列出 6 个有效标识且不增加请求。

管理员以相同固定来源及 ERROR 级别手动读取，每页由 25 条到 17 条再到 0 条，后两次分别使用独占 `before=20` 与 `before=3`。每次点击只发一个 GET，保留来源、精确级别及 25 条上限。未应用的级别切换不发请求，只读账号没有详情入口。

原生工作区首轮在 FRP `login_check` 的 macOS 动态加载器 `_dyld_start` 停滞。已完成 119 组，1,248 项通过、1 项 FRP 安装夹具超时、9 项按既有条件忽略。已通过的项目包含 3 项守护恢复测试、单条和批量端口转发预检、Prometheus 并发耗尽，以及备份候选详情实际管理请求。主机恢复后，FRP 使用逐字节相同的测试二进制复跑，原超时夹具在 0.54 秒内通过。首轮工作区余项由远端 CI 校验。

随后与 `1d02865` 对齐时，将主线 `72f5db1` 的方法校验统一到两条已识别的转发预检路径。两条路径均只接受 PUT 候选，其他方法返回 400。主机恢复后，最终版 `portforward_admin` 回归通过，覆盖六项错误方法断言。性能概览单指标用例和两项 Web 上游通知用例均通过。修正一处测试格式后，使用 Rust stable 运行 `cargo fmt --all --check` 通过。最终预检相关的 `fg-admin`、`ferrumgate` 严格 Clippy 通过。重新打包最终原生二进制后，解包校验、配置检查以及 TCP 和 Unix 网关的上述浏览器用例再次通过。

Wave36 远端 CI 通过 14 个作业，共 15 个。工作区测试、Clippy 和管理台门禁通过，供应链作业失败。[上一轮 CI](https://github.com/houseme/ferrumgate/actions/runs/46732611342)

### 2026-12-02 守护预检与按需诊断详情

以 `a196d94` 为本轮合并基线，保留主线运维筛选与上一轮的恢复、查询和回环验收记录。

### WP-04 与 WP-07 守护保存启动漂移校验

对确实改变配置的独立守护保存，先比较已保存原稿与启动时设置。校验覆盖需重启的监听与停用模块，需确认的管理访问策略，以及启动时使用的出站 CA 文件和停机超时。任何受核对字段已独立变化时返回 409，既有保存原稿保持原值，不登记候选。原有无变更保存、权限、同源及启动形态校验继续适用。

### WP-05 已保存端口转发规则替换预检

既有访问路径预检可接收 `PUT /api/portforward/rules/{key}` 替换候选。服务复用生产的候选解析、规则替换、编译与 1 MiB 保存预算，并在计算完成后按原始字节复核已保存配置。配置变动时返回 409。只试绑新增的回环 TCP 或 UDP 监听，非回环端点和动态端口返回无法验证的结果。候选不保存配置或改变运行监听，同一资源的 DELETE 沿用已存在的路径检查。跟进主线 `d1198b3` 后，启停或替换候选在方法校验后仅解码规则键一次，拒绝非法 UTF-8 和解码后的斜杠。

### WP-11 与 WP-67 有界上传规范及创建回执

有界上传路由可在原权限、请求体预算与处理链上描述查询、原始请求及成功回执。受支持平台的本地挂载上传在 OpenAPI 中声明 `application/octet-stream` 和真实 201，JSON 回执按 `ok`、`path`、`size` 生成。未显式指定的成功状态继续为 200。备份保留预检的 POST 也声明可选 `details` 参数。

### WP-17 与 WP-85 诊断启动时刻一致

管理员诊断预览及 ZIP 的 `summary.json` 通过同一进程时钟和格式化路径返回与状态接口相同的 `startedAt`。页面在已有预览内显示经校验的 UTC 时间。缺失或无效值显示未记录，其余诊断字段仍可读取。界面无需新增查询，诊断权限与归档大小限制保持。

### WP-31 与 WP-82 已签发 SAN 余项分页

证书列表沿用原先的六项简要显示与搜索。当已签发 SAN 超出六项时，可在现有证书快照中展开通过校验的余项，每页 20 条。展开前核对快照索引和证书键，关闭释放临时明细。展开及翻页均在本地进行，ACME 配置标识继续独立展示。

### WP-62 单任务运行历史元数据

已启用的 Cron 生产入口 `GET /api/cron/tasks/{key}/history` 返回任务的保留记录总数和最近运行元数据，缺省最近 5 条，显式 `limit` 可为 1 至 20。响应仅含 UTC 起始时刻、运行毫秒数、成功、手动及跳过标志。原始执行输出不进入该响应。已有 `cron:read` 与其上位 `cron:write` 允许这项读取。

### WP-70 与 WP-85 拟保存策略预检及候选原因

本地保留策略预检的 POST 支持 `details=true`，沿用同一次有界扫描、原候选顺序和总字节数。未请求详情时按旧响应返回。管理台在生效及已保存策略预览中分别读取原因，核对详情与候选顺序及名称后展示数量超限、天数超限或两者同时超限。旧服务缺少详情时继续显示原清单。两套名称、加密类型筛选及分页保持独立，预检不执行清理。

### 本轮实现验收

以 `a0cd74c` 为初次全量测试与归档快照。243 项管理台 Rust 宿主测试、Wasm 严格 Clippy、Trunk 正式发布构建、格式与差异检查及工作流静态检查通过。本地化检查覆盖 24 个键。更新对应的原生可选 API 规范指纹后，15 项常规 API 检查通过。真实本地 `backup_cli` 和 `cron_cli` 套件通过。

正式制品 Wasm 原始大小为 4,507,857 字节，gzip 为 1,414,826 字节，均低于 16 MiB 单文件上限。相较上一轮 gzip 制品增加 19,924 字节（1.43%）。实际 tar 解包后二进制和管理台资源逐字节一致，解包后的配置检查通过。

macOS 严格 Clippy、无默认特性编译及严格 Rustdoc 通过。Linux x86_64 严格 Clippy 和无默认特性编译通过。端口转发实际替换预检及原稿变化的 409 回归通过。真实管理连接测试覆盖了守护保存的启动漂移拒绝与无变更保存。

使用本轮首次解包制品运行 Chrome，直连 TCP 与 Unix 网关各检查 11 个同源 API 响应。在两个入口和两类会话下均读取到 53 张证书。包含 29 项 SAN 的证书显示 6 项简表，余项分为 20 项和 3 项两页。筛选、展开及翻页无额外请求或前端异常。

备份 Chrome 场景对生效策略发出一次 GET，对拟保存策略发出一次 POST，两者均带 `details=true`。每套清单各 53 个候选，每行原因与原候选对应。五次本地筛选及翻页未增加请求。55 个归档与三个夹具文件逐字节一致，没有外部请求或脚本异常。

原生全量工作区测试完成 253 组，记录 3,201 项通过、1 项存储测试连接重置、22 项按既有条件忽略。用同一测试二进制复跑存储用例，2.68 秒通过。两次共 3,202 个不同用例通过。`308b38b` 的端口转发实际管理回归另行通过，已编码规则键与原请求同为 200，编码斜杠及非法 UTF-8 均返回 400。相应的严格 Clippy 及格式检查通过。新版原生归档重新打包并解包，二进制及所有管理台资源逐字节相同，配置检查通过，Wasm 包体与初次归档一致。从新版解包制品复跑上述证书和备份 Chrome 用例，请求数、分页、候选原因和配置及归档校验均复现。

Wave37 远端 CI 通过 14 个作业，共 15 个。原生工作区流程、Clippy 和管理台门禁通过，唯一失败为供应链作业。[上一轮 CI](https://github.com/houseme/ferrumgate/actions/runs/46738960359)

## 2026-12-02 协议分流与目录运行防护

| 工作包 | 本次交付 | 待验收 |
|---|---|---|
| WP-35、WP-36 | 分流规则的路由列表支持条件写入。健康监听直接切换路由快照，已有流保持原目标。 | 监听拓扑热切换、完整规则管理、Web/转发/分流/STUN 共享订阅来源和兼容矩阵。 |
| WP-37、WP-51、WP-53 | 修正自动放行工作线程退出时可能漏掉待处理更新的竞争。 | 自动放行的根进程接线、系统规则所有权、内核封禁镜像、诱饵端口、扫描和 IPv6 严格模式。Linux 实机验收待完成。 |
| WP-50、WP-52 | 分流可使用共享封禁表，新增可信文件 jail、WAF 拦截事件及 TCP 敲门拒绝事件。管理配置的可信代理范围纳入自动封禁排除。 | 其他数据面消费者、journald、命令、Docker、Web 路径及 TLS 事件接线。 |
| WP-54 | 显式启用 UDP 和 TCP SPA 接收。协议分流的新连接按地址、规则和报文明确申请的 TCP 端口查询限时授权。 | 独立 fwknop 客户端、内核放行、Web 与端口转发及 STUN 消费。 |
| WP-55 | 目录反向代理站点可选用本地引擎、代表性的 CRS v4 规则集和自定义 SecLang。 | 完整 CRS 一致性、规则热换、SafeLine、完整站点及协议兼容矩阵。 |

### 分流配置写入

`GET /api/protoroute/rules/{key}/routes` 需要 `protoroute:read`，返回磁盘路由列表和 `X-FerrumGate-Config-Revision`。对同一路径执行 `PUT` 需要 `protoroute:write`，请求体为路由数组，`If-Match` 使用原样带引号的版本值。缺少版本返回 428，配置已变更返回 412。版本覆盖完整配置文件，写入使用条件保存和既有配置历史。健康监听且该规则其他字段及模块设置一致时返回 `X-FerrumGate-Activation: live`。其余变更按既有重启流程生效。

### 运行配置

- 目录 `guard.json` 可设置 `settings.enforceProtoRouteBans: true`，对启动装配的分流监听按 TCP 对端查表。状态查看 `GET /api/guard/status` 的 `protorouteEnforcement`。启用的 `file` jail 每条最多四个绝对路径，读取可信普通文件，从文件末尾开始跟踪，单文件每秒轮询一次，每次最多 256 KiB。新 ban 原因使用规则名称，日志原文留在来源文件中。
- `knock.json` 使用 `settings.runtimeEnable: true` 和 `settings.autoFirewall: false`，启用规则的 `firewall` 保持关闭。`settings.port: 0` 仅使用协议分流的 `spa` 路由接收。端口可用 `"tcp/443"` 或 `{"proto":"tcp","port":443}` 表示。请为每条规则配置独立密钥，分流规则或匹配路由通过 `knock` 引用规则键。授权保存在内存，过期仅影响新建连接。接收器拒绝启动期间所属秒以及未来时间戳的报文。UDP 收包状态和在期授权数见 `GET /api/knock/status`。
- `webservice.json` 的目录反向代理站点可通过 `"waf":"policy-key"` 引用 `waf.json` 中启用的实例。启动时验证并编译被引用的规则，规则配置变更需重启。最多同时检查 8 个请求，默认请求体前缀上限 12.5 MiB，最大 16 MiB，读取期限 5 秒。拒绝策略对超限上传返回 413，部分检查保持其余请求体字节的顺序和内容。配置的跳过路径及无 Content-Length 的 HTTP/2 gRPC 只检查请求元数据。需要检查请求体的编码上传返回 415。

### 2026-12-02 Web 监听预检与条件保存

管理员在现有 `POST /api/system/access-path/check` 提交 `method=PUT`、`path=/api/webservice/listeners-enable` 和批量启停候选。预检仅在试绑没有发现问题且配置原稿未变化时，在原有风险数组响应上附加 `x-ferrumgate-web-listener-preview`。检查不预留端口。

向 `PUT /api/webservice/listeners-enable` 提交相同候选和该请求头可使用条件保存。凭据以本次进程的密钥签发，覆盖保存配置的原始字节、启停标志及有序规则键。格式无效或重复的头返回 400，候选不一致、原稿漂移或进程已重启时返回 409。校验通过后，持久化仍在配置锁下比较同一份原稿。未附凭据时兼容原保存契约。改变监听拓扑时保存回执报告 `restart`，运行中的监听继续服务。

原有预检与保存授权保持不变。在线和离线 OpenAPI 使用相同的路由模型声明两个头。实际回环检查同长度的磁盘漂移、候选键或启停改变、格式错误和重新预检后成功保存。保存及拒绝均由审计记录真实操作者和 HTTP 状态。预检凭据不进入审计。审计查询在 HTTP 请求任务被丢弃后，于文件之间及记录之间检查取消并释放有界阻塞槽。

Web 监听管理回归 22 项全部通过。真实进程重新启动后，新端口可服务，旧端口继续服务，重启前签发的凭据失效。Chrome 同源验证在线 OpenAPI 的两个头及预检、拒绝候选漂移、准确保存、重放拒绝，无额外外部请求和脚本错误。另通过 15 项核心 API 快照、12 项审计单元测试、4 项审计 HTTP 测试及 263 项管理台 Rust 测试，Wasm 发布构建通过。

### WP-03 Unix 网关的平台边界

fnOS 网关的 Socket 绑定与服务任务仅在 Unix 编译。其他平台显式传入 `--gateway-socket` 会在装配前报错。Windows GNU 最小目标通过编译和严格 Clippy。macOS 上两项 Unix Socket 测试验证旧 Socket 重绑、拒绝覆盖普通文件及 HTTP 服务。Windows 进程交接仍需实现和本机验收。

### WP-09 日志分页读取取消

日志分页请求取消后，阻塞读取在普通文件的逆向读块和 gzip 解压读块之间检查取消，退出时释放查询名额。过滤、分页、响应脱敏和导出继续沿用现有规则。25 项日志测试通过，覆盖普通日志、gzip、轮转、保留策略及存量分页。两项管理 HTTP 测试核对固定来源及精确级别、分页上限、导出和清空权限。

原生工作区全量测试两次因主机重启中断。首次有 106 组跑完，共 1,113 项通过、无失败、9 项忽略。后一次有 3 组跑完，共 69 项通过、无失败。以上定向回归在重启后补验。全量结果由远端 CI 继续验证。

## WP-40 至 WP-46 网络自动化与隧道增量

所有托管模式均由配置目录显式启用。运行中把 `restrictOutbound` 改为
`true` 会停止托管程序和 STUN 规则。开启出站后用已加载的配置重新启动。
保存新配置后按既有配置历史及重启流程生效。

- **WP-40 与 WP-41。** `ddns:write` 可向
  `PUT /api/ddns/tasks/{key}/credentials` 提交 `provider` 和完整
  `credentials` 对象。校验当前提供商及编译可用性。Cloudflare API Token
  模式可以省略 `id`。记录配置用
  `PUT /api/ddns/tasks/{key}/records/{record}` 完整替换记录字段，保留该记录
  的键和启停状态。两类写入均使用配置原稿条件保存，返回确认及重启标志。
  回环验收使用测试凭据和保留地址。DNS 提供商的 HTTP 调试日志只记录方法、
  主机和响应状态。Pebble 加回环 DNS 夹具验证通配证书签发、跨区 CNAME、
  SOA 区域发现及提供商清理失败后的重试。
- **WP-42。** `stun.json` 的 UDP 规则可设置 `natpmp: true` 和显式
  `natpmpGateway`。地址使用本地 IPv4 字面量，可带端口，默认 5351。
  规则须指定 IPv4 bind 和 IPv4 STUN 对端。网关请求使用该 bind 地址作为源 IP。
  规则继续使用 `disableForward`
  和 `disableCheck`。租约按半寿命续期，失败后再等待 30 秒重试，映射
  变化、丢失或停用时尝试释放。STUN 发布的端点仍表示 STUN 对端观测值。
  出站暂停与进程关闭会等待规则执行租约回收。
- **WP-43。** Unix 监督器为每个前台实例创建进程组。停止信号由负责子进程的
  任务处理，默认五秒后转强制终止。前台实例退出时回收同组的辅助进程，然后
  至多等待 300 毫秒排空输出。每行最多保留 8 KiB，输出通道最多缓存 64 行。
- **WP-44。** `frp.json` 可独立设定 `manageServers: true`。启用项需要
  可信的 `settings.frpsPath`，以及显式回环 `bindAddr`、`proxyBindAddr`、
  非空 `token` 和 `allowPorts`。设置 `autoFirewall: false` 并保持附加
  监听和来源列表关闭。客户端与服务端的键须不同。渲染配置权限为 0600。
  受保护的状态接口提供进程状态及各类运行数。
- **WP-45。** `netbird.json` 可设置 `manageInstance: true`，使用可信
  `settings.programPath` 启动一个启用的用户态 peer。设置密钥使用
  `NB_SETUP_KEY`，本地状态位于 `netbird/<key>`。可省略管理地址以使用
  官方服务，或指定 HTTPS origin。以前台模式运行，关闭 DNS、客户端路由和
  服务端路由，阻止网络入站。显式 SOCKS5 地址须为回环，留空关闭内置代理。
  macOS arm64 官方 v0.84.1 的 CLI 已识别配置所用参数。
  [NetBird CLI](https://docs.netbird.io/get-started/cli) ·
  [NetBird 环境变量](https://docs.netbird.io/client/environment-variables)
- **WP-46。** `cloudflared.json` 的 `manageTunnel: true` 同时支持现有
  Token Connector 和一个 `mode: "quick"` 的临时隧道。Quick Tunnel
  须显式填写 `service`，使用数字回环地址的 HTTP 或 HTTPS origin。
  `/api/cloudflared/status` 的 `connector` 可报告该进程是否曾注册 Edge，
  以及 Quick Tunnel 的公开 URL。每次进程启动重新收集状态。Quick Tunnel
  会发布配置的回环服务，适用于测试服务。
  [Cloudflare Quick Tunnels](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/)

macOS arm64 上使用已校验的官方 frp v0.72.0 完成回环转发验收。
验证启动后的客户端与服务端状态、echo 往返和退出后回收转发监听。
可以用同一命令复验。

```sh
FERRUMGATE_FRP_TEST_BIN=/path/to/verified/frp-release \
  cargo test --locked --test frp_cli upstream_frpc_frps_forward_loopback_and_drain -- --ignored
cargo test --locked --test gateway pebble_dns01 -- --ignored
```

完整验收还需要真实 DNS 供应商、物理 NAT、组网节点及 Cloudflare Edge 环境。
内置 STUN 转发、UPnP 管理入口、隧道在线安装和写入热应用、组网身份更新、
Cloudflare Ingress 管理仍在相应工作包范围内。


### 核心网关与证书

#### Web 单监听启用预检

向 `POST /api/system/access-path/check` 提交 `method: "PUT"`、`path: "/api/webservice/listeners/{key}/enable"` 和只有布尔 `enable` 的候选。管理端复用批量启用的实际配置校验和仅绑定检查，包括新增的额外 HTTP 端点。检查后核对已保存配置原稿。预检不保留套接字。无风险时返回的票据可用于同一键的批量启用请求。

#### 目录 HTTP-01 签发与本机部署

在配置目录内预先创建权限为 `0700` 的专用状态子目录，并配置启用的 HTTPS 业务监听。每个实例可显式启用一个目录 HTTP-01 条目，配置唯一 `key`、`source: "acme"` 和以下 `acme` 字段。

```json
{
  "challenge": "http",
  "domains": ["app.example.test"],
  "email": "ops@example.test",
  "acceptTerms": true,
  "stateDir": "acme-state",
  "ca": "letsencrypt-staging",
  "network": "tcp4",
  "httpPort": 80
}
```

默认使用 P-256。自定义 CA 使用 HTTPS `directoryUrl`，按需指定 `caFile`。`fgate check --dir` 验证配置和私有状态目录，检查不请求 CA。运行时在业务与转发端口之后绑定挑战端口。挑战窗口、连接名额和超时沿用旧签发器。保存外联限制、关闭续签或更换签发参数会阻止新订单。签发器参数和挑战端口的启用状态在重启时装配。

通过校验的身份先以私有文件持久化，再进入现有证书索引供新握手选证。重启复用账户和未过期身份。关闭续签后重启仍可恢复已安装身份。证书清单区分签发入口就绪、续签配置与已发布证书有效期。

Unix 上可在同一个条目的 `deploys` 配置最多 16 个启用的本机目标。使用 `type: "local"`、安全的绝对 `dir`，可成对设置 `certName` 和 `keyName`。默认名称为 `fullchain.pem` 和 `privkey.pem`。目标使用独立所有权和代际配对发布。目标发生冲突时，现有部署配对继续可读，SNI 可使用已验证的新证书。迁移保留旧 HTTP-01 的 CA 信任路径，账户与订单由源实例保留，目录模式签发需显式授权。

Pebble 回归覆盖真实 HTTP-01 验证、HTTPS 请求、账户复用、重启恢复、续期换证、受阻部署和暂停续签后恢复。本地夹具与真实 CA、通用 DNS-01、外部账户绑定、未完成订单恢复和 SSH/Docker 部署分别验收。网关监听热切换、HTTP/3、PROXY 协议以及真实生产性能仍按工作包验收。

## 目录模式 nftables 封禁镜像与 journal 来源

在 Linux 的目录配置中，`guard.json` 的 `settings.enable` 和 `settings.firewall` 都设为 `true` 时，Guard 将共享封禁表镜像到独立的 `inet fg_guard_<实例摘要>` 表。摘要取自规范化的配置目录，目录锁协调同实例进程。退出、重建和解封仅操作带有 FerrumGate 所有权链标记的表。所有权校验失败时，状态会报告错误，现有系统规则继续由其所有者管理。

每次写入使用一份完整封禁快照。变更通过单个 nftables 事务发布，删除使用已验证的内核表句柄，新表使用排他创建。可信管理代理网段的放行位于封禁规则之前，覆盖与历史封禁 CIDR 相交的情况。内核条目最多保留 40 秒，活跃实例每 20 秒续期，短期封禁沿用更短的期限。异常退出后旧表可能仍在，内核封禁条目会自行到期。正常退出会尝试在排空窗口内回收整张实例表。

`GET /api/guard/status` 区分 `firewallConfigured`、`firewall` 和 `firewallSync`。缺少 nftables 或权限时应用层继续按已配置的防护入口执行，内核同步状态会给出原因。目录模式的 iptables/ipset 所有权迁移、自动开端口、诱饵/扫描生产接线及 IPv6 严格模式仍分别验收。

Linux 的 `journal` 规则支持最多四个经过验证的 systemd unit，每条日志最多 64 KiB。只读取连接后的日志，使用独立参数调用 `journalctl`，命令退出后按 5 至 60 秒退避重试，排空时终止读取进程。组件测试通过真实读入逻辑运行替代夹具，线上 journald 权限和日志量仍需在目标部署验证。

隔离 Linux 验收通过 `cargo test -p fg-guard managed_firewall_kernel_lifecycle -- --ignored` 运行，要求安装 nftables 并提供隔离网络命名空间内的 `CAP_NET_ADMIN`。检查同名异主表和其他实例表保护、同目录排他锁、可信代理例外顺序、定时 CIDR 封禁、删除后自动重建、解封与正常退出回收。

### WP-04 与 WP-15 Web 监听的守护登记与回退

Unix 实例从同一配置目录启动 Web 与管理服务，使用已配置的管理监听时，直连同源管理员可在批量启停请求上同时提交 `x-gately-confirm: 1` 与准确的预检凭据。请求缺少凭据返回 428，陈旧凭据或其他有效候选占用登记时返回 409。配置锁内先持久化原稿和准确候选，再发布 Web 配置。已有设置状态文件继续兼容。

保存后当前监听继续服务。管理员可在重启前按版本撤销。重启时主监听和额外 HTTP 监听均绑定后才开放管理服务。Web 监听绑定失败登记回退原因，再次重启时逐字节恢复原稿。成功启动后，管理员可用新建、同源且携带版本凭据的 WebSocket 确认。未确认到期沿用原有定时重启回退机制。若普通保存已经替换该候选，回退检查可识别配置漂移并保留后续写入。离线回退清单区分 Web 监听和全局设置候选。

Web 监听批量启停在在线与离线 OpenAPI 同步声明 `x-ferrumgate-activation` 响应头和 409、428、503 的管理 JSON 错误结构。配置库 76 项、API 契约 15 项、回退 17 项和 Web 管理 23 项回归通过。最新主线合并后复跑真实 Web 守护事务通过，覆盖重启前撤销、绑定冲突恢复和新连接确认。Windows 最小目标通过交叉编译和严格 Clippy，进程交接仍待本机验收。

## 2026-12-02 身份与访问策略生产接线

以下切片来自 [模块实现任务与验收计划](IMPLEMENTATION_TASKS_ZH.md#身份与访问策略)。调整仅涉及对应的生产入口、权限边界及配置契约。

| 工作包 | 接线与生产边界 |
|---|---|
| WP-12、WP-14 | `httpsListen` 从当前证书世代为显式 HTTPS DNS 管理来源选证。握手受独立并发和时限约束。HTTPS 沿用已有权限和会话撤销。强制 HTTPS 的明文连接仅转发 GET 或 HEAD 至固定来源，证书或 TLS 入口未就绪时返回 503，明文写请求返回 421。[管理 TLS](../src/listen.rs) |
| WP-13 | `PUT /api/tokens/{id}` 支持单个强 `If-Match`。版本随令牌轮换、权限或其他可编辑元数据变更失效，不随最近使用记录改变。在同一写锁内核对版本，过期视图或已撤销目标返回 412，旧客户端可省略条件头。[令牌管理](../crates/fg-admin/src/token_routes.rs) |
| WP-24 | `GET /api/webservice/auth-users/{id}/password` 供管理员取得现有共享 Web 用户的改密资格和不透明版本。对应 PUT 比对版本并暂存 bcrypt 新摘要，成功返回重启激活状态。保存仅更新选中账号的对应凭据，进程重启后读取新值。[站点管理](../src/bootstrap/web_admin.rs) |
| WP-25 | ForwardAuth 子请求的协议、主机及端口来自网关验过的原始请求目标。保留既有请求超时、凭据转交范围和鉴权响应处理。[ForwardAuth](../crates/fg-gateway/src/web/auth/forward_auth.rs) |
| WP-26 | 目录代理预编译站点的 `accessAllow` 和 `accessDeny` 为 IP 或 CIDR 规则，用直接套接字来源进行判断。共享封禁先执行，站点拒绝名单先于允许名单。[站点配置编译](../crates/fg-gateway/src/web/bridge.rs) |
| WP-56 | 目录模式的显式 HTTPS 签发者接入业务监听。配置候选和进程启动共用签发者端口检查。使用真实套接字 TLS、配置 authority 与实际监听端口，沿用既有发现、JWKS、PKCE 与令牌实现。已保存密钥和用户目录保持一致时重读复用原提供方，轮换密钥重建签发状态，旧访问令牌失效。协议请求和签发状态有上限，密码及令牌操作交给现有有界工作池。[配置装配](../crates/fg-gateway/src/dir_config.rs) · [OIDC](../crates/fg-gateway/src/web/oidc/mod.rs) |

### 身份与访问定向回环

身份回归覆盖条件令牌更新、管理 HTTPS 上的登录和会话撤销、共享 Web 用户改密的保存及重启生效，以及目录代理的来源策略。内置 OIDC 通过了真实 TLS 回环，覆盖发现、JWKS、登录、公共客户端 PKCE、UserInfo、注销和签名密钥轮换。机密客户端刷新与撤销已有组件证据。

合入目录证书与防火墙镜像的最终候选在 arm64 macOS 和 Rust stable 1.100.1 上通过了 63 项身份、共享用户和令牌定向测试、15 项 OpenAPI 测试、3 项生产入口回环、工作区严格 Clippy 和格式检查。

目录证书合流候选 `995e35f` 的完整离线工作区测试共 3,261 项通过，24 项按既有条件忽略。后续守护监听合流重新通过工作区严格 Clippy、64 项身份相关定向测试、15 项 OpenAPI 测试及三项真实回环。

### 部署和关闭条件

本轮目录内置 OIDC 使用现有磁盘 RSA 签名密钥和共享 Web bcrypt 用户，直接从配置文件启用。需在签发者 DNS 名称覆盖范围内配置证书和对应业务 TLS 端口。生产签发者的浏览器登录校验完整 HTTPS 来源，管理界面首次配置密钥、可信 TLS 反向代理接入和跨站 SSO 仍待交付。

站点自助改密需将凭据发布延伸到全部监听和运行代际。站点 OAuth 回调兑换、Passkey、订阅名单与 GeoIP、分享链接及临时准入均有后续的生产闭环。管理第三方登录、物理 Passkey、真实依赖方和生产性能各自记录验收。


## WP-40 至 WP-46 网络转发与管理入口

- **DDNS 调度设置。** `PUT /api/ddns/tasks/{key}/timing` 需要 `ddns:write`。
  请求携带 `expected` 和 `timing`，两者均含 `interval`、`forceInterval`
  和 `httpTimeout`，单位为秒。检查周期及强制同步周期非零时至少为 30 秒，
  HTTP 期限最多 600 秒。零值沿用既有默认或停用语义。写入比较已保存值，
  保留凭据与记录，并在重启后生效。重复提交相同设置不增加历史版本。
- **STUN UDP 转发。** 显式启用 UDP 通道并将 `disableForward` 设为
  `false`，使用 `targetAddresses` 加 `targetPort` 指定数字单播目标。
  映射就绪后，业务报文与 STUN 响应通过同一套接字分流。来源规则先于目标发送
  生效，拒绝条目优先。默认每规则 32 会话，每规则最多 128、模块最多 256，
  每会话队列 2 个数据报。达到上限丢弃新会话或队列溢出的报文。
  `udpSessionTimeout` 默认 300 秒，最大 3600 秒。目标按配置顺序处理
  本机建连或首包发送错误。暂停出站或关闭进程会释放监听和会话。
- **STUN UPnP。** `upnp: true` 的目录规则须同时指定本地 IPv4
  `upnpGateway` 和同地址的数字 IPv4 HTTP `upnpControlUrl`，使用
  WANIPConnection:1。只映射通道自己绑定的地址和端口。SOAP 禁止跳转，
  单响应限 128 KiB。遇到其他服务的映射时保留原映射，删除前再次核对目标。
  Rust 回环网关验证建租约、出站暂停释放和保留其他服务的映射。
- **frps 登录来源。** 回环托管可用 `ipMode`、`ipList` 和
  `ipDenyList` 配置 IP 或 CIDR。优先拒绝名单由回环 Login 插件检查，
  frps 执行自身令牌认证。订阅 IP 集仍需生产接线。官方 frp v0.72.0
  回环验收覆盖允许来源转发、优先拒绝和进程退出回收。
- **Cloudflare Ingress 摘要。** 显式托管的 Token Connector 配置
  `apiToken` 后，`GET /api/cloudflared/tunnels/{key}/ingress-summary`
  需要 `cloudflared:read`，经固定 Cloudflare HTTPS API 查询版本、
  管理来源、规则数和默认状态码。查询期限 30 秒、响应上限 8 MiB、最多
  四个并发。出站受限时返回 503，运行中切换为受限会取消待完成查询。
  摘要省略账号、隧道 ID、源站地址、凭据和远端原始错误。

完整退出条件仍包含 TCP STUN 转发、自动发现的生产配置、FRP 配置热应用、
隧道可信在线安装及升级、组网身份更新、Cloudflare Ingress 写入，以及
真实 DNS 供应商、物理 NAT、组网节点和 Cloudflare Edge 的验收证据。

### WP-04 与 WP-05 端口转发守护启停

目录模式的 `PUT /api/portforward/rules-enable` 可携带 `x-gately-confirm: 1` 与访问路径预检签发的 `x-ferrumgate-portforward-preview`。服务端将凭据绑定到进程、原配置字节、规则键顺序及启停值。直连同源管理员可在发布前登记候选，重启前按版本取消，重启后通过新连接确认。配置漂移、陈旧凭据和已有有效登记均拒绝写入。

守护启动在全部 TCP 与 UDP 转发绑定成功后开放管理服务。端口被抢占时按该候选代际登记回退，重启后逐字节恢复转发文件。常规启停仍可按既有方式保存。管理 API 规范含预检凭据、激活头及 409、428、503 响应，回退 CLI 显示端口转发候选。

真实回环验证了候选及配置漂移拒绝、重启前取消、TCP 和 UDP 端口分别被抢占时恢复原始字节、正常绑定后的双协议收发和新连接确认。配置库 76 项和本地集成 58 项通过。合入主线后重跑端口转发与 API 契约共 17 项通过。

### WP-17 守护配置诊断

管理员诊断预览与 ZIP 的 `summary.json` 可报告当前守护候选的配置类型、等待重启或确认阶段、超时和回退标志。配置已被覆盖时省略该字段，状态不可读时仅报告 `unavailable`，其余诊断仍可读取。预览及归档均省略候选正文、原稿及确认代际。

系统接口 19 项测试通过，覆盖预览和 ZIP 的一致性、待重启及待确认状态、配置覆盖、损坏状态以及脱敏。

### 核心网关热切换与目录 DNS-01

#### 次 Web 监听器热切换

Unix 目录模式下，主监听保留原绑定，`SIGHUP` 可切换次监听器的新增、移除、重排及可并存的地址变更。先绑定所有新增的业务和额外 HTTP 端口，再发布候选代际。任一地址绑定失败时释放已绑定的候选套接字，旧监听和路由继续服务。占用旧地址的变更遵循守护重启契约。

保留的套接字沿用原索引和代际。已进入处理的旧请求排空，退休连接禁止进入复用索引后的新路由。活动监听、候选发布后的新监听与退休连接共享同一连接限额。退休受关停时限约束，下一次拓扑变更需等本轮退休完成。站点认证命名空间跨单监听与多监听变化时仍需重启。管理 API 保留守护启动所用的激活响应。

回环覆盖额外端口冲突、候选释放、原路由保留、TLS 次监听换端口、在途请求完成和已保留连接随新索引选路。

#### 目录 Cloudflare DNS-01

目录 ACME 条目可显式选择 `challenge: "dns"` 和 `provider: "cloudflare"`。沿用 `acceptTerms`、私有 `stateDir`、独立条目键和一实例一签发器。使用私有的 `tokenFile`，`resolvers` 接受一个 IP 地址及端口。可同时配置 `zone` 和 `zoneId`，默认发现区。现有别名追踪和传播检查参与签发。指定跳过传播或关闭权威检查的选项会被拒绝。

账户与 TXT 清理日志随状态保留，按记录所有权处理重启后的清理。限制出站或停用生效配置时会暂停新操作。回环使用 Pebble、回环 DNS 和模拟 Cloudflare，覆盖区发现、泛域名 HTTPS、CNAME 变化后的清理、故障后账户及证书恢复和保留外部记录。真实供应商联调、其他 DNS 供应商和未完成订单恢复仍待验收。

#### 目录 TCP 目标热切换

Unix 目录模式可在监听地址、配额、超时和协议保持一致时重载 TCP 目标。源权限与目标取自同一正在服务的代际。新连接使用新目标，已经接受的连接继续使用原目标。现有 UDP 目标、监听拓扑和旧 TOML 的激活规则继续适用。回环证明非法目标拒绝并保留旧路由，以及有效切换后新旧连接可并存。

## 目录监听自动放行

目录模式按实际绑定的套接字登记自动放行。Web 监听、协议分流和启用 UDP 转发的 STUN 规则使用现有 `autoFirewall` 字段，`portforward.json` 的 TCP/UDP 规则使用 `auto_firewall`。字段默认关闭。Web 的额外 HTTP 端口只在实际绑定成功后登记。回环地址、失败的绑定、仅用于探测的 STUN 通道和管理端口均无放行登记。协议分流的 `tcp6` 使用只接收 IPv6 的套接字。

放行范围继承实际 IP 地址、协议、端口和 IPv6-only 状态，同一范围内的相邻端口合并。Linux 按规范化配置目录和消费方隔离标签及所有权锁，只有同一所有者的规则可被清理。进入运行态后将所需规则插入现有入站过滤链，并每 30 秒补回丢失的规则。正常退出在排空期尝试删除本进程标签的规则。异常退出后，同一目录和模块再次启动会清理上次遗留的标签。非 Linux 或防火墙能力不足时，监听继续运行，放行结果记录在日志和已有分流、STUN 状态中。

Web 次监听器切换成功后为新套接字登记，并在旧监听器停止接入时撤销其登记。候选绑定失败会保留已运行的放行范围。仅更改同一绑定的自动放行选项，以及端口转发的放行选项，通过重启生效。iptables 的目录入口要求可读回规则注释，旧环境无注释模块的专用链回退待接入。Web HTTP/3 尚无独立 UDP 监听接线，当前只登记已绑定的 TCP 端口。

隔离 Linux 验收运行 `cargo test --test firewall_cli -- --ignored`，需要 nftables 和容器或网络命名空间内的 `CAP_NET_ADMIN`。Debian 12 arm64 上的真实 `fgate` 写入五条预期规则，覆盖 Web、TCP 与 UDP 转发、协议分流和 STUN。夹具核对回环及冲突端口排除、IPv4 范围、同目录排他锁、外部链重载后补回、Web 热切换与冲突候选回滚、SIGTERM 回收和外部规则保留。

### WP-71 与 WP-85 管理台 DNS 记录类型

管理员可在网络诊断页向当前配置的 UDP 解析器提交一项 A、AAAA、CNAME、MX、TXT、NS 或 PTR 查询，再按需读取、取消或移除任务。PTR 输入为 IPv4 或 IPv6 字面量，网关生成反向查询名称。其他类型沿用单个 ASCII 主机名的校验。生产 API 沿用现有权限、出站限制和查询期限。

管理台最多渲染 16 条与请求类型匹配的校验结果。地址、域名和 MX 优先级按类型校验。TXT 作为可换行的纯文本保留空白，单条上限 1,024 字节，过滤控制字符和影响显示方向的控制符。未完成、失败及取消的任务仅显示状态。[管理台实现](../ui/src/nettools_view/dns_query.rs) · [回环用例](../tests/nettools_cli.rs)

macOS arm64、Rust stable 1.100.1 验证。锁定的 nettools_cli 集成用例使用真实 fgate 和回环 UDP 解析器覆盖全部七种记录，并回归现有权限、出站限制及取消。管理台 264 项宿主测试与 wasm32-unknown-unknown 全目标严格 Clippy 通过。离线发布制品通过 fgate check 的管理资源校验。

### 2026-12-02 并行模块实现与验收

以 993289a 为合流基线。十个子任务分两批实施，与上一轮管理台 DNS 记录选择一起验收和交付。以下记录覆盖实际新增的生产路径。

- WP-32 目录 ACME 在首次注册使用 EAB。CA 拒绝时不保存账户，日志使用固定错误。注册后移除两项 EAB 配置再重启，可复用账户续期。离线预检与两项 Pebble 回环通过。
- WP-56 既有 OIDC HTTPS 入口公布并接入令牌撤销端点。机密客户端可撤销自身刷新令牌，未知和其他客户端的令牌维持相同幂等响应。已签发访问令牌沿用原生命周期。真实 fgate TLS 回环与 12 项 OIDC 单测通过。
- WP-60 新增受 docker:read 保护的 Compose 服务明细。一次本机 Unix Engine 查询复核项目标签及完整容器身份，沿用 3 秒、4 MiB 和 1,000 条边界。19 项单元、12 项模块集成和 Unix socket 回环通过。
- WP-61 既有连接清单增加脱敏的 SSH 静态前置状态。该状态来自显式配置。检查阶段不拨号、不读私钥文件。3 项定向单测及可选模块构建的 fgate 回环通过。
- WP-62 单任务启停接受可选 expectedEnable，旧请求兼容。原值过时或磁盘配置漂移返回 409。停用停止新触发并保留已接纳执行，其他计时保持原计划。6 项 Cron CLI 回环通过。
- WP-67 活动可写本地挂载复制普通文件，沿用目录描述符、私有同盘暂存、大小和并发限制及原子无覆盖发布。源变化返回 409。42 项模块测试和 macOS fgate 回环通过。
- WP-68 停用 Webhook 草稿只显示遮蔽端点，可以使用当前不透明版本条件替换。启用渠道、带自定义内容的草稿和存在补推积压的渠道拒绝替换。95 项模块测试通过，1 项 doctest 按既有条件跳过。
- WP-70 预检返回原始归档的 SHA-256。对比模式再返回非保留目标的配置修订，比较末尾重读目标身份。未来恢复写入仍需在配置事务下校验。33 项备份单测通过。
- WP-71 DNS 支持常见带下划线的 ASCII 服务所有者名。拒绝列表继续忽略大小写及末尾点并精确匹配。普通诊断目标及 PTR IP 校验沿用既有契约。57 项网络工具测试通过，1 项 doctest 按既有条件跳过。
- WP-92 OpenWrt 打包在发布前验证暂存 ELF 的目标架构、字宽和字节序，错架构及截断输入保留原暂存树。27 项本地打包测试通过。

Darwin arm64、Rust stable 1.100.1 合流验收。锁定工作区测试 3,277 项通过，26 项按既有条件跳过。工作区严格 Clippy、管理台 264 项宿主测试、Wasm 全目标严格 Clippy、15 项 OpenAPI 用例、格式和差异检查通过。可选 OpenAPI 指纹已刷新。本地供应链审计仍报告既有 RUSTSEC-2023-0071。

### 2026-12-02 第二轮并行模块实现与验收

本轮基于 4bb4538，十个任务按文件和运行入口划分。子任务可并行修改，根包真实进程回环和 OpenAPI 快照统一串行验收，避免不同 Cargo feature 构建覆盖同名 fgate 测试二进制。

- WP-05 新增管理员会话的分组监听预检。Web 与端口转发各至多一个候选，请求限 32 KiB，共用已有单槽探测预算，返回逐项结果及独立条件保存票据。每项单独检查端口和原稿，生产回环覆盖权限、上限、风险和旧票据拒绝。
- WP-28 opt-in 的 Web 拓扑从当前运行代际汇总监听器、站点类型和请求计数。访问权限沿用 webservice:read，受既有 64 个观测站点限制。两项真实回环覆盖权限、双监听隔离与活跃请求归零。
- WP-32 目录 HTTP-01 在触发挑战前保存私有订单记录。重启仅恢复匹配 CA、账户及密钥指纹、标识集合与档位的 Pending 或 Ready 订单。证书持久化并发布后清空日志。三项真实 Pebble 目录回环通过，覆盖进程重启、常规签发和 EAB。
- WP-34 目录模式的 UDP 新会话使用新目标池，原会话保留已选上游并继续检查实时来源规则。无效候选保持旧快照及共享预算，旧 TOML 仍需重启。12 项 UDP 回环及 37 项转发模块测试通过。
- WP-46 远端 Ingress 摘要接受可选 expectedVersion。仅上游确实报告且与当前观测一致的远端版本通过。版本漂移、缺失或本地管理无法核对返回 409。68 项模块测试与三项 fgate 回环通过。
- WP-61 管理员可对已启用、已固定 SHA-256 指纹的直连数字单播 IP 执行主机密钥检查。单次最多 5 秒、同时最多四个，只完成身份握手。实时出站禁用时中止在途连接。两项实际 SSH 回环和两项 fgate 权限回环通过。
- WP-63 管理员会话可暂存单根只读共享用户，文件 CAS 后重启生效。只读和写入 API 令牌均不能创建。真实 fgate 验证受保护根与符号链接拒绝、重启前认证失败和重启后仅可读取。5 项 CLI 回环与 35 项模块测试通过。
- WP-69 macOS 单次批量读取至多 64 个登记的直接子进程，检查父 PID 和启动标识，命令期限 500 毫秒。CPU 仅用连续样本计算，缺失保持空值。51 项模块测试及实际子进程 HTTP 回环通过。
- WP-70 本地、加密本地及上传预检支持 keepAccount，默认保留账号和令牌。替换模式要求归档含账号文件。配置修订绑定所选策略及目标身份。33 项模块单测与真实预检回环通过，恢复写入另行实施。
- WP-95 OpenWrt 平台可通过有界、只读 ubus 请求查询 FerrumGate procd 实例状态。34 项服务模块测试和 aarch64-unknown-linux-musl 交叉编译检查通过。实际 OpenWrt 设备待验。

macOS arm64、Rust stable 1.100.1 合流验收。锁定工作区测试 3,291 项通过，27 项按既有条件跳过。管理台宿主测试 264 项、OpenAPI 用例 15 项均通过。工作区严格 Clippy、Wasm 全目标严格 Clippy、格式和差异检查通过。核心目录及其指纹已同步，离线目录核对 SSH 主机密钥端点不接受令牌。本地供应链审计仍报告既有 RUSTSEC-2023-0071。

### 2026-12-02 第三轮并行模块实现与验收

以 150d45f 为基线。十个任务按生产接口及文件边界并行执行，共用范围由主流程合流。不同 Cargo feature 的回环通过隔离二进制目标或串行构建验证。

- WP-23 可选 upstreamTlsServerName 只接受目录代理站点的 DNS 身份。HTTPS 连接继续使用配置目标，按期望名称发送 SNI 并验证证书，HTTP Host 维持原转发语义。健康检查复用同身份及独立连接池。真实 fgate TLS 回环覆盖同目标的不同身份、默认行为和坏证书拒绝。
- WP-35 GET/PUT 回退配置共用分流读写权限，PUT 要求精确 If-Match。只在监听和其他字段仍匹配时直接热应用，前代连接继续运行。监听漂移则暂存重启，待确认候选拒绝其他写入。103 项模块测试和三项 fgate 回环通过。
- WP-42 受保护的规则视图独立显示网关租约的后端、等待与有效状态。以单调时钟判断有限租约到期，过期和停用时移除活动外端口。74 项模块测试和本地 NAT-PMP/UPnP 夹具通过。
- WP-46 新增候选 Ingress 预检，候选规则及显式兜底状态通过校验后，和一次受控 GET 返回的版本比较，再输出遮蔽差异。沿用 cloudflared:write、128 KiB、出站限制及共享并发。69 项模块测试和严格 Clippy 通过。
- WP-60 容器启动需显式配置完整 ID 白名单且由管理员会话触发。一次总期限内经本机 Unix Engine 检查状态与身份，再发出不自动重试的启动请求。Engine 报已运行时仍返回成功。32 项模块测试与两项 fgate 假引擎回环通过。
- WP-61 新增管理员会话的 SFTP 就绪检查，对已固定主机指纹的直连数字 IP 执行密码认证及 SFTP v3 初始化。沿用四并发、五秒期限、配置漂移检查与出站取消。响应为脱敏状态，12 项真实 SSH/SFTP 回环通过。
- WP-68 停用 HTTPS Webhook 草稿可按当前修订从管理员会话更新 Bearer 凭据，显式 null 清空。响应只报告是否配置及不透明修订。拒绝已启用、额外自定义内容或待投递积压，带凭据期间保持既有更换端点的限制。
- WP-70 本地归档的预检再确认仅限管理员。已有配置事务锁保护重读，按原账号策略核对归档摘要、配置修订及归档身份。吻合返回 204，漂移返回 409。33 项模块单测与真实 fgate 明文和密文回环通过。
- WP-71 实例通过 settings.loopbackPing 显式启用固定 127.0.0.1 的一次无特权 ICMP 检查。沿用 nettools:write、拒绝列表、出站限制、任务名额和取消。单次期限两秒。58 项模块测试与两项 fgate 回环通过，macOS 夹具收到实际响应。
- WP-94 管理员签名清单预检用构建时独立信任钥验证原始 Minisign 签名，再读取指定制品名的已签名 SHA-256。请求总上限 2 MiB，单并发验证。合成签名夹具覆盖成功、错钥、篡改和缺项。

macOS arm64、Rust stable 1.100.1 最终合流验收。锁定工作区 3,303 项通过、27 项按既有条件跳过，真实 fgate 通知用例核对审计记录及凭据遮蔽。工作区严格 Clippy、管理台 264 项宿主测试、Wasm 严格 Clippy、15 项 OpenAPI 用例、格式与差异检查通过。核心与可选 OpenAPI 指纹已刷新。本地供应链仍报告既有 RUSTSEC-2023-0071。上一轮 Linux CI 的敲门回环失败，本轮 macOS 同用例通过。

### 2026-12-02 第四轮并行模块实现与验收

以 6a8f5c6 为基线。十项任务按模块分派，功能提交和组合验证由主流程合流。回环只使用本机测试服务和临时文件。

- WP-27 已声明小体积的普通代理响应支持两端 HTTP/2 gzip，沿用 64 KiB 上限和 20 毫秒预取。尾字段及超预算响应保留原表示，gRPC 与升级走既有路径。4 项压缩回环及 5 项 HTTP/2 回归通过。
- WP-32 修正 Pebble 委派 DNS 回环的就绪条件。上一轮 Linux 的日志显示挑战服务器 TCP 监听冲突，UDP 管理操作成功后 CA 的 TCP 验证仍会失败。夹具检查双协议绑定、回读专用 TXT，并对已证实的冲突有界重选。签发和清理断言沿用原验收。macOS 上 13 项真实 Pebble 回环通过，原失败用例连续通过 5 次。
- WP-40 DDNS 单记录 TTL 写入核对保存清单中的脱敏原值。旧身份或状态漂移返回 409，磁盘 CAS 仅提交 TTL，在重启后生效。92 项模块测试与 1 项真实进程回环通过。
- WP-44 FRP 管理 API 可用不透明修订条件暂存单客户端启停。写入核对当前原稿、客户端键及启动可行性，保留其他实例和当前 PID，重启后生效。53 项模块测试与两项真实 fgate 回环通过。
- WP-45 Tailscale 受保护暂停仅改变当前进程内的暂停意图，实际运行状态单独报告。恢复受实时全局出站策略限制。27 项模块测试及两项真实回环通过。
- WP-61 SFTP 目录检查复用管理员会话、固定指纹、配置域和出站取消。只对连接中显式配置的固定目录查询规范路径及目录类型。80 项模块测试通过，包括 14 项 SSH/SFTP 回环，覆盖目录、普通文件、软链和在途取消。
- WP-64 FTPS 策略加固在现有预检和暂存接口核对原模式、证书及配置 CAS。缺少原值返回 428，漂移返回 409。重启后生效。4 项真实 fgate 回环通过。
- WP-66 File Browser 条件暂存实例的 WebDAV 开关和会话时长，分别报告保存与已加载的策略，变更重启生效。20 项模块测试与 1 项真实生产入口回环通过。
- WP-67 管理台只在当前可写根且服务端声明能力时展示普通文件复制。确认前复核当前快照及源元数据，检查无覆盖复制回执后重新读取清单。旧服务缺字段时隐藏入口。266 项管理台宿主测试、Wasm 严格 Clippy 和离线发布包校验通过。
- WP-95 Linux/macOS 的 service check-registration 可在默认或显式路径只读核对生成描述符，限 64 KiB 常规文件。4 项 CLI、34 项模块测试及 Linux aarch64-musl 编译通过。目标设备运行验收另行记录。

合流后通过工作区格式检查、锁定依赖下全目标严格 Clippy 和工作区全量测试。工作区共 3,307 项通过，27 项按默认配置忽略，其中 13 项 Pebble 回环随后在默认构建下单独运行并全部通过。全量测试包含 15 项管理 API 文档及快照检查。管理台宿主测试、Wasm 严格 Clippy、离线发布包校验和 Actionlint 均通过。锁定依赖审计仍报告 `rsa 0.9.10` 的 RUSTSEC-2023-0071 和 `chrono 0.4.45` 的维护状态警告。Linux CI 与依赖公告处置仍待验收。

### 2026-12-02 第五轮并行模块实现与验收

以 `efdbe79` 为基线，10 个子代理分模块实现与定向验收。基线 GitHub Actions 的 Linux 全量测试、单特性隔离、管理台与构建变体通过。供应链作业报告 `openidconnect 4.1.0` 的版本要求锁定在 `rsa 0.9`，仍触发 RUSTSEC-2023-0071。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46859468352)

- WP-45 NetBird 的 `PUT /api/netbird/instance/pause` 需要 `netbird:write`。暂停意图限于当前 FerrumGate 进程，状态单独报告实际 PID，恢复仍受实时出站限制。29 项模块测试、2 项真实进程回环通过。
- WP-60 Docker 停止仅接受管理员会话与 `stopAllowedContainerIds` 中的完整容器 ID。复核 Engine 返回的身份并排除已识别的自身容器，停止宽限固定 5 秒，整个请求限 7 秒。33 项模块测试、授权单测和 2 项隔离特性真实进程回环通过。
- WP-62 Cron 的 `PUT /api/cron/tasks/{key}/schedule` 需要 `cron:write` 及 `spec`、`expectedSpec`。表达式或磁盘配置漂移返回 409，保存后只为变动的启用任务重建计时器，原值重试不新建历史。49 项模块测试、7 项隔离特性真实进程回环通过。
- WP-63 WebDAV 共享用户访问策略可按保存的原布尔值暂存，重启时才由监听器加载。保留共享原稿、同名本地账户优先级及文件内容。14 项模块测试、5 项隔离特性真实进程回环通过，撤销与恢复用例跨 4 次进程启动。
- WP-65 SMB 的 `GET/PUT /api/smb/settings/encryption` 分别报告保存和已加载的策略。首次加固需要原值和配置原稿匹配，重启后由受监督进程加载。31 项模块测试、配置 CAS 单测和 2 项隔离特性真实进程回环通过，夹具验证生成的 Samba 配置由 `desired` 切换为 `required`。
- WP-68 停用 HTTPS Webhook 草稿的 `timeoutMs` 支持 250 至 10,000 毫秒，清除覆盖后采用 10 秒默认值。管理员会话保存时校验修订、待投递状态和原稿，时限覆盖连接及响应正文。98 项模块测试和 1 项真实进程回环通过。
- WP-69 Linux 采样按原始字节解析 `/proc/<pid>/stat`，核对父 PID、启动 tick 和退出状态。非 UTF-8 进程名可以采样，僵尸和已退出进程清除基线。Debian 12 arm64 断网容器中 52 项模块测试和 1 项真实进程回环通过，macOS 上 51 项模块测试通过。
- WP-70 管理员上传原归档到 `POST /api/system/restore/preflight/recheck`，匹配返回 204，漂移返回 409。请求明确原摘要、目标修订及账号保留策略，沿用加密口令头、64 MiB、120 秒和单上传槽。42 项模块测试及真实进程回环通过，确认配置、归档和历史未写入。
- WP-72 设备可达性检查需 `wol:write`。仅尝试连接启动配置中的单个 RFC1918、ULA 或回环 TCP 地址，检查上限 2 秒，并与唤醒共用一个并发名额。返回可达、不可达或带原因的未知状态。40 项模块测试及 1 项隔离特性真实进程回环通过。
- WP-40 与 WP-84 管理台从新读取的保存记录发起 TTL 编辑，确认前后数值并带脱敏原值保存，完成后重新读取同一任务并核对同一记录。保留筛选及分页。268 项宿主测试、Wasm 严格 Clippy 和离线发布制品校验通过。在 Chrome 上使用真实 `fgate` 和临时配置，验证 TTL 预览时原稿仍为 120 秒，确认后一次 PUT 写入 275 秒并自动 GET 校验，现有筛选及其他记录字段保留。

合流后通过工作区格式、锁定依赖下全目标严格 Clippy、Actionlint 和差异检查。锁定工作区测试 3,313 项通过，27 项按默认条件忽略，其中 13 项 Pebble 回环随后单独运行并全部通过。集合包含 15 项管理 API 契约及指纹测试。原生目录同时校验排除本地文件原生写入路由后的可移植指纹。通知超时真实请求也验证有写入范围的令牌收到 403，管理员会话提交成功且审计遮蔽凭据。

### 2026-12-02 第六轮并行模块实现与验收

以 `82ae7f4` 为基线，10 个子代理滚动完成模块实现和定向验证。跨模块的路由权限与核心 OpenAPI 指纹统一合流。基线 Linux 全量测试已通过，供应链作业仍报告 `openidconnect 4.1.0` 依赖的 RUSTSEC-2023-0071。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46864161717)

- WP-28 与 WP-84 管理台按需 GET 当前 Web 运行拓扑。最多核对 64 个监听器及合计 64 个站点，校验活跃请求分项和总计，页面展示节点键、站点类型和匿名计数。
- WP-32 目录 Cloudflare DNS-01 可恢复尚未通知 CA 的订单。私有检查点绑定账户、凭据指纹、域、配置、profile 和 CA 同源。重启先按所有权清理 TXT，首次通知 CA 前持久消费检查点。15 项真实 Pebble 回环通过，其中两项覆盖同配置续接、配置漂移重开、出站取消和旧证书保留。
- WP-34 启用的纯 UDP 规则可预检追加一个回环监听端口。管理员用绑定原稿和请求的票据暂存守护重启，已有端口顺序保留。3 项真实 CLI 回环及配置漂移单测通过，覆盖暂存前权限、暂存期间旧会话、重启绑定失败恢复、同号码 TCP 独立和确认后双端口转发。
- WP-45 EasyTier 以 `easytier:write` 暂停或恢复当前托管实例。暂停意图和实际运行状态分别报告，恢复遵守实时出站限制。31 项模块测试和 2 项在基线叠加该切片的真实进程回环通过。
- WP-46 Cloudflare Tunnel 的 `manageTunnel` 托管开关由管理员会话按原稿修订暂存，分别报告已保存与已加载状态。复用启动校验及配置事务，重启后生效。69 项模块测试与 3 项隔离特性真实进程回环通过。
- WP-61 SFTP 列表仅接受管理员会话和预配置连接键。读取固定目录的直接成员名称与类型，单帧上限 64 KiB，最多 16 次 READDIR 及 128 个名称，超限拒绝整批。前后核对固定目录，SFTP v3 路径检查与目录打开分立，固定路径及父级需要可信远端管理员。原有 5 秒、4 并发槽和实时出站取消适用。82 项模块测试通过，含 16 项真实 SSH/SFTP 回环。
- WP-62 IPv6 字面量 DoH 以 IP SAN 核对 TLS，保留括号 HTTP authority，复用 Hickory 的查询缓存和重试。DNS 响应上限 65,535 字节并核对 ID、操作码和问题段。50 项模块测试通过，真实 IPv6 TLS 回环覆盖 HTTP/2、未知 CA、错误 SAN 及错配或超限响应。
- WP-62 与 WP-84 管理员按活动时区预览排程，确认后使用刚读的原表达式提交，再回读调度表达式及服务端返回的下次运行时间。响应冲突或不确定时重新读取并要求再次核对。
- WP-67 与 WP-84 仅在当前已读且显式可写的直接子目录中确认创建一个 basename。回读同一目录并核对完整相对路径，保留筛选和分页。沿用描述符锚定、软链拒绝和无覆盖语义。同名冲突或结果不确定时要求重读。
- WP-95 OpenWrt `service check-registration` 与打包共用 init 模板，只读比较默认路径或显式暂存文件。35 项模块测试、4 项 macOS CLI 测试及断网 Debian arm64 中执行 OpenWrt 分支的真实 CLI 验收通过。

管理台组合版通过 273 项宿主测试、Wasm 严格 Clippy 和离线发布制品校验。Chrome 使用真实 `fgate` 和临时配置核对三个入口。Web 拓扑在两次显式读取之间处理一次请求，计数由 0 变为 1。Cron 预览时保存值仍为 `@daily`，确认后写入 `@hourly` 并回读，任务保持停用。存储预览时目标目录尚未创建，确认后在所选父目录内新建条目并重新读取该目录。

工作区格式、全目标严格 Clippy、Actionlint、差异检查与 15 项 API 契约测试通过。两次完整运行均为 3,317 项通过、1 项失败、29 项按默认条件忽略。第一次的授权回环在同一构建隔离复跑 3 次及完整复验中通过。完整复验的既有 UPnP 清理用例在同一制品的 12 项串行套件及单项复跑中通过。默认构建的 15 项 Pebble 回环另行全部通过。

### 2026-12-02 第七轮并行模块实现与验收

以 `cd8a73f` 为基线，10 个子代理分模块交付。管理 API 的核心及两种可选目录指纹统一合流。基线 Linux 测试通过，供应链作业仍报告 `openidconnect 4.1.0` 引入的 RUSTSEC-2023-0071。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46876454784)

- WP-23 目录监听可用 `clientIdleWriteSecs` 设定 HTTP/1 实际 write 或 flush 的连续阻塞上限。0 禁用，1 至 3600 表示秒。写入进度重置计时，升级后的隧道停止计时。331 项 Web 单测及两项真实网关回环通过，明文回环覆盖受控响应背压。
- WP-35 直接管理员会话可预检和追加一个 TCP 回环端口。票据绑定当前原稿、规则和端口。适用范围为启用的单地址族显式回环规则，采用固定上游端口并关闭自动防火墙和 SPA。暂存时原监听继续转发，待确认阶段保护候选配置。3 项真实进程回环及 2 项定向单测通过。
- WP-40 DDNS 单记录启停沿用 `ddns:write`，可同时提交已保存的七字段脱敏原记录。发生漂移返回 409，旧请求保持兼容，暂存的变更重启生效。92 项模块测试与 1 项真实进程回环通过。
- WP-42 STUN 在关停时允许已发出的单次 UPnP 添加请求在现有 HTTP 时限内返回。取得有效回执后依所有权检查清理，关停后跳过永久租约回退。76 项模块测试通过，含两项确定性本机回归。请求超时或传输失败的一部分结果仍可能未知。
- WP-54 与 WP-91 授权夹具分开观察 TCP 和 UDP 生命周期，并在查询拒绝后的状态前等待实际处理证据。2 项真实进程测试和同一制品上原波动项连续 4 次复跑通过。生产协议识别的互操作仍单独验收。
- WP-60 与 WP-84 只有服务端允许停止且运行中的完整容器身份能在管理员界面发起确认。确认前重新读取详情，发送一次停止操作后读取清单核对。20 项 Docker 管理台测试及 2 项真实进程和模拟 Engine 回环通过。
- WP-64 FTP 被动池预检和条件暂存接受同时提供的 `expectedPassiveStart`、`expectedPassiveEnd`。新配置或变更的固定区间最多 512 个端口，控制端口须在区间外。4 项真实进程回环及配置 CAS 测试通过，验证重启前旧 EPSV、重启后固定端口上的 TLS 数据传输。
- WP-68 与 WP-84 管理台可确认调整或恢复停用静态 HTTPS Webhook 草稿的超时，使用原修订提交后回读。14 项通知定向测试通过。
- WP-70 与 WP-84 管理台可由管理员明确确认上传 ZIP 的复验，复用同一浏览器文件、摘要、目标修订和保留账户策略。成功回执显示 30 秒，文件或选择变化丢弃旧结果。21 项备份定向测试通过。
- WP-94 管理员可从受信签名清单预检取得进程内 10 分钟有效的上传证明。流式核验有单并发、128 MiB 及 5 分钟操作期限，结果包含文件名、摘要和字节数。5 项定向验收及 1 项真实进程装配回环通过。

组合管理台的 280 项宿主测试、Wasm 严格 Clippy 和离线发布制品校验通过。真实 Chrome 通过临时 `fgate` 验证 Webhook 超时从默认值保存为 1500 毫秒再恢复，每次提交后均回读。对同一 ZIP 预检返回 200、明确确认复验返回 204，临时配置原值保持。

锁定离线工作区全量通过 3,325 项，29 项按默认条件忽略。上轮波动的授权回环和 UPnP 清理在本次完整运行均通过。默认构建的 15 项 Pebble 回环随后全部通过。全目标严格 Clippy、格式、Actionlint、差异和 15 项管理 API 契约检查通过。

### 2026-12-02 第八轮并行模块实现与验收

以 `c1ec2a8` 为基线，10 个子代理分模块交付。管理 API 对新增会话权限、上传边界与严格 DDNS 路由统一合流。基线 Linux 测试通过，供应链作业仍报告 `openidconnect 4.1.0` 引入的 RUSTSEC-2023-0071。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46882126153)

- WP-23 在目录 HTTPS 站点上可配置 `upstreamCaFile: "private-ca.pem"`。从私有配置目录读取单个 ASCII 文件名，拒绝路径逃逸及符号链接，最多 64 KiB 和 16 张 PEM 根证书。业务请求及健康探测共享站点独立信任池，保留证书身份校验。2 项真实 TLS 回环及 331 项 Web 单测通过，覆盖错误私有根、错误 SAN、跨站隔离、拒绝无效重载及合法私有根更新。
- WP-35 与 WP-54 编译后的规则只运行已启用协议的识别器，保留启用协议间相对顺序、超时、默认转发及认证检查。104 项模块测试通过，验证正常协议选择和默认转发。
- WP-40 与 WP-84 管理台确认单条保存记录的启停后提交七字段脱敏原值到专用 `enable-conditional` 路由，随后回读。原值缺省或为空拒绝，漂移返回 409，旧服务的 404 或 405 会收回操作并刷新。独立 DDNS 真实 `fgate` CLI 回环及 22 项 DDNS 页面测试通过。
- WP-42 现有 STUN TCP 模块运行时将映射和保活与规则一同等待。手动重启和配置替换在旧映射清理后再重新绑定，手动重启期间独立 UDP 规则保持监听及映射。78 项模块测试通过，含两项 TCP 假网关回归，目录生产入口仍按既有范围接入 UDP。
- WP-45 与 WP-84 管理员可从管理台确认暂停或恢复 Tailscale、NetBird 与 EasyTier 实例。确认前重新读取意图，单次提交后回读，意图、实际进程和 PID 分别显示。3 项定向测试及 Wasm 检查通过。
- WP-55 启用且已加载的原生 WAF 实例可通过 `GET/PUT /api/waf/instances/{key}/enforcement` 读取或条件暂存加固。管理员按当前修订从检测暂存为拦截，重启生效。39 项模块测试、3 项真实进程回环通过，覆盖权限、原稿漂移、幂等及重启前后防护行为。
- WP-66 可选 `settings.binSha256` 固定现有本机 `binPath` 的 SHA-256，填写 64 个十六进制字符。最多读取 128 MiB，从校验通过的私有副本启动及自动重启，并在正常退出时清理。21 项模块测试与 2 项真实进程回环通过，覆盖来源替换后的自动重启及下一次启动时的校验拒绝。
- WP-70 管理员可使用原始归档摘要和配置修订暂存单个内存恢复候选。候选限定 16 MiB，保留账号，5 分钟主动回收。可查看脱敏摘要、按 ID 取消或从同一原始字节复验，加密归档复验时重新提供口令。44 项模块测试及 1 项最小备份与存储特性的真实进程回环通过。
- WP-92 fnOS FPK 在私有暂存阶段检查目标 ELF 架构、类别、字节序与可执行入口。27 项打包测试通过，Rust 与 Zig 交叉生成的 x86_64 和 aarch64 Linux ELF 均成功暂存。错架构、无入口或其他格式的制品拒绝后原暂存项目与旧 FPK 保留。
- WP-94 与 WP-84 管理员系统页接入签名清单预检与原始制品流式核验。保留清单原始 UTF-8 字节，将短时证明绑定当前文件选择，支持取消并核对文件名、SHA-256 和字节数。3 项定向测试及 Wasm 检查通过。

组合管理台的 286 项宿主测试、Wasm 严格 Clippy 和离线制品校验通过。真实 Chrome 验证 DDNS 单记录启停的预览、提交和回读。两次确认分别发送一次 `enable-conditional` 写入并重新读取保存记录，任务原状态及记录 TTL 保持。

锁定离线工作区全量通过 3,334 项，29 项按默认条件忽略。全量覆盖真实配置分流和合法授权回环。默认构建另行执行的 15 项 Pebble 回环全部通过。15 项 API 契约、全目标严格 Clippy、格式、Actionlint 和差异检查均通过。

### 2026-12-02 第九轮并行模块实现与验收

以 `01582a7` 为基线，10 个子代理分模块实现与验收。核心管理 API 票据说明、任务状态与验证记录统一合流。基线 Linux 测试通过，供应链作业仍报告 `openidconnect 4.1.0` 引入的 RUSTSEC-2023-0071。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46886425541)

- WP-32 与 WP-33 目录 ACME 支持 `certs[].acme.keyType: "P384"`，缺省继续使用 P256。重启切换时保留有效旧证书，沿用账户身份，未完成订单按叶密钥类型绑定。17 项本机 Pebble 回环通过，包括健康证书换曲线、旧证书继续服务和不同曲线的未完成订单替换。
- WP-34 目录转发可为已启用的单 TCP 回环规则预检追加一个监听端口。目标端口须固定，关闭自动防火墙，票据绑定规则、请求及原始配置。暂存期间旧连接仍能双向转发，重启绑定失败可恢复原配置。4 项真实进程回环及 2 项定向单测通过，覆盖 TCP/UDP 同号独立、协议票据分离及两个监听的确认。
- WP-42 目录可配置一个启用的 TCP STUN 诊断，限定显式 IPv4 回环源和单个回环对端，`localPort:0` 由系统分配端口，同时设置 `disableCheck:true`、`disableForward:true`。报告实际连接源地址和映射结果，实时出站限制关闭连接。该诊断的结果独立于 DDNS 和通知。80 项模块测试与 2 项真实进程回环通过。
- WP-55 与 WP-84 Web 管理台可按需读取可用原生实例的防护模式，管理员确认后重新读修订才条件提交加固并回读。保存及已加载模式分别展示。3 项定向宿主测试及严格 Wasm 检查通过。
- WP-64 FTP/FTPS 控制连接上限支持 `maxConnections` 的 1 至 512，缺省 512。变更预检及保存需 `expectedMaxConnections`，重启后激活并分别显示保存和运行额度。31 项模块测试及 5 项真实进程回环通过，覆盖重启、满额拒绝与会话释放后补位。
- WP-66 与 WP-84 File Browser 管理台可按需读取 WebDAV 开关与会话期限。确认前复读原值、提交后回读，并分别展示保存及运行策略。6 项定向宿主和 Wasm 严格检查通过。
- WP-67 与 WP-84 已读可写的直接子目录可显式声明重命名能力。管理台以当前父项、所选普通文件和新鲜元数据为条件确认同目录改名，核对回执并再次读取同一目录。36 项存储管理台宿主和 1 项最小特性真实进程回环通过，覆盖同名拒绝及目标原字节保留。
- WP-70 与 WP-84 管理台可在已比较的同一 16 MiB 以内明文 ZIP 上确认暂存内存候选，按原 ID 读取摘要、复验或丢弃。页面核对原摘要、配置修订和保留账号策略，收回过期或换文件后的本地候选。23 项备份定向宿主和 Wasm 严格检查通过。
- WP-91 管理台 CI 作业使用 `cargo xtask ci ui --browser`，对当次 Wasm 制品启动隔离的真实回环网关，通过已安装 headless Chrome 核对浏览器渲染的登录表单。macOS Chrome 正向通过，挂起浏览器约 46 秒到达截止后进程组已清理。42 次 CI 单测执行及定向严格 Clippy、Actionlint 通过。
- WP-93 与 WP-94 离线 `fgate verify-release --directory DIR --checksums FILE --signature FILE` 先验证受信清单，再逐一流式校验清单制品，只有全体匹配才输出整体验收。Unix 对目标目录使用描述符锚定，并复核目录与成员状态。3 项 macOS 真实 CLI 测试通过，包括单文件兼容、后项损坏或缺失及符号链接拒绝。非 Unix 使用标准库路径和元数据复核。

组合 `cargo xtask ci ui --browser` 通过 295 项管理台宿主测试、Wasm 严格 Clippy、离线制品构建及真实 Chrome 登录烟测。真实 Chrome 交互另验收同一 ZIP 预检、暂存 201、复验 204 及丢弃 204，原配置保持。直接子目录改名在确认前保留原文件，确认后重取源元数据，并经写入回执和同目录回读核对新文件及内容。

锁定离线工作区全量 3,341 项通过，32 项按默认条件忽略。默认构建随后单独运行的 17 项 Pebble 回环全部通过，包含本轮 P384 的订单和证书切换。15 项 API 契约、全目标严格 Clippy、格式、Actionlint 和差异检查均通过。

### 2026-12-02 第十轮并行模块实现与验收

以 `270d621` 为基线，由 10 个子代理交付。基线 Linux 工作区和管理台浏览器作业均通过，供应链作业报告 `openidconnect 4.1.0` 引入的 RUSTSEC-2023-0071。已核对上游发布及依赖约束，尚无该上游的兼容修复版本。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46892887472) · [上游依赖](https://raw.githubusercontent.com/ramosbugs/openidconnect-rs/4.1.0/Cargo.toml)

- WP-20 直接管理员可预检及条件暂存首个启用的显式回环 Web 监听端口。票据绑定原稿、监听键和目标端口，守护重启后激活，绑定失败回退。两项真实进程守护回环通过，覆盖旧监听暂存期继续服务、回退与确认。
- WP-25 受信外部 OIDC 提供方明确声明 ES384 时可验证该类 ID token，仍核对签发方、受众、nonce 与签名；显式算法列表与本地支持集合取交集。两项真实本机回环通过，覆盖公钥轮换和未声明算法拒绝。
- WP-46 与 WP-84 Cloudflare Connector 管理台可读取保存与加载状态，确认后使用原修订条件保存并回读。3 项定向宿主及 Wasm 严格检查通过。
- WP-61 管理员可向 `POST /api/webterminal/security/sftp-file-stat/{key}` 提交一个固定目录内的单文件名。响应仅含名称、类型和大小。沿用主机指纹、5 秒和 4 槽上限，使用 REALPATH 和 LSTAT 核对固定目录及文件，SFTP v3 各次检查属于独立观测。84 项模块测试与 2 项真实进程回环通过。
- WP-62 HTTP 任务的 `GET/PUT /api/cron/tasks/{key}/http-timeout` 支持 1 至 600 秒的单字段原值条件更新。当前执行沿用启动时的期限，下一次执行使用保存值，触发时刻保留。50 项模块及 8 项真实进程回环通过。
- WP-65 与 WP-84 SMB 管理台可确认按原值暂存强制加密，回读并分别展示已保存与加载模式，重启后生效。7 项定向宿主及 Wasm 严格检查通过。
- WP-67 原生平台支持 `POST /api/storage/files/{key}/sha256`。沿既有内容权限和共享读并发，以路径描述符锚定读取常规文件，拒绝链接及超限，复核文件状态。最多 64 MiB 及 5 秒，响应仅含相对路径、大小及摘要。21 项模块与 1 项最小特性真实进程回环通过，首跑连接重置后同构建完整重跑通过。
- WP-70 与 WP-84 管理台接受明文 ZIP 或符合 FerrumGate、Gately 头部的 `.zip.enc`。加密预检、暂存及复验逐次输入口令，经既有同源头传输并清空输入，候选沿用保持现有账号的约束。25 项定向宿主及 Wasm 严格检查通过。
- WP-71 `/api/nettools/ping-loopback` 继续支持 IPv4 空对象，新增 `{"family":"ipv6"}` 固定一次 `::1`。源和目标均为回环，沿用权限、拒绝列表和实时出站限制。macOS 实际内核双族回显、58 项模块及 2 项真实进程回环通过。
- WP-72 与 WP-84 管理员读取设备就绪后可显式检查所配置设备的 TCP 可达性。状态绑定当前设备快照，出站策略变化会清除旧结果，并独立展示设备电源语义。8 项定向宿主及 Wasm 严格检查通过。

组合管理台的 306 项宿主测试、Wasm 严格 Clippy 和离线制品核对通过。真实 Chrome 以合成 Gately 加密归档验证预检 200、暂存 201、复验 204 及丢弃 204。每次提交都清空对应输入，归档涉及的目标配置与现有账号保持原值。

锁定离线工作区全量 3,346 项通过，32 项按默认条件忽略。默认构建随后单独通过 17 项 Pebble 回环。全目标严格 Clippy、格式、Actionlint、差异及 15 项管理 API 契约检查通过。

### 2026-12-02 第十一轮并行模块实现与验收

以 `da39ec8` 为基线，由 10 个子代理交付。基线 Linux 工作区和管理台浏览器作业通过，供应链作业仍报告 `openidconnect 4.1.0` 引入的 RUSTSEC-2023-0071。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46899404735)

- WP-09 与 WP-84 日志固定来源支持可选 UTC 日期范围，结束日包含全天。更早页和 CSV/JSONL 导出沿同一已应用的时间及级别条件。8 项管理台宿主及 3 项真实 TCP 回环通过，覆盖轮转文件、纳秒日界、分页和导出。
- WP-23 与 WP-84 HTTPS 代理站点支持按原始配置修订条件保存 `upstreamCaFile`。该修订绑定监听和站点，完整配置复核后单字段保存，重载或重启生效。2 项宿主和真实 TLS 回环通过，覆盖过期及跨站修订拒绝、无效 PEM 保留原稿和仅选中站点激活。
- WP-31 `GET/PUT /api/ssl/certs/{key}/rotation` 核对已上传叶证书的 SHA-256、到期时间和修订，再条件暂存证书与配对密钥。启用条目须保留 DNS 和 IP SAN，且关闭自动续签及部署目标。真实 TLS 回环验证重载前继续提供旧证书、重载后提供新证书，以及原稿漂移和密钥错配拒绝。
- WP-44 与 WP-84 FRP 管理台对单一无歧义客户端分别展示已保存与启动清单状态。确认后复核原值和修订，再条件提交并回读。6 项定向宿主及 Wasm 严格检查通过。
- WP-62 与 WP-84 管理员可对已读 HTTP 任务确认 1 至 600 秒的超时。写入前重读原值，提交后回读。下一次执行用新期限。11 项定向宿主及 Wasm 严格检查通过。
- WP-64 与 WP-84 管理台可读取已保存与已加载的 FTP 连接额度，按已读原值预检。确认前再读并校验，单字段保存后回读。缺少额度字段或预检回执不一致时收回确认。10 项定向宿主及 Wasm 严格检查通过。
- WP-67 与 WP-84 管理台可从当前已读的本地普通文件详情显式核对 SHA-256，根目录和直接子目录均适用，含只读挂载。结果核对相对路径、文件大小及十六进制摘要，条目改变时失效。38 项定向宿主及 Wasm 严格检查通过。
- WP-70 管理员明确确认候选 ID、归档摘要和配置修订后，可通过 `POST /api/system/restore/candidate/apply-backup-retention` 恢复现有 `backup.json` 的保留数量和天数。单文件原稿 CAS 与历史沿用配置事务，修改后重启加载。44 项模块与 2 项真实进程回环通过，验证旧原稿和待确认拒绝、账号和令牌保留、按次消费以及 `fgate rollback` 逐字节恢复。
- WP-71 与 WP-84 管理台根据服务能力显式发起一次 IPv4 或 IPv6 回环。发送前重读出站设置，结果绑定任务与地址族，由用户手动读取。11 项宿主及 Wasm 严格检查通过。
- WP-94 管理员可向 `/api/system/upgrade/artifact/stage` 上传带受信签名证明的制品。Unix 由配置目录描述符创建并立即解除文件名关联，写入与 SHA-256 均通过后发布单槽回执，保留五分钟。上传最多 128 MiB 及五分钟，支持读取回执、按 ID 丢弃与主动回收。8 项升级模块和 1 项真实最小进程回环通过。非 Unix、离线目录及缺少独立信任时报告不可用。

组合管理台的 325 项宿主测试、Wasm 严格 Clippy 和离线制品核对通过。真实 Chrome 验证 Cron 超时从 30 秒条件保存为 90 秒，保留任务启用状态和排程。FTP 预检阶段原值保持 64，确认后保存值为 128，已加载值仍为 64。只读本地挂载的文件从详情显式发起一次摘要请求，结果与本机 SHA-256 一致。

锁定离线工作区全量 3,352 项通过，32 项按默认条件忽略。默认构建随后单独通过 17 项 Pebble 回环。15 项管理 API 契约、全目标严格 Clippy、格式、Actionlint 及差异检查均通过。

### 2026-12-02 第十二轮并行模块实现与验收

以 `ef1d924` 为基线，由 10 个子代理交付，按功能拆分共享管理接口。API 目录对新增 WAF、Cron 与 WebDAV 路由统一核对权限。基线 Linux 测试与管理台浏览器作业通过，供应链作业仍报告 `openidconnect 4.1.0` 引入的 RUSTSEC-2023-0071。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46905839465)

- WP-31 与 WP-84 证书管理台从唯一已上传条目读取已保存指纹、期限和修订。管理员选择配对 PEM 后确认，复读同一修订才提交一次，再核对回读。支持 WebCrypto 时核对新叶指纹，文件输入在确认、取消或离开条目时清空。11 项定向宿主和 Wasm 严格检查通过。
- WP-32 与 WP-41 目录 ACME DNS-01 支持 `provider:"tencentcloud"`，显式配置 `zone`、字符串正整数 `zoneId` 及私有 `tokenFile` 中的 `SecretId` 和 `SecretKey`。创建记录时写入一次性备注，续接及清理核对提供方和区域、记录 ID、名称、类型、值与备注。18 项真实本机 Pebble 回环通过，新增试验覆盖合成 DNSPod 签发、重启清理及同值外部 TXT 保留。真实 DNSPod 账户联调待验。
- WP-35 与 WP-84 管理台可为在用的单回环规则预检追加一个 TCP 端口。零风险和本次票据满足后，管理员才确认暂存，随后进入已有系统确认流程。3 项定向宿主和 Wasm 严格检查通过。
- WP-55 管理员可用 `POST /api/waf/instances/{key}/enforcement/apply` 条件热应用已保存的拦截模式。修订绑定完整原稿、实例和实际加载模式。复用已编译规则，运行时原子切换所选实例，兄弟实例保持原检测状态。39 项模块测试和 3 项真实进程回环通过，覆盖原稿或运行策略漂移拒绝、实际拦截及重启。
- WP-62 停用且没有执行的单任务支持预检和确认清理。30 秒单槽票据绑定原始 `cron.json` 字节及任务键，写入后保留其它字段、计时与历史。50 项模块测试和 9 项真实进程回环通过，覆盖过期、错键、在途、漂移及历史。
- WP-67 `POST /api/storage/mounts/{key}/webdav-check` 仅向已配置的只读 HTTPS WebDAV 来源检查根集合。通过显式单 CA 校验身份，固定 Depth 0，限 5 秒与 64 KiB，遵从实时出站取消，并只返回集合核验结果。21 项模块及 2 项真实进程串行回环通过，覆盖证书、范围、跳转、超限与取消。并行首跑的旧本地回环发生连接重置，串行复查通过。
- WP-69 `/api/perf/processes` 新增 RFC3339 采样时间、单调快照年龄和行级可用、不可用、退出保留状态。退出宽限保留最后指标时间。51 项模块测试及 macOS 真实 API 回环通过，断网 Debian arm64 容器也验证了真实监督子进程。
- WP-70 与 WP-84 管理台从含有现有 `backup.json` 的候选进入两个保留字段恢复流程。确认前重读候选 ID、摘要及配置修订，加密候选重新输入口令。提交后回读保存值，变更重启生效，并沿已有历史回滚。26 项定向宿主及 Wasm 严格检查通过。
- WP-94 与 WP-84 制品页面使用受信清单与短时证明，可确认上传暂存，核对名称、SHA-256、大小和 ID，显式读取或按该 ID 丢弃。5 项定向宿主和 Wasm 严格检查通过。
- WP-95 OpenWrt 支持 `fgate service status --json`，投影固定 `state` 字段，查询限 64 KiB 和 5 秒。36 项模块测试和 5 项默认真实 CLI 通过，断网 Debian arm64 容器使用合成 procd 验证三种状态、脱敏、超限与截止。OpenWrt 实机待验。

组合管理台 334 项宿主、Wasm 严格 Clippy 和离线制品核对均通过。真实 Chrome 使用临时配置执行 ZIP 预检、候选暂存和明确确认，在写入前读到 12 份、30 天，提交一次后回读为 5 份、8 天。账号和备份启用状态保持。

首次锁定离线工作区全量为 3,354 项通过，33 项按默认条件忽略。既有本地存储回环出现一次连接重置，EasyTier 状态目录清理出现一次超时。同一测试制品上存储套件并行复跑 6 次、EasyTier 对应用例串行复跑 3 次均通过。另有 18 项默认构建 Pebble 回环通过。15 项管理 API 契约、全目标严格 Clippy、格式、Actionlint 及差异检查通过。

以两个测试线程完整重跑，3,355 项通过，33 项按默认条件忽略。存储与 EasyTier 的原失败项通过。既有 FRP 模拟安装用例在第二次全量出现一次失败，该用例在首次全量及随后同一制品的 3 次隔离复跑均通过。三项波动均保留原始与复验记录。

### 2026-12-03 第十三轮并行模块实现与验收

以 `1153c82` 为基线，10 个子代理分模块交付。基线 Linux 工作区及管理台浏览器作业通过，供应链作业仍报告 `openidconnect 4.1.0` 引入的 RUSTSEC-2023-0071。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/46916109012)

- WP-32 DNS-01 首次通知 CA 前保存验证已启动标记。重启可续接同源、账户、域、算法及配置匹配且全部授权有效的 Ready 订单。已通知而仍 Pending 时重新下单，目录模式在发送 CSR 前持久消费检查点。20 项真实本机 Pebble 回环通过，包含新增的 Ready 续接和 Pending 重建。
- WP-35 同一回环 TCP 预检和保存接口支持 `live:true`，独立票据域并核对直接管理员确认。健康的单地址族回环规则在运行配置仅差所选端口时先绑定，再原稿 CAS，随后发布监听。既有连接继续转发。104 项模块和 3 项真实进程回环通过，覆盖失败保护、重启持久化和历史回滚后的旧拓扑。
- WP-55 与 WP-84 管理台对已保存拦截、仍加载检测的原生实例提供热应用确认。提交前重读双状态和修订，单次 POST 后核对实际加载模式。5 项宿主及 Wasm 严格检查通过。
- WP-62 与 WP-84 已读、仍停用的 Cron 单任务可在管理台预检并确认清理。30 秒票据随筛选、页码或选择失效，确认前复读，提交后回读任务清单和历史回滚提示。14 项宿主及 Wasm 严格检查通过。
- WP-64 FTP 预检和暂存可用 `expectedIdleTimeout`、`expectedConnectionTimeout` 核对有效秒数。保存后重启加载，接口区分保存和已加载期限。31 项模块及 5 项真实进程回环通过，包含认证、被动数据及空闲截止与连接补位。
- WP-67 `POST /api/storage/mounts/{key}/webdav-list` 对已配置且显式信任的只读 HTTPS 来源发固定 Depth 1 请求。复核同源根集合与直接成员，最多 5 秒、64 KiB、256 项，受实时出站取消。只返回名称、目录标记及可用大小。21 项模块及 1 项真实 HTTPS 进程回环通过。
- WP-69 与 WP-84 管理台沿按需读取展示快照采样时刻、读取时年龄及行级可用状态，退出保留行继续展示末次指标时刻。3 项定向宿主及 Wasm 严格检查通过。
- WP-70 管理员可通过 `POST /api/system/restore/candidate/apply-backup-schedule` 从已复验候选恢复已存在备份配置的单个合法本地调度字段。沿用候选绑定、事务锁、原稿 CAS、历史及重启契约。44 项模块及 2 项真实进程回环通过，包含无效调度拒绝、按次消费和逐字节回滚。
- WP-94 当前已验证 Unix `.tar.gz` 暂存制品可按 ID 做只读流式布局预检，复核完整归档、普通文件与目录、根 `fgate` 可执行头。限 15 秒、1,024 成员及 272 MiB 解压量，沿用单槽和到期取消。9 项升级模块及 1 项真实最小进程回环通过。
- WP-95 Linux `fgate service status --json` 对固定 `ferrumgate.service` 使用 `systemctl show`，投影 `loadState`、`activeState` 和 `subState`，限 64 KiB 及 5 秒。38 项模块测试与离线 Debian arm64 容器中合成 systemctl 的真实 CLI 核对通过。

组合管理台 341 项宿主、Wasm 严格 Clippy 和离线制品核对通过。真实 Chrome 验证 WAF 先暂存拦截、加载值仍为检测，随后确认一次热应用请求并回读为拦截。Cron 预检时两项临时任务均在，确认后只移除选中的停用任务并回读清单。

锁定离线工作区全量 3,359 项通过，35 项按默认条件忽略。默认构建随后单独通过 20 项 Pebble 回环。15 项管理 API 契约、全目标严格 Clippy、格式、Actionlint 和差异检查通过。

### 2026-12-03 第十四轮并行模块实现与验收

以 `5fdd828` 为基线，10 个子代理分模块交付。GitHub 回读第十三轮提交时仍无 Actions 运行记录，主线 CI 工作流处于启用状态。最近可回读的 Linux 全量和管理台浏览器作业已通过，供应链仍报告上游 RSA 依赖公告。[最近一次已完成的 CI](https://github.com/houseme/ferrumgate/actions/runs/46916109012)

- WP-20 次级已启用的显式回环 Web 监听器可经 `secondary-port/preview` 及 `secondary-port` 保存。直接管理员、1 KiB 输入、独立票据绑定原稿与目标端口。3 项真实进程回环通过，覆盖暂存期旧连接、重启绑定失败原字节回退及确认。
- WP-35 与 WP-84 协议分流管理台可选热追加或守护重启。模式变化废弃旧票据，两种模式核对各自回执，提交后重读规则和实际监听。9 项定向宿主及 Wasm 严格检查通过。
- WP-45 Unix NetBird 托管可用 `settings.programSha256` 配置 64 字符十六进制摘要。源文件、祖先信任及最多 128 MiB 限制经核对后，监督器从私有校验副本启动并在子进程异常退出后复用。正常退出回收副本，强制终止主进程可能遗留私有临时目录。32 项模块测试及 2 项真实本机回环通过。
- WP-62 Cron HTTP 任务支持查询并取消一次在途请求。用该次运行 ID 确认，过期或错误 ID 返回冲突，取消与自然完成共用同一仲裁锁。仅取消事件增加 `cancelled` 标记。52 项模块及 10 项真实进程回环通过，覆盖连接关闭、旧 ID 隔离和调度保持。
- WP-64 与 WP-84 FTP 管理台按有效原值预检所选空闲与连接期限，确认前复读，提交后回读保存及加载值。支持用 0 表示已有默认期限。13 项文件服务定向宿主及 Wasm 严格检查通过。
- WP-67 `POST /api/storage/mounts/{key}/webdav-list-child` 仅管理员会话接受 1 KiB 内的单层目录名。沿固定受信 HTTPS 根检查子集合的直接成员，5 秒、64 KiB、同源、容量及实时取消保护适用。21 项模块及 2 项真实 HTTPS 回环通过，涵盖授权、路径和取消。
- WP-70 `apply-backup-schedule-and-retention` 在同一管理员候选确认中复核计划、数量及天数，再进行一次现有 `backup.json` 原稿 CAS，保留配置历史。44 项模块及 2 项真实进程回环通过，验证错误字段拒绝、重启加载与逐字节回滚。
- WP-70 与 WP-84 管理台可单独选择从已复验候选恢复现有备份调度。确认前复读该候选和绑定，提交后显示回读的 UTC 调度。加密候选重新输入口令。28 项宿主及 Wasm 严格检查通过。
- WP-94 与 WP-84 管理台可对当前可信暂存 `.tar.gz` 回执显式发起归档结构检查。核对当前 ID、文件名、摘要及大小，再展示成员数和根二进制字节数。7 项宿主及 Wasm 严格检查通过。
- WP-95 macOS `fgate service status --json` 返回 launchd 注册状态 `loaded` 或 `inactive`。默认系统域，`--user` 选当前有效 UID 的 GUI 域，限 5 秒及 64 KiB。40 项模块、5 项 CLI 及真实 macOS 两个固定只读查询通过，实际已加载状态由模拟测试覆盖。

锁定离线工作区重跑通过 3,368 项，35 项按默认条件忽略。首次运行的本地存储用例出现连接重置，现直接断言超限一字节时先返回 HTTP 413，修正后两项存储回环连续复测五轮通过。20 项 Pebble 回环、15 项管理 API 契约、全目标严格 Clippy、格式、Actionlint 和差异检查通过。

管理台 351 项宿主测试、Wasm 严格 Clippy 和离线构建通过。Chrome 验证了从上传 ZIP、预检、复验、按原值确认到回读备份调度的完整流程。只发出一次应用请求，备份启用状态和两个保留字段保持原值。

Chrome 在 Unix 目录管理模式下通过协议分流热追加。预检前后原端口配置保持原样，确认只发出一次写请求，再回读运行状态并连接到新端口。使用 `--admin-listen` 覆盖管理地址的启动模式仍拒绝该操作。

### 2026-12-03 第十五轮并行模块实现与验收

以远程 `main` 的 `3685190` 为基线。第十四轮远端格式、全量测试、管理台、模块一致性、Clippy、特性隔离和七个构建变体已通过。供应链门禁报告 `RUSTSEC-2023-0071`，`fg-auth` 依赖的 `openidconnect 4.1.0` 仍要求 `rsa 0.9`，项目锁定为 `0.9.10`。RustSec 列出的修复范围从 `0.10.0` 开始，需在上游升级父依赖或完成具有等价身份测试的依赖迁移后再关闭该项。[第十四轮 CI](https://github.com/houseme/ferrumgate/actions/runs/46932952160) · [RustSec 公告](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) · [上游发布清单](https://raw.githubusercontent.com/ramosbugs/openidconnect-rs/4.1.0/Cargo.toml)

- WP-20 与 WP-84 管理台支持管理员预检并暂存启用的次级回环 Web 监听端口。保存前复读原配置，提交后复读保存端口和待重启状态。系统页负责重启和最终确认。33 项定向宿主测试及 Wasm 严格检查通过。
- WP-45 NetBird 实例状态增加 `programPinConfigured` 与 `runningProgramVerified`。后者描述本次采样的运行进程是否由监督器通过已校验副本启动。暂停意图与实际进程状态分别报告。32 项模块及 2 项真实最小 CLI 回环通过，包含源文件替换后的重启、暂停以及旧配置。
- WP-60 与 WP-84 Docker 管理台按完整容器 ID 按需读取最多 1,000 行 PID、父 PID 和常驻内存，沿用选择与刷新失效逻辑。22 项定向宿主测试及 Wasm 严格检查通过。
- WP-62 与 WP-84 Cron 管理台可读取当前 HTTP 执行。管理员确认前复核 ID，只提交该次运行，然后回读当前状态。只读会话可观察，历史兼容旧记录并标注已取消。17 项定向宿主测试及 Wasm 严格检查通过。
- WP-64 FTP 与 FTPS 已建立的数据通道按加载后的有效空闲秒数计时，有进展则重新计时。停滞时关闭数据连接并返回 426，控制连接仍可接受命令。32 项模块及 5 项真实 CLI 回环通过，覆盖列表、上传、下载、取消及已写入的部分内容。
- WP-67 与 WP-84 WebDAV 管理台可显式读取受信只读根，并按已读取的目录名请求一个直接子目录。展示名称、类型和大小，仍由后端核验 HTTPS 信任及出站策略。3 项新增宿主测试及 Wasm 严格检查通过。
- WP-68 与 WP-84 通知管理台可更新停用 Webhook 草稿地址。写入前复核同一草稿修订，确认和回读只展示脱敏信息，保存不触发投递。17 项定向宿主测试及 Wasm 严格检查通过。
- WP-70 与 WP-84 备份管理台可在一次确认中恢复调度、份数与天数，并重读三项保存值。保留单项操作，沿用候选 ID、摘要及配置修订。30 项定向宿主测试及 Wasm 严格检查通过。
- WP-94 与 WP-84 暂存升级制品校验根 `fgate` 的 ELF 或 Mach-O 格式及 CPU 架构，与六个官方 Unix 归档目标核对。管理台显示识别结果。通用归档继续按已有结构约束检查，ELF ABI 与实机运行需单独验证。10 项后端、1 项真实最小 CLI 及 7 项宿主测试通过。
- WP-95 Windows `fgate service status --json` 通过原生 SCM 收集固定服务的七种状态或 `not-installed`。只申请连接和状态查询权限，CLI 等待限 5 秒。新增 Windows 原生只读 CI 作业。40 项模块、5 项 macOS CLI 回归及 Windows GNU/MSVC 目标检查通过，Windows 本机运行待 CI 验证。

管理台从最终源码重新编译，367 项宿主测试和 Wasm 严格 Clippy 通过，离线制品可在真实浏览器加载。Chrome 验证联合备份恢复只发出一次应用请求，三个保存字段同时更新且备份启用状态保持原值。停用 Webhook 草稿的浏览器流程核对取消清空、确认前原值及确认后的脱敏回显，3 次 GET 和 1 次 PUT 均返回 200，渠道保持停用。Cron 页面用 3 次状态读取和 1 次确认取消结束已观察的执行，本机 HTTP 上游收到断开，排程保持原值。

macOS arm64 与 Rust stable 1.100.1 锁定离线全量通过 3,370 项，35 项默认忽略。另有 20 项 Pebble 回环与 15 项管理 API 契约通过。工作区全目标严格 Clippy、格式、差异和 Actionlint 通过。Windows 专用的 `windows-service 0.8.1` 及其传递依赖 `widestring 1.2.1` 已按锁定依赖树核对，许可、来源及禁用依赖检查通过。

首次 Windows CI 在运行原生 CLI 前发现 systemd 部署快照被 Git 检出为 CRLF，导致原有逐字节断言失败。为该部署文件明确固定 LF，保留既有逐字节断言及真实 Windows CI 路径。[首次 Windows 作业](https://github.com/houseme/ferrumgate/actions/runs/47017262102)

### 2026-12-03 第十六轮并行模块实现与验收

本轮从远程 `main` 的 `1ea9497` 推进。第十五轮最终 CI 的 Windows 原生状态、管理台、Linux 全量、隔离特性、静态检查和七个构建变体均通过。供应链仍报告 `RUSTSEC-2023-0071`，其他供应链检查通过。[第十五轮最终 CI](https://github.com/houseme/ferrumgate/actions/runs/47017912137)

- WP-24 与 WP-91 管理端 OIDC 登录在验证签名及现有声明后，要求解析得到的 `azp` 与配置的客户端 ID 精确一致。沿用可选声明的解析语义。真实本机签名回调覆盖 12 种结果，包括发行者、受众、期限、Nonce、算法、重复声明和授权方。上游正式版本仍依赖 `rsa 0.9`。[上游发布清单](https://raw.githubusercontent.com/ramosbugs/openidconnect-rs/4.1.0/Cargo.toml) · [RustSec 公告](https://rustsec.org/advisories/RUSTSEC-2023-0071.html)
- WP-45 与 WP-84 组网管理台按同一状态快照显示 NetBird 的程序摘要要求和运行中程序校验，列出可用的监督器重启次数。旧版本或不一致的响应显示状态不可用。4 项定向宿主及 Wasm 严格检查通过。
- WP-60 与 WP-84 Docker 管理台按需读取本地 Compose 项目及单项目服务摘要，核对项目名、计数及完整容器 ID。项目刷新、关闭和权限失效会收回相应视图。25 项定向宿主及 Wasm 严格检查通过。
- WP-64 `GET /api/ftp/status` 返回已建立的数据传输数和运行期间的数据空闲超时次数。认证、连接建立和控制通道不计入数据超时。32 项模块及 5 项真实 FTP/FTPS CLI 回环通过，验证了加密传输、超时释放与部分上传内容。
- WP-67 `POST /api/storage/mounts/{key}/webdav-file-stat` 通过管理员会话查询一个直接根文件。严格检查 basename、固定受信 HTTPS 来源、Depth 0 与返回资源一致性，只投影文件名、大小和 UTC 修改时间。22 项模块及 2 项真实 HTTPS CLI 回环通过，包括错误来源、编码名称和出站取消。
- WP-68 与 WP-84 管理台可替换或清除停用 HTTPS Webhook 的凭据，写前核对原修订，写后复核配置状态和新修订。回执只保留是否已配置及修订。20 项定向宿主及 Wasm 严格检查通过。
- WP-70 备份候选确认可先只读返回当前与归档的 UTC 调度、份数及天数。沿用候选 ID、归档摘要、配置修订及加密口令校验。44 项模块及 2 项真实 CLI 回环通过，覆盖反复预览、候选可复用和无配置历史写入。
- WP-70 与 WP-84 联合恢复界面并排呈现当前和归档三项设置，提交前再次查询同一候选与预览，写后核对保存值。31 项定向宿主及 Wasm 严格检查通过。
- WP-94 与 WP-84 支持检查官方 Windows amd64 暂存归档中的根 `fgate.exe`。按 64 KiB PE 头偏移上限核对 DOS 签名、PE32+、AMD64 和可执行标志，沿用现有签名证明、结构与流式上限。11 项后端、1 项真实最小 CLI 及 8 项宿主测试通过。Windows 实际加载需单独验证。[PE 规范](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- WP-95 Windows `fgate service check-registration` 通过原生 SCM 查询固定服务的已保存注册信息，在 5 秒内比较注册命令行、独立进程类型和基本自动启动模式，输出 `current`、`drifted` 或 `missing`。41 项本机模块、5 项最小 CLI、Windows GNU/MSVC 目标检查通过。[SCM 接口规范](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfigw)

使用 Rust stable 1.100.1 对隔离的基线副本执行两轮 `cargo update --verbose && cargo upgrade --verbose && cargo upgrade --verbose --incompatible`。第一轮锁定 15 个包，包含 `http 1.6.0`、`rustls 0.23.47` 与 `jiff 1.1.0`，第二轮新增解析为 0。已核对锁定的一层依赖树并同步锁文件。

首次全量复现 ntfy 中文标题发送失败。新版 HTTP 字符串构造器限制为 ASCII 和制表符。通知标题、模板头以及网关配置头改用保留 UTF-8 的字节校验，非法控制字符继续被拒绝。20 项通知通道回环与网关配置头定向回归通过。[HTTP 字段值契约](https://docs.rs/http/latest/http/header/struct.HeaderValue.html#method.from_str)

合并后的管理台重新编译，376 项宿主测试、Wasm 严格 Clippy 及离线制品构建通过。15 项管理 API 契约通过，覆盖新预览和元数据路由的权限与输入上限，并刷新发布归档检查的格式契约。工作区严格 Clippy 在移除依赖更新后已失效的 WebSocket 测试注解后通过。

Chrome 使用真实 FerrumGate 和合成 Unix socket 验证 Compose 按需发出两次 GET，并且仅展示所选项目。Webhook 凭据回环验证替换、清除、取消清空、回执遮蔽和仍停用的配置状态。外部修订改变时确认流程只发 GET，写入次数为零。

联合备份恢复的 Chrome 回环显示当前和归档的调度、份数与天数。首次预览后原文件逐字节一致，确认完成时恰有两次预览、一次应用和成功的设置回读。界面与磁盘一致，当前备份启停状态保持原值。

macOS arm64、Rust stable 1.100.1 的锁定离线全量重跑通过 3,374 项，35 项默认忽略。重跑覆盖通知和网关的 UTF-8 回归，另有 20 项 Pebble 回环通过。工作区全目标严格 Clippy、格式、Actionlint、差异及依赖许可、来源和禁用项检查均通过。

### 2026-12-03 第十七轮并行模块实现与验收

本轮从远程 `main` 的 `b61cda0` 推进。第十六轮 GitHub CI 已结束，Windows SCM、Linux 全量、管理台、隔离特性、静态与七个构建变体均通过。供应链是唯一未通过项，仍报告 `RUSTSEC-2023-0071`。[第十六轮最终 CI](https://github.com/houseme/ferrumgate/actions/runs/47026061263)

- WP-08 与 WP-85 审计查询 `GET /api/audit` 支持可选 `statusClass`，取值为 1xx–5xx 或 `unknown`。缺失及非标准状态归到后者。按现有管理员会话权限在分页及总数统计前筛选。4 项真实管理 HTTP、13 项审计单测及 6 项管理台测试通过。
- WP-28 与 WP-84 受保护 Web 运行拓扑按站点、监听器和实例展示累计 2xx、3xx、4xx、5xx 计数。各级按同一次站点采样汇总，请求总数仍使用自身的计数。管理台兼容旧响应，真实 `fgate` 回环验证 200、302、404、503 与权限边界，3 项宿主测试通过。
- WP-45 Tailscale 托管启动可选 `settings.programSha256`。NetBird 和 Tailscale 复用既有可信路径、最多 128 MiB、私有权限及摘要检查。监督器的启动和恢复使用已校验副本，正常退出清理。现有 Tailscale 实例状态提供两项布尔值。107 项组件测试及 4 项本机真实 CLI 回环通过，使用本地 Rust 夹具。
- WP-64 与 WP-84 文件服务页在 FTP 状态中显示活动数据传输和运行期数据空闲超时次数。旧响应缺字段显示不可用，已报告的零照常显示。15 项定向宿主测试及 Wasm 严格检查通过。
- WP-67 与 WP-84 管理员可选择可信 WebDAV 根清单中的普通文件读取元数据。按同一根快照核对选中的文件名，展示可用大小和有效 UTC 修改时间。权限拒绝时清空可见结果。4 项定向宿主测试及 Wasm 严格检查通过。
- WP-69 与 WP-83 托管进程的当前快照可展开每行最多 12 个近期 CPU 与 RSS 采样。仅展示脱敏标签，UTC 排序，分开显示缺失和零值。刷新或关闭时收回旧明细。5 项定向宿主测试及 Wasm 严格检查通过。
- WP-70 调度和保留策略分别提供 `preview-backup-schedule` 与 `preview-backup-retention`，使用既有管理员候选、归档摘要和配置修订校验。对应读取只投影所选字段，候选和存储保持原状，可以继续确认应用或丢弃。44 项模块及 2 项真实 CLI 回环通过。
- WP-70 与 WP-84 管理台将当前值和归档值并排展示，并在确认及写后回读中核对所选字段。联合恢复入口沿用相同的候选复核。32 项定向宿主测试及 Wasm 严格检查通过。
- WP-94 `fgate verify-release <artifact> --inspect-layout` 在原有签名信任和摘要校验之后，对同一份私有归档副本执行检查。压缩档限 128 MiB，检查沿用 272 MiB 解压、1,024 成员和 15 秒解析界限。4 项真实最小 CLI 及 11 项升级测试通过。
- WP-95 Windows `fgate service check-registration --json` 输出固定状态与已发现的命令行、服务类型、基本启动模式差异字段。沿用原生限时只读查询。42 项本机模块、6 项最小 CLI、Windows GNU/MSVC 目标检查通过。

最终组合管理台重新编译，384 项宿主测试和 Wasm 严格 Clippy 通过。15 项管理 API 契约通过。两条单项备份预览保留 1 KiB 请求限制和管理员会话权限，审计状态类别由生成的 OpenAPI 枚举描述。

Chrome 的审计回环在 2xx 和 5xx 混合数据中筛出 20 条 5xx，按 15 条和 5 条分页，撤销筛选后回到混合首页。四次请求均为 GET 200。备份 Chrome 回环分别上传仅含调度和仅含保留字段的两个 ZIP。两次确认前原配置均逐字节一致，各发出两次预览和一次应用，随后成功回读。每次只更新已确认的字段，备份停用状态保持原值。

Web 拓扑的 Chrome 回环将两个实际回环请求的 HTTP 200 和 404 分别归到对应站点。管理台同时显示四组计数，监听器和实例合计均为 1 / 0 / 1 / 0。

macOS arm64、Rust stable 1.100.1 的锁定离线全量通过 3,379 项，35 项默认忽略。工作区全目标严格 Clippy、20 项 Pebble 回环、Actionlint、格式和差异检查通过。依赖许可、来源和禁用项检查通过。

### 2026-12-03 第十八轮并行模块实现与验收

本轮从远程 `main` 的 `a4595e4` 推进。第十七轮最终 CI 的 Windows SCM、Linux 全量、管理台、隔离特性、静态检查和七个构建变体均通过。供应链仅因 `RUSTSEC-2023-0071` 失败。[第十七轮最终 CI](https://github.com/houseme/ferrumgate/actions/runs/47031672504)

按用户授权在 `deny.toml` 添加单条 `RUSTSEC-2023-0071` 例外，`.cargo/audit.toml` 同步该项供独立的 `cargo-audit` 作业读取。两种本机扫描均通过，锁定的 `openidconnect 4.1.0` 与其 `rsa 0.9` 依赖仍需上游升级。该客户端在 FerrumGate 中用于校验提供方签发的 ID 令牌。[RustSec 公告](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) · [上游依赖](https://raw.githubusercontent.com/ramosbugs/openidconnect-rs/4.1.0/Cargo.toml)

- WP-45 EasyTier 托管启动可选用 `settings.programSha256`。监督器复用现有可信路径和私有校验副本，恢复时继续使用该副本。状态只提供两项校验布尔值，正常退出会清理副本。32 项模块与 2 项实际最小 CLI 回环通过，包含错误摘要、源文件替换与旧配置。
- WP-45 与 WP-84 组网站点对 NetBird、Tailscale 和 EasyTier 使用统一的程序校验视图。运行状态、非零 PID 和两项标记一致时才显示校验成功，缺失或矛盾状态显示未知。4 项宿主测试和 Wasm 严格检查通过。
- WP-60 与 WP-84 Compose 服务读取可显示每个副本已报告的镜像 SHA-256 ID，以及已识别种数和缺失副本数。缺失和非法摘要从回执省略。2 项真实 CLI 和 4 项宿主测试通过。
- WP-67 可信 WebDAV 元数据入口增加可选 `parent`，在固定 HTTPS 根下一层目录内读取普通文件的大小和 UTC 修改时间。根请求和响应保持兼容，编码后的两段路径均须与回执匹配。22 项模块及 2 项真实 HTTPS CLI 回环通过。
- WP-67 与 WP-84 管理台仅对已读取的子目录普通文件开放元数据入口，绑定当前根和子目录快照。权限拒绝时清空已展示的清单。5 项宿主测试和 Wasm 严格检查通过。
- WP-68 与 WP-84 `GET /api/notify/pending?summary=true` 返回已配置渠道的待补推数量及下次尝试时间，摘要省略消息内容。管理台显式读取并核对合计。99 项通知模块及 22 项宿主测试通过。
- WP-69 与 WP-83 管理台按支持的模块请求托管进程快照，校验响应归属，同时保留既有近期采样明细。刷新保持筛选，关闭后恢复全部。7 项宿主测试和 Wasm 严格检查通过。
- WP-70 生产备份状态的 `nextRunAt` 取自调度器已排定的 UTC 时间。变更、执行或退出时收回旧值。44 项模块及 2 项真实最小 CLI 测试通过，包含连续读取同一 `@every` 时间。
- WP-94 与 WP-91 Release 工作流上传前对实际 Linux 和 Windows AMD64 归档运行离线布局验证，使用私有临时目录中的测试签名，核对 ELF、PE、架构和程序字节数。本地以交叉链接样本和正式打包命令完成验证，5 项真实最小 CLI、严格 Clippy 和 Actionlint 通过。
- WP-95 `fgate service check-registration --json` 覆盖 systemd、launchd 和 OpenWrt。Unix 状态与文本检查一致，漂移字段为 `descriptor`。42 项模块、6 项真实最小 CLI 和跨目标检查通过，macOS 临时描述文件实测三种状态及逐字节不变。

最终组合管理台重新编译，390 项宿主测试及 Wasm 严格 Clippy 通过。15 项管理 API 契约通过，验证 WebDAV 文件元数据接口仍仅接受管理员会话及 1 KiB 请求，`parent` 作为可选字段公开。

Chrome 使用实际 FerrumGate 和本地 Compose 夹具验证，两次管理请求均为 GET 200，三个副本显示两种镜像摘要及一个未报告项。可信 WebDAV 的浏览器回环分别读取根目录、根文件、直接子目录及其文件，管理请求均返回 200。HTTPS 夹具核对了实际编码路径和 1 / 0 / 1 / 0 的 Depth，界面正确展示大小及转换后的 UTC 修改时间。

macOS arm64、Rust stable 1.100.1 的锁定离线全量通过 3,381 项，36 项默认忽略。发布归档测试属于新增的按需用例，已单独执行。20 项 Pebble 回环、全目标严格 Clippy、格式、Actionlint 和差异检查通过。与 CI 同版本的 cargo-deny 0.22.2 和 cargo-audit 0.23.0 本机检查均通过，cargo-audit 仍显示既有的 chrono 维护状态提示。

### 2026-12-03 第十九轮并行模块实现与验收

本轮从远程 `main` 的 `f7dd0c1` 推进。确认 `deny.toml` 与 `.cargo/audit.toml` 已各保留一条 `RUSTSEC-2023-0071` 例外，本机两种扫描再次通过。第十八轮 GitHub CI 已全部通过，包括供应链和 Windows 服务回归。上游依赖迁移仍列待办。[第十八轮最终 CI](https://github.com/houseme/ferrumgate/actions/runs/47047110779)

- WP-08 与 WP-85 管理审计可按精确的 HTTP 方法筛选，包括缺失或非标准方法的 `unknown`。在筛选后统计总数并分页，可与状态类别等条件组合。4 项真实管理 HTTP 回环和 7 项管理台测试通过。
- WP-28 与 WP-84 Web 拓扑响应记录开始采样的时间 `sampledAtUnixMs`，管理台展示为 UTC。旧版或无效时间值仅省略时间，原计数仍可读取。1 项实际最小 CLI 回环、4 项宿主测试及 Wasm 严格 Clippy 通过。
- WP-64 FTP 状态增加 FTPS 控制连接握手失败与超时计数。已接受的显式和隐式握手分别在失败或到期时登记，数据通道计数依旧独立。32 项组件、5 项真实本机 CLI、两组严格 Clippy 通过。
- WP-66 与 WP-84 File Browser 托管状态按同一监督器的运行样本投影摘要配置和校验结果。管理台仅在运行状态、非零 PID 与校验标志一致时显示验证成功。21 项模块、2 项真实 CLI 及 7 项宿主测试通过。
- WP-67 `POST /api/storage/mounts/{key}/webdav-file-download` 供管理员会话下载可信 HTTPS 根或一层子目录的一个普通文件。输入限 1 KiB，在既有证书信任与实时出站取消下先核对元数据再获取内容，整个操作限 5 秒，附件完整缓冲且上限 1 MiB。22 项组件和 2 项真实 HTTPS CLI 回环通过。
- WP-67 与 WP-84 管理台在读取并核对当前文件元数据后显示下载操作。回执须为同源请求的完整八位字节流，大小受限并与已知元数据核对。使用所选文件名保存，不在刷新或预检时发起下载。8 项定向宿主测试和 Wasm 严格 Clippy 通过。
- WP-68 与 WP-84 按通知渠道读取最近至多 20 条常规投递，展示各结果计数和最后一条的时间与尝试次数。范围沿用 `notify:read`，摘要省略测试发送和原始消息内容。100 项通知模块与 24 项宿主测试通过。
- WP-69 与 WP-83 管理台展示当前全量或所选模块的服务端 CPU 和 RSS 合计。合计对应完整采样快照，页面的 64 条展示上限不影响它。区分缺失与零，说明可能包含保留期采样。9 项宿主测试和 Wasm 严格 Clippy 通过。
- WP-70 与 WP-84 备份界面区分调度停用、未排定、时间不可用和有效 UTC 时间。截止时间明确标为读取时的服务状态，刷新期间清除旧读数。33 项宿主测试和 Wasm 严格 Clippy 通过。
- WP-94 离线验签支持 `fgate verify-release --json`。单文件和整目录均在相应校验全部通过后输出签名密钥 ID、文件名及摘要，单文件可选附带布局。4 项真实最小 CLI 与 1 项实际打包夹具回归通过。

最终组合管理台重新编译，400 项宿主测试和 Wasm 严格 Clippy 通过。15 项管理 API 契约通过，覆盖附件的管理员权限、1 KiB 请求限制、二进制响应和超限声明，并同步审计与通知新增接口模型。

Chrome 的审计回环从 60 条混合记录中筛出 20 条 POST 5xx，分页为 15 条和 5 条，清除后恢复未筛选首页。四次请求均为 GET 200。WebDAV 回环中，明确点击下载后才发出一次管理请求，上游对选中的子目录文件依次执行 Depth 0 核验和 GET。Chrome 保存了正确文件名，27 字节内容及摘要与本地夹具一致。

macOS arm64、Rust stable 1.100.1 的锁定离线全量通过 3,382 项，36 项默认忽略。另有 20 项 Pebble 回环通过。工作区全目标严格 Clippy、格式、Actionlint 和差异检查通过。cargo-deny 的公告、禁用依赖、许可证及来源检查，以及独立 cargo-audit 均通过。

### 2026-12-03 第二十轮并行模块实现与验收

本轮从远程 `main` 的 `2398a2d` 推进。第十九轮 GitHub CI 已全部通过，包含 Windows、Linux 全量、管理台、构建变体和供应链。现有 `RUSTSEC-2023-0071` 仍是两种扫描的唯一显式公告例外。新增一致性校验于扫描前检查两份配置的 RustSec ID，`xtask` 142 项测试及完整本机供应链命令通过。[第十九轮最终 CI](https://github.com/houseme/ferrumgate/actions/runs/47061203654)

- WP-08 与 WP-85 审计页可下载当前已读取且已应用筛选的本页 JSON，最多 15 条，仅投影已展示的必要字段。导出由显式操作触发，共用浏览器本地保存逻辑。9 项定向宿主测试及 Wasm 严格检查通过。
- WP-09 与 WP-85 固定日志来源的查询可增加 UTC 起止分钟。结束边界包含整分钟，日期单独使用时沿用全天范围。后续分页和原有同源导出继续使用已应用范围。10 项宿主测试及 Wasm 严格检查通过。
- WP-60 与 WP-84 在已核对的 Compose 服务副本上可显式读取统计。请求绑定当前项目、服务和完整容器 ID，复用原有 CPU、内存、网络、块 I/O 与进程数展示。28 项 Docker 界面测试及 Wasm 严格检查通过。
- WP-62 与 WP-84 Cron 任务历史支持 `outcome=cancelled|skipped|succeeded|failed`。先按结果计算匹配总数，再限制最新的保留元数据。52 项模块、10 项真实最小 CLI 和 18 项管理台测试通过。
- WP-64 与 WP-84 文件服务页显示 FTPS 控制连接握手失败及超时累计数。旧响应保留统计不可用提示，合法零值可见。17 项定向宿主测试及 Wasm 严格检查通过。
- WP-67 WebDAV 下载在前置元数据给出有效强 ETag 时发送精确 `If-Match` 并核对返回的唯一 ETag，拒绝变化、不明确或不匹配的文件回执。缺失或弱 ETag 时沿用原有大小与完整性检查。23 项模块及 2 项真实 HTTPS CLI 回环通过。[HTTP 实体标签](https://www.rfc-editor.org/rfc/rfc9110.html#name-etag)
- WP-68 与 WP-84 渠道投递摘要可选择最近 5、10 或 20 条常规记录。默认 20 条沿用原有传输形状，显式限制须由回执确认。100 项组件与 24 项定向宿主测试通过。
- WP-70 与 WP-84 备份归档 SHA-256 核验可显式取消，关闭、换页和刷新同样中止本次请求。绑定当前归档的结果只在本次请求有效时显示。33 项宿主、原生取消用例及真实 CLI 回环通过。
- WP-95 macOS 已加载服务的 JSON 状态增加 `runState`。经核对的直接状态映射为 `running` 或 `stopped`，无法核对的回执返回 `unknown`。43 项模块及 6 项真实最小 CLI 回归通过。实机系统域和用户域查询都返回 `inactive`，已加载状态由固定输出夹具验证。

最终组合管理台重新编译，409 项宿主测试和 Wasm 全目标严格 Clippy 通过。15 项管理 API 契约通过，核对了 Cron 结果筛选的可选枚举及既有读权限。Chrome 使用实际 FerrumGate 验证，审计第 2 页经本页筛选后只导出选中的一条记录及七个展示字段，下载沿用已读快照。Compose 统计仅在明确点击后发出一次同源 GET，与 Unix socket 上游的完整容器 ID 一致，显示数值与夹具相符。

macOS arm64、Rust stable 1.100.1 的锁定离线全量通过 3,388 项，36 项默认忽略。20 项 Pebble 回环、工作区全目标严格 Clippy、格式、Actionlint 和差异检查通过。cargo-deny 的公告、禁用依赖、许可证及来源检查，以及独立 cargo-audit 均通过。

### 2026-12-03 第二十一轮并行模块实现与验收

本轮从远程 `main` 的 `1f90b25` 推进。第 20 轮 GitHub CI 的供应链及功能测试通过，`test` 作业在 Rustdoc 阶段因 Cron 表格的分隔符失败。本轮调整该表格表示法，纳入工作区严格 Rustdoc 验收。[第二十轮 CI](https://github.com/houseme/ferrumgate/actions/runs/47070081954)

- WP-08 与 WP-85 审计管理台可将分页绑定到当前筛选的保留记录，新写入的匹配事件不会推移已有页。若锚点记录已轮转清除、边界不明确或筛选改变，返回 409 并提示刷新。兼容原无锚点请求。5 项实际管理 HTTP、8 项审计模块及 10 项宿主测试通过。
- WP-34 与 WP-84 端口转发状态读取按实际加载的 UDP 共享会话池提供可选 `x-ferrumgate-udp-session-usage`。管理台同时显示当前占用与启动上限，另列已保存策略。4 项真实最小 CLI 及 6 项宿主测试通过，验证了 0 到 1 的占用变化及保存后正在运行的上限保持原值。
- WP-41 与 WP-84 DDNS 提供商清单在现有任务快照就绪后显示每个已知提供商启用的任务数。数据来自当前配置，编译可用性和实际运行状态各有独立含义。23 项宿主测试和严格 Wasm Clippy 通过。
- WP-46 显式托管 Cloudflared 支持 `settings.programSha256`。令牌连接器和回环 Quick Tunnel 使用受信程序的私有校验副本，状态仅提供校验布尔值。44 项模块和 3 项真实最小 CLI 回环通过，涵盖错误摘要、源文件替换和退出清理。
- WP-46 与 WP-84 隧道管理台显示 Cloudflared 托管程序校验证据。仅当运行状态、非零 PID 及校验标志一致时显示成功，缺失或不一致的回执显示未知。7 项宿主测试及 Wasm 严格 Clippy 通过。
- WP-60 与 WP-84 Compose 副本按实际 Engine 回执投影可选 `starting`、`healthy` 或 `unhealthy`。管理台在同一已核对副本旁展示该值，保留原有生命周期信息。2 项真实最小 CLI、7 项宿主测试和严格 Clippy 通过。
- WP-62 与 WP-84 Cron 管理台可将已读取的 UTC 运行截止时间从早到晚排序，有效截止时间优先，相同时间沿用保存顺序。区分未来时间、未排定、不可用及停用。19 项宿主测试及 Wasm 严格 Clippy 通过。
- WP-64 FTP/FTPS 状态增加 `dataBytesReceived` 与 `dataBytesSent`，累计已建立数据通道成功读取与写入的有效载荷字节。部分传输和目录列表计入，TLS 帧和控制命令单独处理。32 项模块及 5 项真实 CLI 回环通过。
- WP-67 `POST /api/storage/mounts/{key}/webdav-file-sha256` 管理员会话可读取可信根或一层子目录中的文件，返回文件名、大小和 SHA-256。沿用 HTTPS 信任、强 ETag、实时出站取消、5 秒期限及 1 MiB 文件上限，请求上限 1 KiB。23 项存储测试与 2 项真实最小 HTTPS CLI 回环通过。
- WP-67 与 WP-84 管理台可显式读取当前元数据已核对文件的 SHA-256。界面要求文件名、已知大小和摘要格式匹配，并验证回执所属视图。8 项宿主测试和 Wasm 严格 Clippy 通过。

最终组合管理台重新编译，417 项宿主测试和 Wasm 严格 Clippy 通过。15 项管理 API 契约通过，包含 WebDAV 摘要的管理员权限与超限响应、审计锚点与 409、端口转发 UDP 会话用量头。工作区严格 Rustdoc 通过。Chrome 实测向已锚定的审计筛选追加相同时间戳的匹配记录，向后与向前翻页仍保持原结果。显式刷新后才纳入新增记录，五次审计 GET 均返回 200。

Chrome 的 WebDAV 回环在管理员明确点选后发出一次 SHA-256 请求，与本机 27 字节夹具的文件名、大小和摘要一致。HTTPS GET 使用预期的强 `If-Match`，浏览器下载次数为零。

macOS arm64、Rust stable 1.100.1 的锁定离线全量通过 3,389 项，36 项默认忽略。20 项 Pebble 回环、工作区全目标严格 Clippy、格式、Actionlint 和差异检查通过。cargo-deny 的公告、禁用依赖、许可证及来源检查，以及独立 cargo-audit 均通过。

### 2026-12-03 第二十二轮并行模块实现与验收

本轮从远程 `main` 的 `415addf` 推进。第二十一轮 GitHub CI 已全部通过，包括 Linux 的严格 Rustdoc、Windows、管理台、供应链和构建变体。[第二十一轮最终 CI](https://github.com/houseme/ferrumgate/actions/runs/47082737951)

- WP-08 与 WP-85 审计查询支持可选的精确 `module`，匹配 1–64 字节的规范 ASCII 模块名。在计数与分页前应用，并纳入原有锚点校验。管理台核对回执归属，导出沿用已有字段。5 项真实审计 HTTP、11 项宿主测试及双端严格 Clippy 通过。
- WP-42 与 WP-84 STUN 增加可选 `status.lastBindingAt`。成功绑定即更新时间，包括保持同一映射的心跳。停用、停止或协议已切换时省略不可用数据。管理台按 TCP、UDP 和未提供协议汇总，80 项组件、2 项实际最小 CLI 及 2 项宿主测试通过。
- WP-60 与 WP-84 Docker 容器详情从已核对身份的本次 Engine 回执读取可选镜像 SHA-256 和规范 UTC 创建时间。字段不可用时沿用同一容器的清单值并标明来源。2 项真实本机 CLI、30 项 Docker 宿主测试及严格 Clippy 通过。
- WP-61 与 WP-84 Web Terminal 管理台接入现有受保护连接清单，分页并按名称查找，展示配置启停和固定的静态 SSH 前置状态。接口沿用原先的只读清单。隔离管理台 419 项与实际 CLI 清单回环通过，并验证了读取过程的本机网络边界。
- WP-64 与 WP-84 FTP 文件服务页分别显示本次运行累计接收与发送的数据载荷字节，使用精确整数并区分旧响应缺失和零值。19 项定向宿主测试及 Wasm 严格检查通过。
- WP-67 管理员会话可通过 `POST /api/storage/mounts/{key}/webdav-file-range` 提交一段明确的偏移和长度。请求限 1 KiB，范围限 1 MiB，沿用 HTTPS 信任与 5 秒实时取消。只有已知文件大小和强 ETag 才进行范围读取，并核对上游 206、范围、长度和版本。23 项存储测试、2 项真实 HTTPS 所在的最小 CLI 测试和两组严格 Clippy 通过。
- WP-67 与 WP-84 管理台对当前已核对且大小已知的 WebDAV 文件提供单段显式下载。回执的范围、文件总大小、长度和当前视图均匹配后，以带范围后缀的选中文件名保存。12 项定向宿主测试及 Wasm 严格检查通过。
- WP-70 与 WP-84 本地备份 SHA-256 核验回执增加本次实际读取的字节数、可用的 UTC 完成时间及禁止缓存声明。匹配与不匹配均可返回本次回执，管理台兼容旧格式。44 项组件、2 项实际最小 CLI 及 34 项宿主测试通过。
- WP-94 与 WP-91 macOS Release 上传前检查实际 Darwin AMD64 和 ARM64 归档的结构化签名验证回执，包括摘要、Mach-O 架构及程序大小。以本机 Rust 交叉链接样本和正式打包入口验证两个 macOS 目标，Linux/Windows 夹具回归、4 项常规 CLI、严格 Clippy 和 Actionlint 通过。
- WP-95 OpenWrt `service status --json` 增加可选的 procd 当前实例 `respawnCount` 及已停止实例的 `exitCode`。保留文本和既有状态字段。43 项模块、6 项本机最小 CLI、Linux ARM GNU 全目标检查和严格 Clippy 通过，procd 投影由固定 ubus 夹具验证。

最终组合管理台重新编译，427 项宿主测试和 Wasm 全目标严格 Clippy 通过。15 项管理 API 契约通过，包括 WebDAV 受保护的二进制单段响应、备份核验回执和新的审计参数。使用与 CI 相同的 `--document-private-items` 完成工作区严格 Rustdoc。

Chrome 实测可信 WebDAV 子文件的偏移 5、长度 7，只发出一次管理 POST 200。上游收到同一文件的 `Range` 和强 `If-Match`，返回 206，浏览器保存的范围后缀及七字节内容与夹具吻合。Web Terminal 在显式点击后发送一次清单 GET 200，正确显示两个静态连接的启停和前置条件，并通过本地名称筛选验证了视图。

macOS arm64、Rust stable 1.100.1 的锁定离线全量通过 3,389 项，37 项默认忽略，新增 Darwin 归档校验已单独执行。20 项 Pebble 回环、工作区全目标严格 Clippy、格式、Actionlint 和差异检查通过。cargo-deny 的公告、禁用依赖、许可证及来源检查，以及独立 cargo-audit 均通过。

### 2026-12-03 第二十三轮并行模块实现与验收

本轮从远程 `main` 的 `6dd1078` 推进。第二十二轮 GitHub CI 已全部通过，包括 Linux、严格 Rustdoc、管理台、Windows、供应链和构建变体。[第二十二轮最终 CI](https://github.com/houseme/ferrumgate/actions/runs/47114583253)

- WP-09 与 WP-85 固定来源的有界日志读取通过 `x-ferrumgate-logs-has-more` 报告是否还有匹配记录。管理台展示最多 25 条的读取边界，在服务器确认到末页时收回继续翻页按钮。此前不提供该头的服务仍可使用原游标。3 项真实 HTTP 和 11 项宿主测试通过。
- WP-28 与 WP-84 运行拓扑已读取多个监听器时，可在该快照内选择一个查看其站点和计数。全局合计及 UTC 采样时间继续可见。5 项宿主测试与 Wasm 严格检查通过。
- WP-42 与 WP-84 STUN 管理台可展开最多 64 条规则的有界观测。显示当前配置启停、协议、固定状态及最近成功绑定时间。无效及缺失状态显示未知。4 项宿主测试和严格 Wasm Clippy 通过。
- WP-60 与 WP-84 Compose 按服务汇总健康、不健康、初始化中和未报告的副本数。本地筛选复用当前清单，统计仍绑定已核对的完整容器 ID。8 项宿主测试及严格 Wasm Clippy 通过。
- WP-61 与 WP-84 Web Terminal 只读清单可查看 SSH 的配置认证方式和主机密钥登记状态，详情复用已读取的快照。它呈现静态配置证据。3 项宿主测试及严格 Wasm Clippy 通过。
- WP-67 WebDAV 单范围成功响应返回 `x-ferrumgate-file-revision`。后续可提交 `expectedRevision`，绑定当前文件身份、已知大小与强 ETag，变化时在上游 GET 前返回 409。保持管理员会话、请求及读取上限。23 项模块及 2 项真实最小 HTTPS CLI 回环通过。
- WP-67 与 WP-84 管理台记住选中文件的已核对版本，后续显式范围请求继续携带它。冲突、失效范围或不匹配回执要求重新读取元数据。缺少版本头的旧服务可执行独立读取。14 项宿主测试和严格 Wasm Clippy 通过。
- WP-70 与 WP-84 备份归档核验请求接受可选 `expectedBytes`。服务端从已打开的文件描述符核对大小，发现变化时在哈希前返回固定 409。管理台使用当前选中行的大小，冲突后提示刷新列表。44 项模块、2 项真实最小 CLI 及 24 项宿主测试通过。
- WP-92 与 WP-91 OpenWrt 打包器发布本地 IPK/APK 前读回实际产物，核对完整文件树、IPK 控制文件和关键程序的可执行权限。在固定版本隔离容器中验证了真实 ARM64 ELF、管理台制品和两种错误产物。142 项默认 xtask 测试、独立包回归、严格 Clippy 及 Actionlint 通过。
- WP-95 Linux `service status --json` 可返回已加载单元的固定 `result` 与自动重启计数 `restartCount`。缺失和不合规值省略，原状态与默认文本保留。44 项模块、Linux AArch64 目标检查及隔离 Debian 中的 4 项实际 CLI 回环通过，使用固定 Rust `systemctl` 夹具。

最终组合管理台重新编译，435 项宿主测试和 Wasm 全目标严格 Clippy 通过。15 项管理 API 契约通过，包括 WebDAV 版本头及 409 声明、备份大小前置字段和日志分页头。按 CI 的私有项文档选项运行工作区严格 Rustdoc 并通过。

Chrome 的 WebDAV 回环显式保存同一子文件的两个范围，文件名和内容均与夹具一致。后续请求沿用首次回执的文件版本。文件内容大小不变但强 ETag 更新后，请求返回 409，上游只读取元数据，浏览器的下载次数保持不变。重新读取元数据后恢复范围入口。

Chrome 的固定来源日志回环用 26 条匹配记录验证了 25 条首页和 1 条末页。两次 GET 均返回 200，分页头由 `true` 变为 `false`，末页收回了继续读取入口。

macOS arm64、Rust stable 1.100.1 的锁定离线全量通过 3,390 项，38 项默认忽略，新增 OpenWrt 打包回归已另外执行。20 项 Pebble 回环、工作区全目标严格 Clippy、格式、Actionlint 和差异检查通过。cargo-deny 与 cargo-audit 均通过。

### 2026-12-04 第二十四轮并行模块实现与验收

本轮从远程 `main` 的 `0050242` 推进。第二十三轮 GitHub CI 已全部通过，包括 Linux 严格 Rustdoc、Windows、管理台、供应链和构建变体。[第二十三轮最终 CI](https://github.com/houseme/ferrumgate/actions/runs/47129108327)

- WP-08 与 WP-85 审计管理台可显式导出已应用条件的锚定结果，单次请求限 100 条。核对锚点、选中筛选、总数及条数后保存原有七个展示字段，支持取消和离开清理。13 项宿主测试及 Wasm 严格 Clippy 通过。
- WP-09 与 WP-85 固定日志来源在当前页展示可核对的最早和最晚 UTC 时间。记录顺序、游标和筛选继续沿用现有语义，时间不完整时省略页级范围。12 项宿主及严格 Wasm 检查通过。
- WP-34 与 WP-84 已启动的目录模式 TCP 中继通过现有受保护设置读取返回实际活跃连接数。管理台与 UDP 会话池同次读取，旧服务缺失与零各自呈现。4 项真实最小 CLI 及 7 项宿主测试通过，验证连接前、建立后及断开后的 0→1→0。
- WP-42 与 WP-84 STUN 成功绑定时同时保存单调观测，读取可选 `lastBindingAgeMs`。管理台可与 UTC 历史时间并列查看，停用、停止或缺少匹配观测时省略。80 项组件、2 项本机真实 CLI 与 5 项宿主测试通过。
- WP-46 与 WP-84 Cloudflare Tunnel 状态页按需读取已有本地清单，以固定模式汇总配置启用和停用数。报告的是已读取配置，运行证据由原状态视图提供。4 项宿主测试及严格 Wasm Clippy 通过。
- WP-67 与 WP-84 管理台可显式合并下载当前已核对且大于 1 MiB、至多 8 MiB 的 WebDAV 文件。每段不超过 1 MiB，按序确认所选文件的同一版本，完整验证后保存一次。取消或离开中止当前请求。16 项定向宿主及严格 Wasm Clippy 通过。
- WP-68 与 WP-84 待补推摘要增加 `unconfiguredCount`，仅显示未配置渠道的积压数量。已配置任务仍使用原 `total`，旧响应的缺失值与零分别呈现。100 项组件、3 项宿主及双端严格 Clippy 通过。
- WP-70 与 WP-84 本地归档清单可携带不透明 `archiveRevision`，核验可提交 `expectedRevision` 并从打开的文件描述符复核。版本绑定文件名、设备、inode、大小、mtime 和 ctime。不同版本在哈希前返回 409，同大小及同修改时间的替换也有回归覆盖。45 项组件、2 项真实最小 CLI 与 34 项宿主测试通过。
- WP-92 与 WP-91 fnOS 打包器在发布前有界读取 FPK 的两层 gzip tar，核对清单、规范路径、暂存文件 SHA-256 及关键可执行权限。存在 fnpack 兼容 MD5 字段时，核对压缩态 `app.tgz`。校验失败保留已有包。144 项 xtask 测试、严格 Clippy 及 Rustdoc 通过，公开 fnpack 产物用于只读格式比对，实际打包 CLI 由固定生成器夹具验证。[公开生产方的格式说明](https://github.com/TencentCloud/Octop/blob/main/fnos/README.md#本地构建-fpk无需-docker)
- WP-95 Windows `service status --json` 仅在启动、停止、暂停或继续的过渡状态可返回 `checkpoint` 和 `waitHintMs`。两者为有界 `u32`，零值保留。45 项服务、6 项本机真实最小 CLI、Windows GNU/MSVC 目标及严格 Clippy 通过。原生过渡投影采用固定夹具。[Win32 状态契约](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_status_process)

最终组合管理台重新编译，445 项宿主测试及 Wasm 严格 Clippy 通过。15 项管理 API 契约通过，包括实际 TCP 活跃连接响应头及本地归档版本前置字段。工作区按 CI 的私有项文档选项运行严格 Rustdoc 并通过。

Chrome 通过两次顺序请求合并保存 1,048,583 字节的 WebDAV 文件，与 HTTPS 夹具逐字节匹配。第二次尝试中途变更强 ETag 后，下一段返回 409，上游 GET 与浏览器保存次数均保持在变更前的数量。审计回环在第 2 页局部筛选至一条后插入同时间戳记录，显式导出只增加一次同锚点的 `limit=100` GET，JSON 包含原锚点内预期的 100 条记录和七个展示字段。

macOS arm64、Rust stable 1.100.1 的锁定离线全量通过 3,394 项，38 项默认忽略。20 项 Pebble 回环、全目标严格 Clippy、格式、Actionlint 和差异检查通过。cargo-deny 及 cargo-audit 均通过。

### 2026-12-04 第二十五轮并行模块实现与验收

本轮从远程 `main` 的 `09002c2` 推进。第二十四轮 GitHub CI 已全部通过，包括 Linux、严格 Rustdoc、Windows、管理台、供应链和全部构建变体。[第二十四轮最终 CI](https://github.com/houseme/ferrumgate/actions/runs/47169292509)

- WP-34 与 WP-84 端口转发设置读取增加实际成功绑定的启动 TCP、UDP 监听数。管理台把它们与当前会话及已保存配置分开显示，零值与不可用值分开。4 项真实最小 CLI 及 8 项宿主测试通过，覆盖保存规则移除后的运行读数和读取权限。
- WP-65 Samba 启动托管审查可选 `smbdSha256`，使用保留 `smbd` 文件名的受信私有副本，自动重启沿用同一副本。状态仅返回摘要配置和运行校验布尔值。31 项模块及 2 项真实最小 CLI 回环通过，Rust 合成进程验证了错误摘要、替换原文件、监督重启和清理。
- WP-65 与 WP-84 SMB 管理台分别显示启动摘要策略和运行程序校验证据。只有运行状态、有效 PID 及两个校验标志一致才显示校验成功，缺失或不一致时显示未知。11 项宿主测试和 Wasm 严格 Clippy 通过。
- WP-66 与 WP-84 File Browser 实例可报告同一监督器最近观测的退出证据，管理台显示 UTC 时间与退出码或终止信号。21 项组件、2 项真实最小 CLI、8 项宿主测试与严格 Clippy 通过，回环包含子进程重启后的历史读数。
- WP-67 可信 WebDAV 增加二级目录读取，目录和文件选择器使用独立验证的名称组件，沿用原 HTTPS 信任、取消和请求限制。文件元数据、附件、范围和 SHA-256 均核对完整层级路径。23 项模块及 2 项实际最小 HTTPS CLI 回环通过。
- WP-67 与 WP-84 管理台可从当前清单显式进入已观察到的第二级目录，只对当前 regular file 沿用信息、摘要和下载操作。请求绑定根、父目录和当前选中的文件。17 项定向宿主测试及 Wasm 严格 Clippy 通过。
- WP-68 与 WP-84 通知待补推摘要增加可选 `retryDelaySeconds`。存在实际截止时间时，按同一个服务器读取时刻计算，向上取整，已到期为零。管理台与原计数分开展示，显示的是读取时刻的退避。100 项组件、4 项宿主与严格 Clippy 通过。
- WP-70 与 WP-84 归档核验回执返回实际已读文件的 `archiveRevision`。管理台核对是否与选中记录一致，并兼容缺少回执的旧版状态。45 项组件、2 项真实最小 CLI、34 项管理台测试及严格 Clippy 通过。
- WP-94 `verify-release --inspect-layout --expect-target` 可显式核对七种已知发布目标之一。CLI 从独立信任的签名清单验证文件名，并对同一份签名字节验证程序头。4 项普通最小 CLI、Linux/Windows 及 Darwin 的 2 项实际打包夹具及严格 Clippy 通过。
- WP-95 Windows 已停止服务的非零退出码可返回 `exitCode` 及 `exitCodeKind`，分别识别 Win32 及服务专用码。46 项模块、6 项宿主最小 CLI、Windows GNU/MSVC 检查及严格 Clippy 通过，停止状态的运行投影使用固定夹具。

最终组合管理台重新编译，450 项宿主测试及 Wasm 严格 Clippy 通过。15 项管理 API 契约通过，核对实际启动监听数响应头、二级 WebDAV 的父级字段及备份核验回执。工作区按 CI 的私有项文档选项运行严格 Rustdoc 并通过。

Chrome 的受信 WebDAV 回环进入观察到的两级目录，读取文件元数据和 SHA-256。管理请求及上游编码路径均匹配，界面展示了已确认的 27 字节、UTC 时间与摘要。端口转发的 Chrome 回环验证双协议启动读数为 1/1，删除已保存规则后仍读取 1/1。仅启用 TCP 时读数为 1/0。禁用模块时返回 403，页面展示权限提示，响应省略启动计数。

macOS arm64、Rust stable 1.100.1 的锁定离线全量通过 3,395 项，38 项默认忽略。20 项 Pebble 回环、全目标严格 Clippy、格式、Actionlint 和差异检查通过。cargo-deny 及 cargo-audit 均通过。

### 2026-12-05 第二十六轮并行模块实现与验收

本轮从 `b378887` 推进，基线 GitHub CI 全部通过。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/47251849952)

- WP-23 在 TLS 协商的 HTTP/2 连接上应用 `clientIdleWriteSecs`。连接需要实际写入或刷出且长时间无进展时才到期。回环同时核对另一条连接等待上游后仍能响应。单流流控仍有独立边界。
- WP-34 在 Unix 目录模式重载时，用已绑定的地址匹配 TCP 和 UDP 的运行槽位。保存规则重排后，新连接进入新目标，在途 TCP 连接与 UDP 会话继续使用已有目标和预算。
- WP-40 在当前保存的记录元数据与提交观测值相符时，暂存单条 DDNS 记录的分组修改。管理台遇到 409 时重新读取，沿用原有配置生效机制。
- WP-60 管理会话可重启 `restartAllowedContainerIds` 中显式许可的运行中容器。请求携带完整 ID 与已观察启动时间。重启调用给 Engine 五秒停止窗口，确认后在独立期限内回读新启动时间。同一容器的操作共享锁。
- WP-62 两个子进程输出流并行排空，各最多保留 16,000 字节前缀，合并后维持 4,000 个 Unicode 字符的摘要上限。Unix 超时或取消会回收由该命令创建的进程组。
- WP-66 `POST /api/filebrowser/instances/{key}/restart` 需要 `filebrowser:write`、运行中实例的 PID 和准确的 UTC 启动时间。监督器依据已加载配置，从 SHA-256 验证副本启动新进程。过期观测返回 409。
- WP-67 可信 WebDAV 接口接受根到文件父目录的 `ancestors` 路径，目录深度上限为 8。原 `parent` 和 `grandparent` 请求继续可用。管理台仅能进入当前清单中已观察到的目录，并可返回已读取的上级目录。
- WP-68 每条待补推消息被确认后先同步并发布队列进度。持久化失败会暂停后续自动补推，当前进度保存成功后恢复。服务端已收妥但本地尚未落盘时，进程中断仍可能导致该条重送。
- WP-70 Linux/macOS 的 `fgate restore-backup` 校验备份和配置后，以一次同目录原子重命名发布新的私有恢复目录。恢复归档账户与令牌需要显式授权，恢复目录的浏览器会话签名密钥会轮换。
- WP-92、WP-93、WP-94 打包先核对归档文件顺序、类型、权限、流式摘要和归档结尾。发布流程上传前用临时签名覆盖七种官方归档的目标和程序头，本机用相应格式夹具执行两项打包集成门禁。

macOS arm64、Rust stable 1.100.1 上，锁定离线工作区测试通过 3,407 项，38 项默认忽略。管理台 452 项宿主测试、Wasm 严格 Clippy、生产 Wasm 构建及 Chrome 登录页回环冒烟均通过。工作区全特性全目标严格 Clippy、严格 Rustdoc、15 项管理 API 契约、格式、Actionlint 和差异检查均通过。

### 2026-12-05 第二十七轮并行模块实现与验收

本轮从 `0341464` 推进，基线 GitHub CI 的 16 个作业通过。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/47389190257)

- WP-05 的监听预检接受 `scope: "combinedCandidates"`。按提交顺序同时持有 Web 和端口转发的新监听探针，在同一个配置存储锁内重读核对两个原稿。任一原稿漂移返回 409。联合检查返回逐项结果，独立检查可生成各自的条件保存回执。
- WP-32 目录模式 DNS-01 持久保存当前订单的私钥和原始 CSR 后提交签发。恢复时复用 Ready 订单的同一 CSR，Processing 或 Valid 订单从原签发源读取结果。先保存可用证书和密钥，再清除检查点。
- WP-55 原生 WAF 提供待应用规则摘要和条件热应用。候选先编译，提交时复核保存内容和运行修订，然后更新指定实例。无效候选返回错误并继续执行当前规则。
- WP-61 管理台通过已有的管理员会话接口列出显式配置且已固定主机密钥的 SFTP 目录，支持对当前清单内的普通文件读取元数据。
- WP-63 在 `fileusers.json` 显式启用 `selfServicePassword` 后，共享 bcrypt 账户可向 WebDAV 的 `POST /__ferrumgate_auth/password` 发送当前 Basic 凭据及 `newPassword`。支持 TLS 和显式本机回环入口。成功后 WebDAV 的后续请求使用新密码，采用条件写入保留其他待生效改动。
- WP-65 `POST /api/smb/restart` 接收 `expectedPid` 和 `expectedSince`。只有观测值匹配当前已验证的 smbd 时，才用已加载配置和固定程序副本重启。网关排空会停止该操作。
- WP-67 可信 HTTPS WebDAV 管理台支持最多 1 GiB 的附件流式下载。下载按文件大小与强版本标记核对，允许当前连接持续按块接收数据。
- WP-69 受管进程的 CPU 和 RSS 历史按启动代次呈现。PID 复用时重置基线，退出保留期继续显示最后一次有效采样。管理台显示 UTC 启动时间和自动重启计数。
- WP-71 显式设置 `nettools.settings.localInterfaces` 可按需查询本机 IPv4、IPv6 接口地址。响应最多 256 条，限制出站时仍可读取。
- WP-95 Windows `fgate run` 可接入系统服务控制管理器。服务监听完成启动后报告运行，接收停止或关机控制时触发排空。命令行方式仍可在控制台启动网关。

macOS arm64、Rust stable 1.100.1 上，锁定离线整仓初跑通过 3,416 项，39 项默认忽略。修正网卡清单回环夹具的令牌域和写入锁后，3 项 NetTools CLI 测试全部通过。另通过 WAF 持久集合保留定向回归。管理台 455 项宿主测试、Wasm 严格 Clippy、21 项 Pebble 回环、15 项管理 API 契约、全特性全目标严格 Clippy、严格 Rustdoc、离线依赖检查、格式及差异检查均通过。Windows GNU 完成最小 `fgate` 和服务 CLI 交叉检查，Windows GNU 和 MSVC 完成服务模块严格 Clippy。

### 2026-12-05 第二十八轮并行模块实现与验收

本轮以 `4ee90e2` 为基线，基线 GitHub CI 的 16 个作业通过。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/47397547059)

- WP-34 在已有 UDP 会话池的 Unix 目录实例中，SIGHUP 可热追加一个固定非零回环 UDP 监听。先试绑再发布配置，新监听共用已配置的会话配额、来源策略和封禁表。退出排空回收新监听。
- WP-41 AliDNS 写入前读取最多十页结果，校验区域、记录名称、类型及线路。TXT 清理也核对具体值。遇到重复 ID 或分页结果失稳时拒绝变更。
- WP-42 STUN 在有限租约的实际半程续租。续租短时失败时，依据当前确认的剩余有效期重试。NAT-PMP 向同一网关续租时申请上次确认的端口。
- WP-46 管理员会话可通过 `POST /api/cloudflared/restart` 提交 `expectedPid` 与 `expectedSince`。确认运行状态后，用已加载的配置和 SHA-256 校验的程序副本重启托管 Connector。
- WP-56 对机密客户端设置 `settings.oidc.clients[].rotateRefreshTokens` 后，成功刷新时原子替换刷新令牌。替换使用原授权范围、主体、认证时刻及绝对有效期。同一令牌的并发交换最多一项成功。
- WP-60 Docker Compose 按选中项目、服务和完整容器 ID 获取三次资源样本，样本至少间隔一秒，单次请求最多十二秒。采样前后核对容器运行代次，管理台离开页面时可取消读取。
- WP-64 管理员可条件暂存固定非回环 IPv4 的 FTPS 拓扑。需要强制 TLS 和包含 1–512 个固定端口的被动池，控制端口必须在池外。PASV 可通告独立配置的 IPv4 地址，数据连接仍核对控制连接对端。
- WP-68 支持识别 HTTP 429 和 503 的 `Retry-After` 秒数或日期，按渠道持续保存最多十五分钟的自动投递暂停时间。重启从已持久化队列和暂停时间恢复。
- WP-70 `fgate restore-backup --inspect` 可读取明文及加密归档，输出原始归档 `archiveSha256`、条目名称及大小。可用 `--expected-sha256` 绑定后续恢复。恢复发布前另行校验账号、令牌和网关配置。
- WP-94 Linux/macOS 下 `verify-release --inspect-layout --expect-target TARGET --prepare-binary PATH` 从同一份已验签归档流式准备根可执行文件，以 `0700` 权限原子发布到新路径。

macOS arm64、Rust stable 1.100.1 上，锁定离线整仓通过 3,432 项，39 项默认忽略。管理台 457 项宿主测试、Wasm 严格 Clippy、21 项 Pebble 回环、15 项管理 API 契约、全特性全目标严格 Clippy、严格 Rustdoc、离线依赖检查、格式和差异检查均通过。外部供应商、网关和容器的协议验收使用本机替身。

### 2026-12-05 第二十九轮并行模块实现与验收

本轮以 `6151bb5` 为基线，基线 GitHub CI 的 16 个作业通过。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/47405550133)

- WP-05 管理台支持从已保存的停用规则和监听器中选择 Web 与端口转发候选，并调用 `combinedCandidates` 联合预检。页面展示各模块的冲突或检查结果，候选配置变化时要求重新读取。
- WP-32 Cloudflare DNS-01 清理先验证列表分页和记录 ID 的完整性。近期已知记录返回 404 时保留清理记录，删除回执须包含操作目标 ID。现有恢复流程可继续处理暂未确认的清理。
- WP-35 直接管理员会话可用确认头和当前配置修订移除同代进程热追加的 TCP 监听。停止接收新连接后，已建立的中继仍可传输。配置替换后若目录同步失败，运行态仍沿用现有的重启恢复路径。
- WP-44 `frpcSha256` 与 `frpsSha256` 可为两类程序分别固定启动摘要。管理员提交同次状态读取中的 PID 和 UTC 启动时间后，可从已加载配置及对应的校验副本重启实例。
- WP-45 管理员可按 PID 和 UTC 启动时间条件重启已验证的 NetBird 实例。暂停、出站受限及排空期间拒绝请求。
- WP-60 Docker 可按正在查看的完整容器 ID 查询 Engine 最近一小时的生命周期事件。接口最多读取 512 KiB 或 256 条原始记录，限时 3 秒，只返回最多 32 条匹配事件的时间与类型。
- WP-62 Unix Cron 命令执行支持按准确的运行 ID 取消，监督器终止该次命令拥有的进程组，按原任务身份记录取消结果。Windows 端报告该操作不适用。
- WP-66 Linux/macOS 上 `fgate prepare-file-browser --source PATH --sha256 DIGEST --output PATH` 可为本地程序准备固定摘要的启动候选。输入上限为 128 MiB，成功时以 `0700` 原子发布到新路径，并返回可用于托管配置的路径和摘要。
- WP-67 可信 WebDAV 流式下载可提交一个 `Range`，沿用原来的观察大小和强版本。验证上游 `Content-Range`、长度和回传版本后返回 `206`。`If-Range` 与观察版本冲突返回 `412`，非法范围返回 `416`。
- WP-96 `cargo xtask build-plan --binding` 输出确定性的 `build-plan.json`。将该文件与计划里的 tar、FPK、IPK 或 APK 一同签名后，Unix 上的 `--verify-dir DIR --public-key KEY` 核对计划绑定、文件名集合、签名及每个文件摘要，并输出 JSON 回执。

macOS arm64、Rust stable 1.100.1 上，锁定离线整仓初跑通过 3,440 项，39 项默认忽略，上游权限对照中的 FRP 重启期待值有一项失败。将这两条操作按会话策略显式核对后，6 项权限测试全部通过。459 项管理台宿主测试、Wasm 严格 Clippy、21 项 Pebble 回环、15 项管理 API 契约、严格 Rustdoc、全特性全目标严格 Clippy、离线依赖检查、格式和差异检查均通过。

### 2026-12-05 第三十轮并行模块实现与验收

本轮以 `df5f89c` 为基线，基线 GitHub CI 的 16 个作业通过。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/47412409226)

- WP-23 代理站点可设置 `upstreamIdleReadSecs` 为 1–3600 秒，省略或设为 0 时关闭。等待上游响应体帧期间实施空闲期限，超时释放上游并以流错误结束该响应。
- WP-40 对保存为停用的 DDNS 任务，管理接口读取提供商和进程绑定的不透明修订，再按该修订条件暂存替换凭据。管理台接通 Cloudflare，其他受支持提供商可使用统一 JSON 接口。
- WP-45 管理员可提交同次读取的 PID 与 UTC 启动时间，重启使用固定摘要副本的 EasyTier 实例。暂停、出站受限及排空期间拒绝操作。
- WP-51 防火墙镜像重探测复用已安装的 nftables 所有者及原有规则保护。重写异常时，按 10 秒轮询节奏重试 40 秒租约，保留停机清理能力。
- WP-60 Compose 项目卷清单同时核对项目标签和逻辑卷标识，最多返回 128 项卷名称、逻辑键及驱动。Engine 读取限时 3 秒，响应限 4 MiB。
- WP-62 `commandTimeout` 可配置为 1–600 秒，默认 600 秒。管理台按观察到的当前值暂存修改，下次任务开始时采用新期限。
- WP-63 `GET /api/fileusers/staging` 返回暂存账户数量和不透明修订。管理员可用 `If-Match` 条件创建共享账号草稿或暂存密码重置，过期修订返回 `412`。
- WP-70 管理员可把已预检的服务器本地归档直接放入五分钟恢复候选槽。请求绑定归档版本、归档 SHA-256 和配置修订，单份归档最多 16 MiB。
- WP-72 已配置设备的只读就绪接口可返回近 30 秒内最后一次完成的显式 TCP 探测证据。结果随启动配置和出站策略代次校验。
- WP-94 Linux 和 macOS 上 `verify-release --prepare-upgrade` 按签名、目标及当前程序预期摘要准备升级交接。一次原子发布新私有目录，包含可执行候选、回退副本与 `receipt.json`。

macOS arm64、Rust stable 1.100.1 上，锁定离线整仓通过 3,449 项，39 项默认忽略。管理台 462 项宿主测试、Wasm 严格 Clippy、21 项 Pebble 回环、15 项管理 API 契约、全特性全目标严格 Clippy、严格 Rustdoc、离线依赖检查、格式和差异检查均通过。防火墙恢复通过替身驱动验证。

### 2026-12-05 第三十一轮并行模块实现与验收

本轮以 `ad9aa11` 为基线，基线 GitHub CI 的 16 个作业通过。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/47476313801)

- WP-23 代理站点的上游读空闲期限可由管理台按当前配置修订保存，重载或重启时生效。请求接受 0–3600 秒，0 关闭期限。HTTP/2 回环验证超时重置对应流，同一连接继续处理并发和后续请求。
- WP-33 证书列表增加可选 `localDeployment`，在现有后台核对完成后报告本地目标计数、已验证数量、当前叶证书摘要与时间。配置或目标漂移时隐藏旧结果。
- WP-34 Unix 目录模式可通过 SIGHUP 移除本进程热追加的回环 UDP 监听。该监听的会话结束并归还共享配额，其他启动监听及会话继续服务。旧任务关闭后可重新追加同端口。
- WP-45 管理员可按 PID 与 UTC 启动时间条件重启使用固定程序摘要的 Tailscale。私有状态目录独占租约贯穿替换过程。暂停、出站受限及排空期间拒绝请求。
- WP-56 机密客户端可通过现有 HTTPS 撤销端点撤销自身的单个访问令牌，FerrumGate UserInfo 随即拒绝。重复操作和其他客户端提交沿用空 `200` 回执。
- WP-61 受信 SFTP 固定目录浏览和文件元数据检查支持至多 4 KiB 的未加密内联 OpenSSH Ed25519 私钥，沿用固定主机密钥、出站范围和时间预算。
- WP-68 管理员可按观察到的队列修订丢弃单渠道待推消息。已进入投递的队列头和供应商退避期限受保护。成功回执在持久写入后返回。
- WP-70 本地备份自动策略支持条件预检和恢复。范围含启用状态、调度、保留份数与天数。应用在单份 `backup.json` 上核对候选和修订，详情以原有保留账户流程为准。
- WP-92 `xtask package tar` 使用 Rust 流式打包，统一归档顺序、模式、所有者与时间戳，回读验证通过后原子发布。同一工具版本及同一入口字节生成相同 tar/gzip 内容。
- WP-95 `fgate service check-registration --loaded [--json]` 在 Linux 核对磁盘注册描述符、systemd 加载来源、覆盖文件和重载状态。管理器查询只读，结果使用固定差异字段。

macOS arm64、Rust stable 1.100.1 上，锁定离线整仓通过 3,457 项，39 项默认忽略。464 项管理台宿主测试、Wasm 严格 Clippy、21 项 Pebble 回环、15 项管理 API 契约、全特性全目标严格 Clippy、严格 Rustdoc、离线依赖检查、格式和差异检查均通过。systemd 加载核对使用替身，另完成 Linux ARM64 交叉严格 Clippy。

### 2026-12-05 第三十二轮并行模块实现与验收

本轮以 `170bf22` 为基线，基线 GitHub CI 的 16 个作业通过。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/47480839467)

- WP-06 `fgate plan-apply --config-dir DIR --apply DIR` 只读生成变更计划，以 `planSha256` 绑定归一化候选和对应目标的确切字节。`fgate run --expect-apply-plan SHA256` 在发布任何声明式配置前复验摘要。写入沿用每文件历史和启动恢复。
- WP-10、WP-80 已保存的中英文偏好扩展到启动提示、登录、强制改密、会话栏和总览。可在登录前切换，更新文案时保留表单数据。显式偏好优先，其次使用受支持的 HTML 初始语言，默认简体中文。
- WP-23 代理站点可按当前配置修订保存上游响应头期限，范围为 0–86,400 秒，0 表示继承网关值。重载或重启时应用，超时返回 `504`。
- WP-31 证书轮换预检核对私钥、证书链、有效期和服务名称范围。返回叶证书公开信息及绑定原始配置、条目和提交内容的回执，可在随后保存时复验。
- WP-40 DDNS 启停预览返回保存值、离线启用资格及不透明修订。条件保存核对完整的当前任务配置，只更新启停字段，重启后读取。
- WP-60 Compose 网络清单可按项目读取。使用 Engine 的标签筛选并在服务端再次核对项目归属。最多返回 128 项简化网络标识及属性。
- WP-64 FTP 单根本地账号的只读设置可按修订暂存。读取接口区分保存值和加载值，重启后在文件传输路径实施新设置。
- WP-67 已保存的本地挂载可在复制时传入 `expectedSha256`。对暂存字节流式计算摘要，匹配后才原子发布。条件复制在发布前检查 30 秒协作式期限，源变化返回 `409`。
- WP-69 `recoveryMinutes` 可设置 0–1440 分钟。正值要求连续恢复才发送相应事件，重新越界或样本缺失会重置等待。
- WP-94 Linux/macOS 上 `verify-release --verify-upgrade DIR` 可重新核对签名发行归档、目标和当前可执行文件摘要，再验证交接目录中候选、回退文件与回执。复验只读。

macOS arm64、Rust stable 1.100.1 上，锁定离线整仓通过 3,464 项，39 项默认忽略。467 项管理台宿主测试、Wasm 严格 Clippy、21 项 Pebble 回环、15 项管理 API 契约、全目标全特性严格 Clippy、严格 Rustdoc、离线依赖检查、格式和差异检查均通过。

### 2026-12-05 第三十三轮并行模块实现与验收

本轮以 `310a32b` 为基线，基线 GitHub CI 的 16 个作业通过。[基线 CI](https://github.com/houseme/ferrumgate/actions/runs/47484675877)

- WP-09 系统日志面板可按需读取已选 System 日志源的保留时间窗。从同一份快照计算 UTC 最早与最晚时间，响应只包含时间边界，查询沿用共享名额及两秒期限。
- WP-13 管理台撤销生成式 API 令牌时提交强 `If-Match`。写锁内核对被观察的令牌与修订，过期或已经移除的观察值返回 `412`。
- WP-23 代理站点的均衡策略、权重及主备角色可按修订保存。读取接口显示脱敏地址，写入按已配置的有序后端列表核对，重载或重启后生效。
- WP-41 Porkbun 查询核对记录归属、类型及 ID。数值唯一的记录按 ID 更新，歧义时拒绝变更。同名的其他值继续可用，根域 TXT 清理也核对唯一目标。
- WP-42 STUN 规则可展示同一已观察租约的剩余毫秒、下次续租或重试间隔。计时使用单调时钟并核对后端与端点。
- WP-60 Compose 拓扑按确切项目标签和网络 ID 核对已有附着，返回网络和服务名称、逻辑键及副本计数，限制 128 个网络及 256 个关联。
- WP-65 Samba 本地账号单个共享可按确切修订暂存只读加固。API 区分保存值与已加载值，重启后执行新策略。
- WP-66 File Browser 管理台可确认并重启当前观测到的固定摘要实例，提交 PID 和 UTC 启动时间，执行后重新读取实例状态。
- WP-70 `POST /api/backup/run-async` 返回 `202` 及运行 ID。异步和同步入口共享单次运行名额，进程内状态报告活动及最近完成的运行，请求断开后任务继续完成发布与结果记录。
- WP-94 Linux/macOS 的 `verify-release --activate-upgrade DIR` 复验签名、目标、当前程序及交接目录，以 `0700` 原子发布新的 `DIR/fgate`。已有交接候选、回退副本和回执可继续核验。

macOS arm64、Rust stable 1.100.1 上，锁定离线整仓通过 3,472 项，39 项默认忽略。472 项管理台宿主测试、Wasm 严格 Clippy、21 项 Pebble 回环、15 项管理 API 契约、全目标全特性严格 Clippy、严格 Rustdoc、离线依赖检查、格式和差异检查均通过。

### 2026-12-08 v3 第一批模块实现与验收

从 `7aaba3d` 核查主线。首批的模块主责、剩余范围和合流顺序见 [实现任务 v3](IMPLEMENTATION_TASKS_V3_ZH.md#v3-第一批)。

- WP-05 联合监听预检以双方候选的保存状态识别新增 TCP 与保留地址的冲突。对可试绑的新增 TCP/UDP 继续执行本机预检，并复核两个配置文件的原始字节。
- WP-56 `POST /__gately_oidc/introspect` 由 HTTPS 发行方发现文档公布。请求为 URL 编码表单，使用现有机密客户端认证，提交 `token`。其他客户端的令牌、ID 令牌、过期或撤销的令牌仅返回 `active: false`，成功查询带 `Cache-Control: no-store`。
- WP-23 三次连接尝试以内，在剩余主后端失败后仍可尝试可用备用后端。上游连接已建立时沿用现有的请求体和重试边界。
- WP-32 HTTP-01 同源 CA 在提交 CSR 前私有持久化订单与签发材料，重启可恢复已就绪、处理中或已签发的同一订单。自定义跨源 CA 沿用既有签发路径。
- WP-42 NAT-PMP 发出映射申请后遇到关停，停止重传并在原有控制期限内等待回执。收到有效回执时释放网关实际授予的端口。
- WP-67 `POST /api/storage/files/{key}/upload` 可指定一个 `X-FerrumGate-Content-SHA256` 请求头，值为 64 位小写十六进制。无效或重复声明返回 `400`，完整传输后摘要不匹配返回 `422` 并清理暂存。
- WP-68 `DELETE /api/notify/pending` 遇到正在进行的补推返回 `409`。持久更新失败返回 `503`。队列清除沿用供应商等待期限。
- WP-70 / WP-85 `GET /api/backup/status` 增加 `recentRuns`，最多返回 32 条，按完成顺序从新到旧，失败只显示通用原因。管理台可展开查看。进程重启后记录从空开始，备份文件仍按既有保存规则保留。
- WP-94 在既有 `verify-release --verify-upgrade DIR` 上追加 `--require-activated`，使用同一份签名清单、目标、当前程序和独立摘要参数。命令额外核对 `DIR/fgate` 的内容摘要、文件身份和权限，用于离线发布完成后的只读验收。

本机为 macOS arm64，使用 Rust stable 1.100.1。15 项管理 API 契约、473 项管理台宿主测试、Wasm 构建及严格 Clippy、全特性工作区严格 Clippy、严格 Rustdoc、格式和差异检查通过。单独运行的 22 项 Pebble 回环通过。

锁定离线全仓初跑通过 3,475 项，40 项按既有环境条件忽略，1 项升级参数互斥回归失败。补齐 `--require-activated` 的显式互斥约束后，升级 CLI 套件 6 项通过，2 项打包环境用例继续按条件忽略。

重跑锁定离线全仓通过 3,476 项，40 项按既有条件忽略。随后 GitHub 供应链门禁报告锁定的 `serde_json 1.0.154` 命中两条新公告。主工作区与管理台的锁文件均更新到 `1.0.157`。离线 `cargo deny` 与两份锁文件的 `cargo audit`、15 项管理 API 契约、6 项发布 CLI、473 项管理台宿主测试及 Wasm 严格 Clippy 均通过。[RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html) · [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html)

### 2026-12-08 v3 第二批模块实现与验收

本批沿用 `ed04f55`，十一项改动和待验收范围见 [v3 第二批](IMPLEMENTATION_TASKS_V3_ZH.md#v3-第二批)。

- WP-05 联合监听预检区分显式仅 IPv6 的 Web 绑定和遵循内核默认的通配绑定。保存的监听无需先加载即可识别 TCP 双栈冲突。
- WP-23 `least_conn` 将已返回响应头、仍在转发响应体的请求计入当前后端。响应流结束、异常或断开时释放该次计数。
- WP-33 `POST /api/ssl/certs/{key}/deploy-local` 只接受直接回环上的同源可写管理员会话。提交现役本地部署观测中的 SHA-256 叶证书指纹，匹配时返回 `202` 并请求现有发布器复核。旧指纹返回 `412`，运行配置漂移返回 `409`。
- WP-35 热移除适用于单地址族、显式回环、未启用自动防火墙的 TCP 监听。拒绝移除最后一个端口或会改变其余端口回退目标的候选。通过原有直接管理员确认和保存修订校验后关闭新接入，既有转发继续运行。
- WP-40 DDNS 的 `Retry-After` 以响应抵达的时刻为起点。配置更新重建定时器时继续遵守进程内记录的截止时间，手动同步沿用原有行为。
- WP-60 Docker 单容器和 Compose 采样在 CPU 基线缺失、为零或已回退时将该次 CPU 投影为零。内存仅扣除小于原始用量的有效缓存计数。
- WP-62 `POST /api/cron/tasks/{key}/http-execution/start` 需要 `cron:write`，接纳后返回 `202` 和执行元数据。同一任务忙时返回 `409`。执行继续使用既有任务超时、出站策略、取消和历史，管理连接结束后后台任务可继续运行。
- WP-67 / WP-84 上传确认后，管理台用固定 256 KiB 窗口逐段计算摘要，再将同一文件与 `X-FerrumGate-Content-SHA256` 一起发送。计算阶段取消时直接结束，上传开始后取消需刷新确认结果。摘要不匹配可重新选择文件。
- WP-69 托管进程处在短暂采样空缺时继续展示缺样，退出后短期保留同一次启动中最后有效的记录。进程替换时清除旧代际样本。
- WP-70 / WP-85 Unix 通过 `0600` 的私有文件 `backup_runs.state` 原子保存最多 32 条近期运行记录，文件上限为 32 KiB。重启后，原状态接口和管理台展示已恢复记录。历史写入失败会记日志，已发布归档的成功结果仍可读取。
- WP-95 macOS 上的 `fgate service check-registration --loaded --json` 可选择以 `--user` 核查用户服务。在同一次只读检查中核对已加载的 plist 来源、程序和参数，差异以固定字段名返回。

macOS arm64、Rust stable 1.100.1 上，管理台 474 项宿主测试、Wasm 构建与严格 Clippy 通过。使用实际 `fgate` 和 Chrome 验证多分块文件与空文件的摘要、请求及落盘字节，并验证计算阶段取消与服务端返回 `422` 时均未发布文件。网关 22 项 Pebble 回环通过。全仓初跑通过 3,486 项，40 项按既有条件忽略。唯一失败是站点性能测试仍预期发送响应头后释放后端计数。更新为验证流式响应仍在传输时计数保留、断开后归零，独立回环通过。

最终全仓锁定离线复跑通过 3,487 项，0 失败，40 项按条件忽略。全特性严格 Clippy、严格 Rustdoc、15 项管理 API 契约、格式和差异检查通过。

### 2026-12-08 v3 第三批模块实现与验收

本批沿用 `711c90f`。交付范围和待验收事项见 [v3 第三批](IMPLEMENTATION_TASKS_V3_ZH.md#v3-第三批)。

- WP-05 联合预检检查同模块和跨模块的已保存保留绑定。TCP 与 UDP 独立比较，通配与具体地址按内核的网络族规则判断。
- WP-23 WebSocket 升级成功后，既有后端计数沿用实际隧道生命周期，和限流名额一起在转发结束、失败、断开或网关排空时释放。
- WP-33 / WP-82 在直接回环管理台中，管理员可核对现役叶证书指纹后提交本机部署复核。管理台分别显示请求已接纳和随后读取到的较新部署观测。指纹或状态改变时需要重新核对。
- WP-35 两个独立的 `tcp4`、`tcp6` 通配监听可按同一份已观察配置修订移除指定端口。两族旧转发继续运行，其他端口继续接受连接。部分启动、配置漂移、最后端口或回退目标变化会被拒绝。本入口要求关闭自动防火墙。
- WP-40 DDNS 将上次成功值与提供商、凭据以及 DNS 目标绑定。目标变更后，相同记录值也需重新同步。独立模块的远端删除先检查整批目标，存在陈旧值时结束请求。
- WP-62 / WP-84 管理员可在当前 HTTP 执行面板中确认后台启动。管理台校验 `202` 与执行元数据，并按执行 ID 回读。遇到冲突或接纳结果不确定时，重新读取状态后才可再提交。
- WP-64 FTP/FTPS 在等待被动连接、主动连接或数据 TLS 握手期间收到关停信号时取消建立数据通道，并有界发送 `421`。取消发生在上传数据通道建立前时，既有目标文件保持原样。
- WP-68 回填请求等待供应商回执时，同渠道满队列淘汰最早的等待项。正在投递的队首和随后收到的退避期限继续受现有持久队列管理。
- WP-69 `GET /api/perf/processes` 将 `sampledAt` 和 `sampleAgeMs` 绑定到同一次发布。系统时钟回拨时继续展示新进程数值及对应时间，曲线仍遵循按时间排序的既有规则。
- WP-70 / WP-85 `GET /api/backup/local/{name}` 接受可选 `expectedRevision`。管理台按清单展示的修订下载，归档被同名替换时返回 `409` 和 `no-store`。缺少修订的旧链接沿用现有行为。
- WP-94 Linux 或 macOS 上，`fgate verify-release --prepare-rollback DIR` 重查签名清单和私有升级交接目录，按 `--expected-current-sha256` 独立提供的原程序摘要核对回退副本，然后在交接目录另存 `0700` 的 `fgate.rollback`。同名路径已存在时拒绝发布。

macOS arm64、Rust stable 1.100.1 上，管理台 479 项宿主测试、Wasm 构建与严格 Clippy、网关 22 项 Pebble 回环通过。实际 `fgate` 与 Chrome 的回环验证了证书复核的确认、`202`、回读和本地证书链修复，也验证了配置漂移时 `409`、撤销过期确认和保留文件。Cron 回环验证了确认启动、冲突后的重读、按本次执行 ID 取消以及只读会话的操作限制。

锁定离线全仓通过 3,492 项，0 失败，40 项按条件忽略。全特性严格工作区 Clippy、严格 Rustdoc、管理 API 契约、格式、差异检查和离线依赖审核通过。

### 2026-12-08 v3 第四批模块实现与验收

本批沿用 `2c91266`。范围及待验事项见 [v3 第四批](IMPLEMENTATION_TASKS_V3_ZH.md#v3-第四批)。

- WP-05 Web 监听启用时，按监听所有者区分新增与保留绑定。新增主端口与其他监听器保留的附加 HTTP 绑定同址时，单模块和联合预检均报告冲突。
- WP-12 全局会话撤销在账户写锁内核对管理员权限和凭据代际。已被替换的凭据返回 `401`，新会话继续可用。
- WP-23 向上游传递流式请求时，转发层消费最后一个数据帧或尾部后开始计算站点的响应头期限。上传阶段的总时限取网关响应头期限和站点配置的较大值，继续执行客户端读空闲限制。回放缓冲也使用该总上限。提前到达的最终上游状态可以直接转发。
- WP-33 / WP-82 本机证书部署按保存顺序展示启用目标的检查结果。每项仅报告通过、等待重试或不可用。管理台兼容原有汇总字段，保存配置改变时作废旧观测。
- WP-35 双地址族通配规则可以在现有受保护请求中追加一个数字端口。保存前同时确认 IPv4 和 IPv6 套接字，绑定失败会释放临时套接字。继续使用既有的保存修订、监听规约和配额。
- WP-42 UPnP 设备描述必须由发现的 URL 直接返回，最大 256 KiB。已声明超限及分块累计超限均停止读取，SOAP 处理和原有请求期限继续生效。
- WP-46 Cloudflare Connector 根据当前进程的边缘连接事件更新 `edgeRegistered`。最后一条登记连接注销后恢复等待状态，后续连接登记后再次就绪。
- WP-62 计划任务在删除成功保存后，取消该任务已登记的执行。单项与批量删除沿现有调用路径执行，保存冲突时活动任务继续运行。
- WP-64 FTP/FTPS 接到服务排空信号时取消显式或隐式控制 TLS 握手，复用既有握手超时和失败统计规则。
- WP-70 备份保留策略的恢复预览和应用均要求归档明确包含 `keepCount` 及 `keepDays`。缺失任一字段时返回 `400`，保存配置、历史及待恢复候选保持原状。

macOS arm64、Rust stable 1.100.1 上，锁定离线全仓通过 3,499 项，0 失败，40 项按条件忽略。监听追加候选改为具名字段后，4 项实际 `fgate` 路由回环复验通过。全特性严格 Clippy、严格 Rustdoc、管理 API 契约、格式和差异检查通过。481 项管理台宿主测试、Wasm 构建和严格 Clippy、22 项 Pebble 签发回环及离线依赖审核通过。

本机 macOS arm64 使用 Rust stable 1.100.1。管理台 481 项宿主测试、Wasm 构建及严格 Clippy 通过。真实 Chrome 和本机 `fgate` 回环确认逐目标状态为「核对通过／等待重试」，在管理员请求部署复核及回读后，两项目标均通过，落盘证书链字节一致。

### 2026-12-19 根工作区依赖升级

在 macOS arm64、Rust stable 1.100.1 上依次执行 `cargo update --verbose && cargo upgrade --verbose && cargo upgrade --verbose --incompatible`。五项直接依赖调整了版本要求，锁定为 `aws-lc-rs 1.20.0`、`httpdate 1.0.4`、`if-addrs 0.16.0`、`russh 0.66.2` 和 `zip 9.10.0`。独立的 `ui` 工作区保持不变。

`if-addrs` 的网卡测试使用合成 MAC 地址，精确核对管理接口仍只输出原有字段。`russh` 将多项能力拆为可选特性，根清单显式保留原有的 AES-CTR、AES-GCM、DH、ML-KEM、ECDSA、RSA 及加密私钥支持。新增 SSH 回环用例以固定的 ECDSA 主机指纹校验服务器，使用口令保护的 Ed25519 私钥登录。

`rcgen 0.14.12` 的 `KeyPair::generate()` 和 `instant-acme 0.8.6` 的 `Order::finalize()` 均默认生成 P-384 密钥。升级后，Pebble 复现了 TOML 模式初次签发曲线改变，HTTP-01 和 DNS-01 恢复测试也因模拟的密钥与订单记录不符而重建订单。网关现按配置生成并提交 CSR，保留默认 P-256 和目录配置指定的 P-384。恢复测试按订单记录生成密钥，续期测试固定临期证书曲线，分别核对首发和续期后的证书。

首次默认编译配置全量测试通过 3,488 项，12 项失败，40 项忽略。失败包括超时、端口占用和一次服务查询系统错误。新增 SSH 测试改用项目默认认证期限，默认编译配置下 20 项 SSH 集成及 35 项服务单测复验通过。备份预检和管理登录仍出现超时。以下复跑仅在命令行优化四个依赖，保留原有测试期限和口令处理参数。

```bash
RUST_TEST_THREADS=2 cargo test --workspace --locked --offline --no-fail-fast --jobs 6 \
  --config profile.test.package.bcrypt.opt-level=3 --config profile.test.package.blowfish.opt-level=3 \
  --config profile.test.package.scrypt.opt-level=3 --config profile.test.package.salsa20.opt-level=3
```

复跑退出码为 0，3,500 项通过，0 失败，40 项默认忽略。其中 22 项 Pebble 回环另行串行执行，全部通过。已核对锁定的一层依赖树。格式、差异、工作区全目标严格 Clippy、无默认特性、全特性、仅启用 `mod-webterminal` 或 `mod-nettools` 的构建检查均通过。离线 `cargo deny` 和 `cargo audit` 通过，后者报告经 `openidconnect` 引入的 `chrono 0.4.46` 停止维护，沿用现有审计策略。

### WP-25/26/24 收尾接线（2026-12-26）

- OAuth 三段流（0a4be7d、79030a0）：start/callback 端点 + 异步交换腿 + 票据 finish——签名 state、PKCE S256（RFC 7636 附录 B 向量）、四提供方令牌/身份交换（GitHub login+数字 id 双别名、Google/OIDC sub+email、QQ form 体）、允许列表（别名与通配）、2 分钟票据绑定 origin；Site 增 oauthUsers；四个端到端测试对本地 mock 提供方。
- 自助改密运行接线（8a93e90）：POST /password——同源校验、密码+TOTP 验证、8–128 校验、60 秒冷却、错误凭据共用限流器、运行时覆盖表使指纹变化即会话失效；登录/TOTP 验证路径经 with_password_overrides 即认新密码；五个管线测试。
- knock 准入（468b2b4）：KnockGrants 表（v6 前缀桶默认 /64、每用户 16 个替换最早到期、回环/内网/链路本地/CGNAT 拒绝授权）+ /__gately_knock 入口页（会话保护、撤销、双栈探测签名令牌 2 分钟）+ 决策链 knock_ok 从表计算；Site 增 knockRule。
- GeoIP（9826e19）：maxminddb 0.26（工作区）、尺寸上限 256 MiB、私有地址短路、ISO 码查询；Site 增 countryMode/countries 编译进决策链（deny 对查不到放行）；with_geoip 挂接查询闭包。
- 订阅下载循环（68afc89）：注入式下载器、缓存重放（失败保留上次列表）、错误页置空列表语义、1 小时退避、区间钳制。
- Passkey 接线（83f73bf）：SharedPasskeys 包 webauthn-rs 0.6（常驻凭据、每用户 10 个上限、SHA-256 派生稳定 user handle）+ 五个 JSON 端点（login begin/finish 签发会话、register begin/finish 先验密码+TOTP、remove）；失败 proof 进限流器；凭据运行时存储，持久化随设置保存路径。
- 尚余：WP-32 目录 ACME 的签发执行（订单创建/fg-dns 提供商 DNS-01/HTTP-01 监听/证书写回 ssl.json/续期调度挂钩——M 规模集成，需独立会话）、Passkey 与改密的持久化保存路径（随 WP-63/07 设置保存）。

### WP-32 签发链路核验与通用 DNS（2026-12-26）

- 通用 DNS-01（5c09cec）：ProviderKind::Generic 经 fg_dns::new 按名称构造（注册表 36 适配项），凭据走 tokenFile 指向的 JSON（id/secret/extra 透传），挑战 TXT upsert；清理语义=下一次签发的同名 upsert 覆盖（过期令牌值不影响后续验证）；from_directory 接受任意注册表名称，Cloudflare/TencentCloud 保持 tokenFile 原形状。fg-dns 导出 OutboundHttp。
- 签发链路核验：目录模型全链路已在位——dir_config 的 `AcmeConfig::from_directory`（网络限制 tcp6→IPv6-only、httpPort→HTTP-01 监听、EAB 校验）→ `Config.acme` → server.rs `Certificates::prepare` → 签发环（`config.run` + `resume_order` 订单恢复 + 本地部署 run_deployments）→ Managed 存储 → SslState `overlay_acme` 升入发布索引 → TLS 解析器优先查询。签发网络限制已在 from_directory 内生效（network=tcp6）。即立即续期接口（POST /api/ssl/certs/{key}/renew）的网关侧机制（request_local_deployment + 失败清除）已就绪，HTTP 路由随管理路由统一挂载批次落地。

### WP-26 收尾与 WP-32 立即续期、签发网络（2026-12-27）

- 分享链接兑换（ec4bc96）：代理分派处理 `?_gs=token`——valid 校验（≥16 位、未过期、maxUses 计数重启即清零）通过后签发 share 会话（u=`share:<key>`、Scope::Site、24h 封顶且不越过链接自身过期，`issue_with_ttl` 按链接剩余时长签名），302 重定向剥除 `_gs` 保留其余参数并附 HttpOnly 共享 Cookie；authenticate 认可共享 Cookie 仅限链接 path_prefix 内、不算已认证身份（visitor 不落 identity、WAF 不信任）；无效/超额 token 按普通访问落到登录页；query_param/strip_query_param 通用查询参数工具；两个管线测试（兑换→Cookie→代理访问与 prefix 界外拒绝、maxUses=1 第二次拒绝）。
- ipLists 刷新循环与访问管理 API（96920c7）：守卫启动按启用订阅各派一个刷新环（下载经共享出站客户端→解析→换入共享注册表，失败保缓存 1 小时重试，next_wake 按间隔/退避调度，每轮重读 webservice.json 订阅条目使 URL/间隔修改即时生效，禁用即退出）；注册表经 Config（dir_config 编译 feeds）与 Generation::new 注入每代 Proxy 的 list_registry，重启先回放缓存；ManagementReady 携带注册表到管理面——ip-lists/share-links 路由改经 ApiRouter::route 挂载（逐路由认证），share 站点键每请求按启用站点解析（配置改名不再搁浅），手动刷新直入网关注册表并用真实 HTTP 下载（本地路径回退磁盘读）。
- WP-32 立即续期（77ca6f2）：POST /api/ssl/certs/{key}/renew（cert_admin 经 with_config+ApiRouter，写权限）——清退避记录 + 唤醒签发环：Managed 增 renew_requested Notify，run 环全部等待（排期、失败退避、清理重试）经 wait_or_renew 选择，许可跨等待存续；进行中订单直接回报 issuedProfile/expiresAt/needsRenewal；非 ACME 400、签发器未就绪 409。单元测试钉住「先请求后等待即刻返回」。
- WP-32 签发网络地址族（77ca6f2）：`network` = tcp4/tcp6（目录与 TOML 两形）在 compile 校验拼写，tcp4/tcp6 把 CA 客户端（自实现 instant-acme HttpClient：本地绑定 0.0.0.0/[::] 强制连接族，自装自定义根）、DNS 提供商 API 客户端（wrap_connector + set_local_address）与 fg-dns OutboundHttp::with_family 钉在对应地址族；TXT 生效检查要求 DNS 服务器同族（compile 拒绝异族解析器）。手工构造的 HttpConnector 显式 `enforce_http(false)`（hyper-rustls build() 的默认放开语义，回归由 cloudflare 清理读回测试钉住）。
- 订阅列表完整接口与 GeoIP 生产接线（2026-12-27 第二批）：iplists 端点补齐（PUT {key}/enable、POST {key}/copy 停用副本、PUT iplists-order、PUT iplists-enable 批量、POST iplists-delete 批量，路径按计划从 ip-lists 正名为 iplists）；GeoIP 落地生产——fg-net GeoIpHolder（ArcSwap 共享库，失败装载保留旧库）+ is_local（回环/私有/链路本地/ULA，v6 链路本地用 0xffc0 掩码）；server.rs 启动装载 config_dir/geoip.mmdb 并经 GuardOptions/ManagementReady 双通道共享，Proxy 每请求读快照（国家过滤即时跟随导入）；web/access/geoip.rs 管理 API（GET 状态、DELETE 删除+清 holder、POST upload ≤257MB 支持 mmdb/gz/tar.gz 解包、POST download URL 导入经 OutboundHttp::with_body_cap、全部原子写入+可读校验失败不覆盖+0600），GET /api/geoip/lookup 本地查询（语言名+英文回退、内网标记、无库 present:false）；fg-dns OutboundHttp 响应体上限可配（默认 4 MiB 不变）。
- 封禁接口裁定：上游 webservice/access.go 的封禁接口在本仓由 mod-guard 的 /api/guard/bans（GET/POST/DELETE，同一 GuardService 表，web 平面经 web_bans 生效）承担，不在 webservice 域重复挂载同表端点。
- 全量验证：fg-gateway 511 lib + 根 e2e 125 全绿，fg-net/fg-dns/fg-gateway/ferrumgate 四包 Clippy 零警告；全仓 workspace 测试 3,530 项通过（两处失败已修复：api_docs 快照随新端点刷新；web_settings 视图回写命中 SettingsUpdate 缺字段的预存 400，已补齐 selfServicePassword/passkeyLogin/ipLists 回传）。推送 ec4bc96、96920c7、77ca6f2、df2531e。
- WP-25 信任批次（95f5f98）：认证范围落地——`authOptional` + 路径规则 `auth` 字段按最长前缀决定路径是否认证（on 强制/off 豁免/inherit 沿用站点），保留路径与 knock 页不受影响；信任已登录用户接线——trusted_cred 认可站点会话、SSO Cookie、十分钟内验证过的基本认证（HMAC 作用域键缓存、改密即失效）、逐个列出的第三方身份与管理桥，share 会话/转发认证/通配身份不信任，命中即整体跳过 WAF；认证标记——authMarkerKey 设置（≥16 字符、脱敏回传）+ 内层对可信请求的响应签 X-Gately-Auth（HMAC 绑定凭据摘要、5 分钟、逐响应续签）+ 外层 trustBackendAuth 按自身 8 个候选凭据摘要校验后放行并在访客侧剥离；登录 Cookie 转发——passAuthCookies 决定 gately_site_*/gately_sso/gately_totp 是否随请求转发，gately_admin 一律不转发；管线与标记绑定测试两枚。预存缺陷修复：web_settings 视图回写 400（SettingsUpdate 缺字段）。
- 全量验证（本批）：fg-gateway 513 lib + 根 e2e 125 全绿，fg-gateway/ferrumgate Clippy 零警告、无默认特性构建干净。
- OAuth 提供方生产配置（04712a9）：webservice.json settings 增 oauthProviders（key 即身份前缀、kind github/google/qq/oidc、oidc 强制 https issuer、键唯一且 URL 安全、clientId/clientSecret 必填——加载期校验失败即拒绝装配）与 oauthCallbackBase（外网源部署钉住回调基址，authenticator oauth_start 的 redirect_uri 优先取它）；settings 视图对 clientSecret 脱敏、掩码回传保留存量；密钥揭示端点 GET /api/webservice/settings/secrets/oauth 与 /secrets/marker 按 scope 表写权限域应答（与方法无关，计划「写权限」语义）。
- 管理员 Passkey 删除（baff933）：DELETE /api/webservice/users/{id}/passkeys/{cred}——ManagementReady 增 PasskeyAdmin（代际快照句柄，与 ipLists 注册表同模式），按 id 或名定位共享用户、base64url 凭据 id 删除活体凭据并立即持久化；写回语义修复为全量删除也落盘（修复已删凭据重启复活）。全流程测试（软 Passkey 真实注册仪式→活体删除→文件核验）。
- ACME 验收演练（2026-12-27 收尾）：本地 Pebble 全量 22 项签发验收通过（`cargo test --test gateway -- --ignored`，HTTP-01/DNS-01/Wildcard/EAB/订单恢复/CSR 与密钥复用/曲线轮换/短期档/IP 证书/IPv6 证书/到期恢复全部绿）；真实 CA 连通性核实——Let's Encrypt staging 与 production directory 均 200（生产签发演练仍需用户自备域名与 DNS 凭据，属账号资产非代码缺口）。管理台 UI 说明：ui/ 为 Leptos CSR（fg-ui，非 Vue），订阅/GeoIP/分享/认证范围的界面增量属 WP-29/86 前端工作包，待其会话推进。
- fg-ui 界面增量（961276e、8f51f18、3ebe92f）：管理台新增「访问控制」页——订阅 IP 列表（列表/创建/启用/刷新/删除，路径键与 web_view 同约定单段校验）、GeoIP 数据库（状态摘要/URL 下载导入/删除）、分享链接（列表/创建/删除 + 由令牌合成完整访客地址 `域名+前缀?_gs=令牌`）；证书页 ACME 条目增「立即续期」按钮（POST renew 后重读表格）；路径键构造器拒绝 `.`/`..` 穿越段。宿主与 wasm32 构建零警告，487 项 ui 测试全绿。
- 站点认证选项端点与站点开关（1c776ea、8972721）：PUT /api/webservice/listeners/{key}/sites/{site}/auth-options 切换 authOptional/trustAuthUsers/trustBackendAuth/passAuthCookies/adminPass，按计划约束校验（认证范围要求站点开启认证、Cookie 转发与信任标记要求关闭认证）；站点摘要携全部开关；Leptos 站点表渲染开关单元（管理员可见，按 webAuth 分组切换，成功重读）。集成测试钉住权限分界、两个方向的约束、持久化与未知站点 404。
- OAuth 提供方设置面板（4f6d325）：Web 服务页新增「第三方登录」面板——提供方清单（键/名称/类型/ClientId/密钥状态/Issuer）随设置往返渲染，回调基址经部分更新保存（其余设置保持存量），管理员按需揭示客户密钥明文（写权限域端点）；round-trip 解析与提供方约束（oidc https issuer、键形状、必填凭据）由单测钉住。宿主与 wasm32 构建零警告，491 项 ui 测试全绿。
- ACME 来源写入 API 与 PROXY v2 编码器（0d266dc、d8b5349）：POST /api/ssl/certs/acme 与 PUT /api/ssl/certs/{key}/acme——写入前按目录签发者自身规则校验（keyType、challenge http/dns 形态、directoryUrl/ca 一致性、EAB 成对、单目录签发者唯一性），再经 normalize 全文件复查与 save_config 乐观并发写盘；非 ACME 来源拒绝参数替换 400、未知键 404；ConfigStore 全往返单测（创建→替换→并发快照→来源拒绝）。PROXY v2 线格式编码器（签名/版本命令/族协议/地址序列/端口，双地址族单测）作为非池化连接路径的地基。
- 出站 PROXY v2 发送路径落地（d32fc46）：proxy-protocol 站点绕过池化上游客户端——每请求解析后端地址（tokio lookup_host）、按站点 connect_timeout 拨号、写入 PROXY v2 前导（访客为源、后端为目的）、可选按站点 upstream_tls 包 TLS，再交给携带 upgrades 的新 http1 连接；拨号/前导失败按连接错误跨后端重试，其余以 ProxyFailed 应答 502；sendProxyProtocol 编译进 SiteProxyOptions；非池化 Stream 枚举（Plain/Tls）统一 AsyncRead/AsyncWrite。管线测试读取原始后端上的前导并断言签名/TCP-IPv4 族字节/访客地址。517 lib + 125 e2e 全绿、Clippy 零警告。
- 站点独立 TLS 开关落地（1abfce2）：复核发现上游方向已接线（UpstreamClients 按站点 upstream_tls/upstream_tls_name/connect_timeout 组合编译专用客户端池，bridge 经 upstreamCaFile→read_upstream_tls 注入）——真正缺口是两个开关：insecureSkipVerify 无消费点（现落地为 skip_verify_tls 自定义证书校验器，接受任意服务端证书与签名；有 CA 文件时保持校验路径）；disableKeepAlives 无消费点（现编入 SiteProxyOptions 并作为 overrides 键维度，UpstreamClients 按 keep_alives 取池参数——空连接 1 秒关闭且每主机驻留 0）。517 lib + 125 e2e + ACME 单测全绿、Clippy 零警告。
- WP-27 缓存地基盘点与管道（a9cdb0b）：web/cache 模块（key 可缓存判定/新鲜度、rule 通配匹配与校验、store LRU，共 1,764 行含测试）已完整但零接线；Site 模型增 cache 段（enabled/ttl/maxMb/rules，serde 缺省）并编译进 SiteProxyOptions——下一批次只差 proxy 的命中/回填路径（GET 且 is_request_cacheable→CacheKey 查找→HIT 带 X-Cache/Age；MISS 转发后按 is_response_cacheable+compute_freshness 回填，条目上限 4 MiB）与 GET/POST purge 端点（ManagementReady 通道取活体 ResponseCache）。
- WP-27 缓存命中/回填接线（dc61041）：可缓存 GET（地基判定：无凭据/无 Range/无特殊路径字节，Gately 自有 Cookie 豁免）在上游触碰前由站点 LRU 服务——HIT 携带 X-Cache: HIT 与 Age；MISS 正常转发后按响应判定 + 新鲜度（含规则 override）回填（条目上限内），回放即存字节并标 X-Cache: MISS；缓存响应跳过站点压缩按原样回放。管线测试以计数后端钉住「首请求 MISS、次请求 HIT 且后端不再被访问」。517 lib（新增 1）+ 125 e2e 全绿、Clippy 零警告。purge 端点（GET stats/POST purge，ManagementReady 通道）随管理批次落地。
- 缓存 stats/purge 端点（dab5e64、0d44801）：CacheAdmin 经 ManagementReady 管理面（代际切换重注册整组活体缓存、清退陈旧集）——GET /api/webservice/cache?listener=&site= 回答 stats 快照（enabled/entries/bytes/maxBytes），POST /api/webservice/cache/purge 按站点全清或按路径清除并返回删除数与清后状态；未知站点/无活体缓存 404。CacheAdmin 单测钉住跨监听器/跨站点/未知站点隔离与按监听器代际重注册。519 lib + 125 e2e 全绿、Clippy 零警告。
- WP-28 五步收尾流水线接入活体路径（952a685）：转发路径贯穿逐请求 Recorder——访问控制拒绝映射到 WP-28 拒绝种类（ban/ip-list/deny-list/knock/country，detail 区分 knock/denyList）、认证身份落 Recorder（信任凭据标记随 trusted_request/backend_trusted、adminPass 记为管理管理员）、响应状态经 outcome_status 回填；响应头时刻构建 FinishCtx（访客库/访问日志接收器/路径探测钩子自锁克隆 + GeoIP 查询闭包）并执行 finish_request 五步（访客审计/访问日志/路径探测上报/分钟与拓扑/Prometheus）。519 lib + 125 e2e 全绿、Clippy 零警告。
- WP-17 GeoIP 自检覆盖（cd87bb5）：系统自检增 geoip.database 项——经 module_selfchecks 组合闭包（逐调用克隆 Arc 保持 Fn）读取共享 holder，已加载报 Ok + 数据库字节数（GeoIp 在 open 时记录文件大小），未加载报 Info not-loaded；admin_docs 快照随之刷新。
- 认证站点代理压缩放行（1639df3）：按计划「压缩的是最终内容（认证之后）」，gzip 门移除认证站点排除项（webAuth/basicAuth/sharedUsers/forwardAuth/trustAuthUsers），仅由站点压缩开关决定；内容防护（已有 Content-Encoding、SSE、方法、尺寸）不变。
- 演示模式覆盖钉住（33cc73b）：demo 规则测试覆盖本会话新增的 全部管理端点——写默认拒绝（ip-lists/cache purge/GeoIP 导入删除/分享链接/站点认证选项/ACME 条目/续期/Passkey 删除），读默认放行（清单/公开 lookup）。演示规则表的默认语义天然覆盖新端点，测试显式钉住。
- WP-29 STUN 联动落地（697615b）：面板活体路径的 `stun_lookup: None` 硬编码移除——bootstrap 从 STUN 模块运行时构建查找闭包（`mapped_endpoint(rule)` 提供映射端点，按 StunPart 替换 `_PORT`/`_IP`/`_ADDR` 变量），经 GuardOptions.panel_stun_lookup 注入每代 Proxy（GuardOptions 回归派生 Default）。
- WP-30 批量操作扩展（3d2b0d9）：`POST /api/webservice/sites/batch` 增四操作——域名批量替换/增/删（校验空格/?/#，每站点至少留一个域名并去重）、批量代理选项开关（压缩启停（缺配置时建缺省）/访问日志/转发头/WAF 档）、移动站点到其他监听器（键保持、目标冲突 409、重启生效）；全部校验通过才保存（resolve_batch_references 共享）。WP-28 修正：五步流水线运行时分钟环匿名计数（topIps 保持空，与 pinned 测试一致）、passive 不再重复计数，且收尾移至外层 forward 尾部——固定文本/响应站点与拒绝路径现在同样入审计。519 lib + 125 e2e + 34 web_admin 全绿、Clippy 零警告。
- Lucky 导入设计锚点（2026-12-27 抓取）：上游 internal/luckyimport/（lkcf.go/lkcf_v2.go/archive.go/ipfilter.go/netstores.go + testdata/lucky3_ddns_default.lkcf）与 internal/modules/webservice/lucky.go（12031 字节映射器）已从基线 442162e4 抓取核对。格式要点——lkcf v1：[0]=0x01、[1:33]=AES-256 密钥、[33:49]=CBC IV、[49:]=AES-256-CBC 密文（PKCS#7，明文 JSON 可再 gzip 0x1f8b，上限 64 MiB）；LKCF 开头为 v2；明文 JSON 顶层 Document 按字段拆分，Web 部分读 ReverseProxyRuleList（每元素 DefaultProxy + ProxyList[]，luckySite 含 targets/domains/WebAuth/ProxyProtocolV2(SNI 分流)/类型分流 proxy|redirect|static）；导入为停用状态、先预览报告再应用；端点 POST /api/import/lucky（scope 表 import:write 已登记）。Rust 侧需 aes 块 + 手工 CBC/PKCS7（workspace 已有 aes 0.9）+ flate2 gunzip + 上述映射；建议规模 M-L 独立会话。
- Lucky 导入落地（b4550d0，Web 服务部分）：`POST /api/import/lucky`（import:write）——JSON 请求体，文件内容为 base64 或内联 JSON；lkcf v1（AES-256-CBC，明文可 gzip）/ v2（`LKCF` 头部 CRC16 + 载荷 CRC32 + AES-256-GCM，尾部签名忽略）/ 明文 JSON / 整站 zip（只读 `.lkcf`/`.json`，限 256 条目、32 MiB 单条、128 MiB 合计）。映射与上游 lucky.go 逐字段对齐（含 `TLSMinVersion`/`ListenIP`/`EnableTLS`/`CorazaWAFInstance`/`AddRemoteIPToHeader`/`SafeIPMode` 六个缩写键的显式 rename——serde 的 PascalCase 生成不了这种拼写，测试逐键核对 33 个上游字段）：ProxyList 的反向代理/重定向/固定文本子规则 + DefaultProxy 作兜底站点（`*`，排最后）；经共用规划器 `plan_candidate` 落盘（同套接字合并、域名冲突跳过、校验失败按条报告、HTTP/3 监听标人工迁移）。默认预览、`apply` 停用保存、`enable` 保留启用状态（API 令牌强制停用；端口被占的规则保持停用）、Web 服务关闭时只报告「该功能模块已关闭，未导入」不写入；站点用户保存前 bcrypt 散列，认证无法迁移的站点停用。v2 解码以 Lucky 3.0.0 真实导出样本（tests/fixtures/lucky）核对。539 lib + 127 e2e（+2：lucky_import_web_parts / lucky_import_disabled_module_reported）全绿，工作区 261 个测试二进制 3566 通过、0 失败，Clippy 零警告，API 目录快照已刷新。
- 尚余：面板丰富配置与外部图标（WP-86）、生产 CA 签发演练（需用户域名与 DNS 凭据，账号资产）。WP-17/23/24/25/26/27/28/29/30/31/32/39 计划内部项（数据面、管理面、管理台界面与 Lucky 导入）全部完成；各模块自身的 Lucky 导入（端口转发、STUN、DDNS、证书、WAF、第三方身份表等）归各模块工作包，`/api/import/lucky` 已按文件返回各模块报告位，接入时在 `plan_files` 旁分发即可。

### 2026-12-28 依赖更新与 CI 复验

根工作区和独立的 `ui/` 工作区分别执行 `cargo update --verbose && cargo upgrade --verbose && cargo upgrade --verbose --incompatible`。管理台固定的 `wasm-bindgen` 与 CLI 同步至 0.2.131，配套 Trunk 0.22.3。上传校验仍使用小写十六进制 SHA-256。CI 与发布流程共用同一组 UI 工具版本和归档校验值。

- `maxminddb 0.34.1` 继续使用只读入内存的数据库。回归测试用最小 MMDB 验证国家代码、本地化、英文回退、未命中和重载失败后保留可用数据。
- crates.io 发布的 `openidconnect 4.1.0` 依赖 `rsa 0.9`。暂时固定到[上游合入 RSA 升级的提交](https://github.com/ramosbugs/openidconnect-rs/commit/b2ed575efc89cce89a7e6dfc8a51362d9fa98fd4)，根锁文件仅包含 `rsa 0.10.0`。已移除两份审计配置中的 `RUSTSEC-2023-0071` 豁免。待正式版包含该修复后，切回注册表依赖并删除相应 Git 来源许可。
- STUN 回调在构建网关选项时按特性启用。无默认特性和 minimal 构建无需链接 STUN 模块。运行时未配置 STUN 时仍使用空回调。

首次构建需能从 GitHub 获取上述固定提交。离线验证前，在仓库根目录运行以下命令准备两份锁文件的依赖。

```bash
cargo fetch --locked
cargo fetch --locked --manifest-path ui/Cargo.toml
```

`cargo test --workspace --locked`、`cargo run --locked -p xtask -- ci matrix --variant minimal` 和 `cargo run --locked -p xtask -- ci ui --browser` 会使用不同特性集构建同一路径的 `fgate`。本地共用目标目录时应串行执行，避免集成测试误用另一种构建。

本地在 macOS arm64、Rust stable 1.101.0 上串行复跑，工作区 3,566 项通过、40 项忽略，另跑 22 项 Pebble 测试全部通过。minimal 变体 298 项通过，24 个模块分别单独启用和叠加默认特性均通过。管理台 491 项单元测试、Wasm 严格 Clippy、Trunk 构建和 Chrome 回环测试通过。格式、严格 Clippy、文档、API 目录、Actionlint 及供应链检查通过。审计仍提示间接依赖 `chrono 0.4.46` 已停止维护。
