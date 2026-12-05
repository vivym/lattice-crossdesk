# viewer/ —— 流窗口的控制面

`crossdesk-viewer` 是"只有流窗口"的独立进程，由客户端壳通过 Unix socket 驱动。
本目录实现控制面，不碰管理 UI。

## 文件

| 文件 | 作用 |
|---|---|
| `session_controller.h` | 抽象接口（connect / set_stream / set_policy / set_title / stats / disconnect / quit） |
| `control_server.h/.cpp` | Unix socket 服务端：`chmod 0600`、单客户端、逐行 JSON |
| `hook_session_controller.h/.cpp` | 用 `ViewerHooks` 注入实现，把调用切到 UI 线程 |
| `connect_ready.h/.cpp` | connect 前等待 signaling ready 的超时/轮询/短退避重试纯逻辑（无 Slint 依赖，可单测） |
| `pop_key.h/.cpp` | 会话 Ed25519 密钥（OpenSSL EVP，仅内存）、v1/v2 canonical 原文、票据声明解析、按 aud 选择 canonical 与签名 |
| `bridge_row.h` | hop B `bridge` 信令行的只读/容错解析（诊断用，不参与授权） |
| `bridge_session_key.h` | bridge C1 hop B 会话 key 映射：C1 rendezvous ↔ 线上 peer id（纯头文件，可单测） |
| `bridge_admission.h/.cpp` | 容器侧 C4 admission 校验钩子（离线 RS256、JWK/JWKS/PEM 本地公钥、一次性 jti、§6.3 绑定） |
| `ui_thread.h` | `slint::blocking_invoke_from_event_loop` 封装 |
| `control_config.h/.cpp` | `--viewer` / `--no-ui` 等全局运行标志 |
| `config_source.h/.cpp` | 托管主机的启动配置：白名单环境变量覆盖可选 INI（`--config-file` / `CROSSDESK_CONFIG_FILE`），只读、只在内存生效 |
| `device_id_file.h/.cpp` | 托管主机把信令分配的 CrossDesk 设备 ID 原子写 `/run/crossdesk/device-id`（`CROSSDESK_DEVICE_ID_FILE` 可覆盖），供 `lattice-agent` 上报 |
| `policy_audit.h/.cpp` | 方向性策略拦截事件写本地 JSONL，供壳 flush |

## 接线状态

`GuiApplication::StartViewerControl()` 已装配 6 个钩子（connect / set_stream / set_title /
stats / disconnect / quit），并在 `Tick()` 里推送 `state` 事件；`--viewer` 无
`--control-socket` 时直接退出。

## 协议

请求：`{"id":N,"cmd":"<cmd>","params":{...}}`；响应：`{"id":N,"ok":true,...}` 或
`{"id":N,"ok":false,"error":"...","code":"<可选>"}`；
事件：`{"event":"state","state":"connecting|connected|disconnected|error","reason":"..."}`，
`{"event":"stats","fps":..,"kbps":..}`。

`code` 是 **新增的可选字段**（proto 仍为 1）：只有 viewer 能给出机器可读分类时才出现，
`id`/`ok`/`error` 的含义与之前完全一致。旧壳（只读 `ok`/`error`）会忽略未知字段，行为
不变；新壳可以用 `code=NOT_READY` 区分“暂时没就绪”（换新票重试）和终态错误。

`stats` 事件保留接口（`ControlServer::EmitStats`），当前 viewer **不主动推送**；
读取真实统计用 `stats` 命令（同名字段，见下文“stats 命令”）或周期性 INFO 日志。

票据只走 socket，不进 argv（`ps` 可见）。

### `hello`（取票前握手）

```json
→ {"id":1,"cmd":"hello"}
← {"id":1,"ok":true,"proto":1,"pubkey":"<base64url, 32 字节 Ed25519 公钥>"}
```

`pubkey` 是 viewer 本次进程的会话公钥，壳把它填进控制面取票请求的
`cnf.x`（`contracts/ticket.md` §1）。`proto: 1` 表示 PoP join 协议版本。
viewer 启动时就生成该密钥：OpenSSL `EVP_PKEY_Q_keygen("ED25519")`，只存在
进程内存，不落盘、不导出私钥、不跨进程复用；进程退出即清除。

### `connect`

```json
→ {"id":2,"cmd":"connect",
    "params":{"service":"456064246","ticket":"<JWT>",
              "display":0,"fps":0,"codec":""}}
← {"id":2,"ok":true}
← {"id":2,"ok":false,"error":"signaling not ready after 10000 ms: connect failed: -1",
   "code":"NOT_READY"}
```

- `ticket` 是控制面针对本次会话签发的票据；`password` 不再承载票据，远端
  join 也不再发送口令（`contracts/ticket.md` §3：`password` 仅供设备登录）。
- viewer 从 JWT payload 解出 `aud`/`jti`/`machine`（只解码，不验签——票据
  真实性由控制面/信令服务端校验），本地核对 `machine == service` 防止误连；
  bridge C1 票的 `machine` 是 rendezvous id（= join 的 `transmission_id`）。
- 按票据 `aud` 选择 PoP canonical（`contracts/bridge-ticket.md` §3.6/§10.1），
  `cnf_ts` 取发起连接时的 Unix 秒。直连票保持既有 v1 原文：

```
lattice-pop-v1
<jti>
<machine>
<cnf_ts>
```

  bridge C1 票（`aud=crossdesk-bridge`）用 v2 原文，把端到端目标也签进去，
  票被投到别的 bridge 会话/容器时验签必然失败：

```
lattice-pop-bridge-v1
<jti>
<machine>
<bridge_sid>
<target_machine>
<cnf_ts>
```

  UTF-8，字段以单个 `\n` 分隔，末尾不加换行；Ed25519 签名 64 字节，
  base64url 无填充（RFC 4648 §5），与 `contracts/ticket.md` §4、
  `contracts/bridge-ticket.md` §3.6 一致。签名只在 viewer 进程内做，不从
  控制 socket 接收。
- `params` 可携带控制面 bridge-ticket 响应的 additive 字段（`machine`/
  `target_machine`/`bridge_sid`/`bridge_host`/`worker_id`/`transport`，
  `contracts/bridge-ticket.md` §3.2/§12 #8）：旧壳不传，行为与之前完全一致；
  新壳透传时 viewer 只做与票据 claims 的本地一致性校验（不一致 → `TICKET_INVALID`）
  和诊断日志，不据此做信任决策。

- join 报文（`join_transmission`）新增独立字段；`password` 不参与远端 join：

```json
{"type":"join_transmission","user_id":"C-<本机ID>",
 "transmission_id":"456064246",
 "ticket":"<JWT>","cnf_sig":"<base64url, 64 字节>","cnf_ts":1796370000}
```

  `ticket`/`cnf_sig`/`cnf_ts` 由 `GuiRuntime::ConnectWithPopTicket()` 在
  `MiniRtcJoinConnection()` 之前通过
  `MiniRtcSetJoinExtraFields(peer, json_object)` 交给 MiniRTC，MiniRTC 在下一次
  join 发送时把这些字段 merge 到 `join_transmission` 顶层后清空。

  > 依赖：MiniRTC 的 `MiniRtcSetJoinExtraFields`（fork `vivym/lattice-minirtc`
  > 分支 `lattice/join-extra`，commit `72be858` / tag `lattice-eb20825+1`）。
  > 子模块指针现为 `lattice/client-tls` 分支的 `bd4bdaf`（基线 `72be858`，含
  > 本分支新增的 `MiniRtcSetTlsOptions`，见下节"信令 TLS 校验"），但
  > `.gitmodules` 的 URL 仍指上游 `vivym/lattice-minirtc`：拉取子模块时需要把
  > URL 换成 fork（本分支不改 `.gitmodules`；集成方按 build-verify 的取源方式
  > 处理，本地 fork 路径 `/home/marslab/projs/lattice-forks/minirtc`）。
  >
  > 该 API 把 JSON object（≤8 KiB；`type`/`user_id`/`transmission_id`/
  > `request_id` 属于协议保留键，传入返回 -3）合并进下一次
  > `join_transmission` 顶层，构造请求后清空；返回 0 成功，-1 peer/参数非法，
  > -2 JSON 为空/超长/非法/非 object。viewer 在调用前按 8000 字节预检票据
  > （票据 + `cnf_sig` + `cnf_ts` 的 JSON 外壳要放得下；当前控制面票据约 650
  > 字节）。返回非 0 时 viewer 记录日志；`-1`（signaling 不可用）由 `connect`
  > 在预算内短退避重试，重试用尽后返回 `code=NOT_READY`——不降级为口令
  > join，也不把票据塞回 password。

### `stats`（真实 fps / 码率 / RTT，M2 P1-1）

旧实现只回 `fps`=**配置的目标帧率**、`kbps`/`rtt_ms`=0，headless 验收无法量化
真实媒体质量（soak 只能用线路码率代替）。现在 `stats` 返回 viewer 进程内实测的
计数器，并保留 proto 1 的三个旧字段（顶层、始终存在、语义不变）：

```json
→ {"id":11,"cmd":"stats"}
← {"id":11,"ok":true,
    "fps":59,"kbps":8123,"rtt_ms":18,
    "stats_version":2,
    "connected":true,
    "uptime_ms":65000,
    "target_fps":60,
    "render_fps":58,
    "video_kbps":7900,"audio_kbps":96,"data_kbps":21,"outbound_kbps":34,
    "rtt_raw_ms":18.4,"rtt_smoothed_ms":17.6,
    "video_loss_pct":1.23,
    "video_rtp_packets":1234,"audio_rtp_packets":567,
    "width":1920,"height":1080,
    "traversal":"p2p",
    "connection":"connected",
    "srtp":true,
    "local_endpoint":"10.0.0.2:41234","remote_endpoint":"10.0.0.9:50000",
    "stats_age_ms":420}
```

字段、单位与不可用语义（所有键始终出现；`null` = 不可用，尺寸类 `0` = 未知）：

| 字段 | 类型/单位 | 含义与数据源 |
|---|---|---|
| `fps` | int, 帧/秒 | **实测解码帧率**（解码投递处计数，含 wall-only/后台会话，不受窗口是否可见影响）。0 = 还没测满一个 1s 窗口 |
| `kbps` | int, kbit/s | 实测**总接收**码率（video+audio+data，MiniRTC 约 1s 上报的最近区间平均）。0 = 无新鲜报告 |
| `rtt_ms` | int, 毫秒 | 传输层原始 RTT 取整；0 = 不可用（与旧协议一致；0ms 合法时用 `rtt_raw_ms` 区分） |
| `stats_version` | int | 统计协议版本，当前 `2`；字段只做加法，控制协议 `proto` 仍为 1 |
| `connected` | bool | 传输层会话是否 Connected |
| `uptime_ms` | int/null, 毫秒 | 本次传输层 Connected 至今的时长（重连重新计时） |
| `target_fps` | int/null, 帧/秒 | 协商/已确认的目标帧率（encoder 目标或预览上限），不是实测值 |
| `render_fps` | int, 帧/秒 | **实测呈现帧率**（渲染帧计数/时间，流窗口实际呈现）；窗口不可见/未呈现为 0 |
| `video_kbps` `audio_kbps` `data_kbps` | int/null, kbit/s | 分媒体接收码率 |
| `outbound_kbps` | int/null, kbit/s | 总发送码率（非送达确认） |
| `rtt_raw_ms` | number/null, 毫秒（0.1 精度） | 原始 RTT；MiniRTC 用 -1 表示无样本，`null` = 不可用 |
| `rtt_smoothed_ms` | number/null, 毫秒（0.1 精度） | 展示用 EMA 平滑 RTT；3s 内无新样本为 `null` |
| `video_loss_pct` | number/null, % | 视频接收丢包率（MiniRTC `loss_rate` 为 [0,1] 比例，这里 ×100）；只在收到视频包后给出 |
| `video_rtp_packets` `audio_rtp_packets` | int/null, 个 | 累计接收 RTP 包数（从会话建立起算） |
| `width` `height` | int, 像素 | 最近解码帧尺寸；0 = 还没有帧 |
| `traversal` | string | 观测到的传输路径：`p2p` / `relay` / `unknown`（中继时没有 relay 跳数，只有二值路径） |
| `connection` | string | MiniRTC 会话状态 `connecting`/`connected`/`gathering`/`disconnected`/`failed`/`closed`/`incorrect_password`/`no_such_transmission_id`/`remote_unavailable`。公共 API 没有独立 ICE candidate-pair 状态，`gathering`/`connected` 是唯一与 ICE 相关的阶段，此字段是 ICE 状态的最佳近似 |
| `srtp` | bool/null | 传输层确认的 SRTP；`null` = 没有新鲜报告（不按本地偏好猜） |
| `local_endpoint` `remote_endpoint` | string | 直连时选中的 ICE 端点（`IPv4:port`/`[IPv6]:port`）；中继/未知为空串 |
| `stats_age_ms` | int/null, 毫秒 | 距最近一次传输报告的时间；`null` = 本会话还没有报告。>3000ms 视为过期，相关速率/RTT 字段降级为 `null` |

可用性规则：**只有 `connected=true` 且 `stats_age_ms < 3000`** 才输出速率/RTT/
SRTP/端点；否则新增字段为 `null`、旧字段为 0（`fps` 例外：解码计数本身是本地
实测，不依赖网络报告，会继续更新）。这样断线后不会把旧值当实时值报出去。

旧壳兼容：`proto` 仍为 1；响应顶层 `id`/`ok` 与 `fps`/`kbps`/`rtt_ms` 不改名、
不改类型，旧壳只读这三个字段时行为不变；新增键对旧壳是未知字段（忽略）。
`stats` 是只读命令，不改变连接状态。

周期性日志：viewer 启动时带控制 socket 且已 `connect` 后，`GuiApplication::Tick()`
每秒打一行 INFO 日志（字段与响应一致，额外带 `"peer"`）：

```
viewer-stats: {"audio_kbps":96,...,"fps":59,"kbps":8123,"peer":"C-123456789",...,"rtt_ms":18,...}
```

单行 JSON，soak/验收可直接 `grep 'viewer-stats: '` 后逐行解析，不依赖控制 socket
客户端。日志与命令返回同一份字段（`viewer/viewer_stats.h`）。

实现位置与数据源：

| 位置 | 作用 |
|---|---|
| `viewer/stats_math.h` | 纯函数：帧/窗口→fps（四舍五入、窗口≤0、饱和）、bit/s→kbit/s（500 进位、饱和） |
| `viewer/viewer_stats.h/.cpp` | 线上 JSON 形态（null/0 规则、double 定点取整）与日志载荷 |
| `viewer/control_server.cpp` | `stats` 响应 = `{"id","ok"}` + 上述 payload（`resp.update`），旧字段保留 |
| `gui/runtime/net_traffic_stats_cache.h` | MiniRTC 约 1s 传输报告缓存 + `ReportAgeMs()` 新鲜度 |
| `gui/runtime/received_video_stats.h` | 解码投递帧计数（真实 fps） |
| `gui/runtime/remote_session.h` | 呈现帧计数/时间（`UpdatePresentationFps`）、`connected_at_ms_`（uptime） |
| `gui/runtime/viewer_stats_provider.*` | 观测→快照的纯映射（null/0/降级规则） |
| `gui/runtime/viewer_stats_session.*` | 从 `RemoteSession` 读计数器的适配层（UI 线程） |
| `gui/application/gui_application.cpp` | `stats` 钩子（UI 线程）与每秒 `viewer-stats:` 日志 |

单位说明：MiniRTC 的 `MiniRtcNetTrafficStats` 里 `bitrate` 是 **bit/s**，本仓库
一律换算为 kbit/s（1 kbit = 1000 bit，不按 1024）。RTT 单位毫秒。

未覆盖（数据源限制，未改 minirtc 子模块）：

- **累计收/发字节数**：MiniRTC 公共 API 只有 bitrate（区间速率）与 RTP 包计数，
  没有 wire 字节计数器，因此不提供字节总量；需要时用 `kbps × 时长` 或
  `*_rtp_packets` 近似。最小上游方案：给 `MiniRtcInboundStats`/
  `MiniRtcOutboundStats` 增加 `uint64_t bytes`（累计、按介质），viewer 侧只加一行
  映射，不动本协议语义；
- **ICE candidate-pair / 中继跳数**：公共 API 只暴露会话状态与观测路径
  （p2p/relay），没有 candidate-pair 内部状态或 relay hops，`connection` 是近似；
- 控制线程查询依赖 UI 线程 tick：viewer 事件循环卡住超过 1s 时 `stats` 的
  `render_fps`/uptime 会滞后到下一帧，但不会阻塞控制 socket（UI 操作仍是
  `blocking_invoke_from_event_loop` 的既有模式）。

纯函数单测：`apps/desktop/tests/viewer_stats_test.cpp`（fps/kbps 窗口与边界、
观测→快照的 null/0/降级规则、JSON 形态）；控制 socket 契约（旧字段 + 新增字段）
在 `apps/desktop/tests/viewer_control_code_test.cpp` 的 `stats` 用例。

### 信令 TLS 校验（内部 PKI）

信令 WSS 连接由 MiniRTC 建立（viewer 每个远端会话一条、host 主 peer 一条），
证书链校验此前只在 Android 上带主机名校验，桌面平台"只校链不校 hostname"
（`docs/field-e2e.md` §8.4）。本分支给 MiniRTC 增加
`MiniRtcSetTlsOptions(peer, ca_file, server_name, insecure_skip_verify)`，由本仓
在 `MiniRtcInit` 之前调用（此时 WSS 尚未发起），viewer/host/controller 三条路径
共用同一套配置：

| 配置项 | INI 键（`[Settings]`） | 默认 | 作用 |
|---|---|---|---|
| `CROSSDESK_TLS_CA_FILE` | `tls_ca_file` | 空（仅平台信任库） | PEM CA bundle，可含多个证书；**追加**在平台信任库之上用于信令 WSS 校验 |
| `CROSSDESK_TLS_HOSTNAME` | `tls_hostname` | 空（用拨号地址里的 host） | 服务端证书必须匹配的 hostname/IP（DNS SAN / IP SAN） |
| `CROSSDESK_TLS_INSECURE_SKIP_VERIFY` | `tls_insecure_skip_verify` | `false` | 仅实验环境：关闭链+hostname 校验（启动 WARN，`MiniRtcSignalTlsCertError` 状态不再出现） |

环境变量遵循 `config_source` 既有白名单机制：`CROSSDESK_<KEY>` > agent.env 风格
的无前缀别名 `KEY` > INI（托管主机只读、只在内存生效）。三个键都参与
`ManagedConfigRequested()`，即只要用 env 下发 TLS 配置就进入托管配置模式
（与 `CROSSDESK_SIGNAL_SERVER_HOST` 一致，不再读写本地 `config.ini`）。

行为：

- 平台信任库（Linux 系统 CA bundle / Windows Root 库 / macOS 锚点）先加载，
  再把 `tls_ca_file` 的证书追加进同一个 `X509_STORE`；自定义 CA 文件不存在或
  不含可用 PEM 证书时 **fail closed**：该 peer 的信令连接报
  `MiniRtcSignalTlsCertError`，不会静默回退到平台信任库。
- `SSL_CTX_set_verify(PEER)` + 自定义 verify callback；链校验通过后对叶子证书做
  `X509_check_host` / `X509_check_ip_asc`（等价 `SSL_set1_host`），通配符只匹配
  整个最左 label，IP 地址按 IP SAN 匹配。
- SNI 仍由 WebSocket++ 按**拨号 host** 发送。经 Ziti/端口转发等场景把
  `signal_server_host` 写成 `127.0.0.1` 时，用 `CROSSDESK_TLS_HOSTNAME` 指定证书
  里的 FQDN（例如 `signal.lattice.internal`）；服务端为单证书时 SNI 与校验名
  不同不影响握手。
- 失败日志可操作：证书链问题提示"安装内部根 CA 或指向 TLS CA bundle"；
  hostname 不匹配打印期望 hostname 与证书实际 DNS/IP SAN，并提示重签证书或
  显式配置 `CROSSDESK_TLS_HOSTNAME`。
- 不改变 PoP/票据流程：TLS 配置只作用于 WSS 传输层，`join_transmission` 的
  `ticket`/`cnf_sig`/`cnf_ts` 与设备登录流程不变。

示例（内部 PKI）：

```ini
[Settings]
enable_self_hosted = true
signal_server_host = signal.lattice.internal
signal_server_port = 19099
tls_ca_file = /etc/lattice/pki/root-ca.crt
```

```bash
# host（systemd EnvironmentFile / agent.env 均可）
CROSSDESK_TLS_CA_FILE=/etc/lattice/pki/root-ca.crt \
CROSSDESK_SIGNAL_SERVER_HOST=signal.lattice.internal \
CROSSDESK_SIGNAL_SERVER_PORT=19099 \
  crossdesk --no-ui

# 经隧道/端口转发的 viewer：拨号 127.0.0.1，但按证书 FQDN 校验
CROSSDESK_TLS_CA_FILE=/etc/lattice/pki/root-ca.crt \
CROSSDESK_TLS_HOSTNAME=signal.lattice.internal \
  crossdesk --viewer --control-socket /run/user/1000/crossdesk/viewer.sock

# 仅实验环境（会打印 WARN，且不再出现 TLS 证书错误状态）
CROSSDESK_TLS_INSECURE_SKIP_VERIFY=true ...
```

> 依赖：MiniRTC 的 `MiniRtcSetTlsOptions`（fork `vivym/lattice-minirtc` 分支
> `lattice/client-tls`，基线 `72be858`）。子模块指针已 bump 到该 commit；
> `.gitmodules` URL 不变。`MiniRtcSetTlsOptions` 必须在 `MiniRtcCreatePeer*`
> 之后、`MiniRtcInit` 之前调用（`MiniRtcInit` 内即发起 WSS 连接），重复调用以
> 最后一次为准，`MiniRtcInit` 之后调用返回 -1。
>
> 残留：证书轮换需重启进程（无热加载）；IP 直连/局域网传输（LAN）不使用该
> 配置；移动端（Android/iOS/HarmonyOS）本分支未接入新的 CA 注入，仍沿用平台
> 信任库 + 各自的校验路径。

### signaling ready 等待与 `connect` 内重试（M2，修复现场 e2e §8.1）

现场问题：全新 viewer 的 signaling 首登（设备 Ed25519 挑战 + 服务端建库）比控制
socket 慢。壳在 `hello` 后立刻发 `connect`，此时 MiniRTC 信令还不可用，
`MiniRtcJoinConnection` 返回 -1，壳只能等超时后换票重试一次（15–50s 的体感代价）。

现在 `connect` 的行为：

1. **等待 signaling ready**：`GuiApplication::StartViewerControl()` 的 connect 钩子
   轮询 `PeerEventHandler::OnSignalStatus` 置位的 `signal_connected_`
   （`MiniRtcSignalStatus::MiniRtcSignalConnected`），最多
   `CROSSDESK_CONNECT_READY_TIMEOUT_MS`（默认 **10000 ms**；`0` 表示不等待，
   直接一次性判断）。环境变量在每次 `connect` 时读取，负值/非法值回退默认，
   上限 120000 ms。
2. **同一 connect 内短退避重试**：每次 join 用当前 `cnf_ts` 重新签名（保证留在
   服务端 ±60s 窗口内），`MiniRtcJoinConnection` 本地提交失败（`-1`：请求尚未
   发出）时每 **200 ms** 重试一次，重试与等待共用同一个总预算；一旦提交成功
   （`0`）立即返回，后续交给壳的状态机（同一 `jti` 不会重复提交）。
3. **超时/失败返回结构化错误**：`{"ok":false,"error":"...","code":"NOT_READY"}`。
   `code` 是新增可选字段，proto 仍为 1；旧壳忽略它，仍按 `ok/error` 处理。
4. **不阻塞 UI 线程**：等待、轮询、退避都在控制线程（ControlServer 的接收线程）
   上进行；只有真正提交 join 的那一次经 `OnUiThread`
   （`slint::blocking_invoke_from_event_loop`）切到 UI 线程，所以首登慢时窗口、
   tick、state 事件都照常运行。viewer 退出时置位 `viewer_control_stopping_`
   让等待立刻返回，避免拖住 `ControlServer::Stop()` 的线程 join。

错误码（`viewer/connect_ready.h`）：

| `code` | 语义 | 壳的建议动作 |
|---|---|---|
| `NOT_READY` | signaling 在预算内未就绪，或 join 本地提交失败后重试用尽 | 换一张新票（`jti` 单次使用）短退避重试；属于暂时性 |
| `TICKET_INVALID` | 票据无法解析、`machine` 与 `service` 不符等 | 终态，换票/重试无意义，快速失败 |
| 无 `code` | 其他错误或旧 viewer | 保持原有行为 |

参数：默认总预算 10s，`CROSSDESK_CONNECT_READY_TIMEOUT_MS` 可覆盖（毫秒）；
重试间隔 200ms、轮询粒度 25ms 为编译期常量
（`kConnectReadyRetryIntervalMs` / `kConnectReadyPollIntervalMs`）。壳的
per-attempt 超时默认 20s，预算设得比它大没有意义。

纯逻辑在 `viewer/connect_ready.*`（`RunConnectWithRetry` / `WaitForConnectReady`），
不依赖 Slint/MiniRTC，单测见 `apps/desktop/tests/connect_ready_test.cpp` 与
`apps/desktop/tests/viewer_control_code_test.cpp`。

### 票据生命周期与重试

- 一张票对应一次会话：`jti` 单次使用，重连必须由壳重新取票并重新 `connect`；
- viewer 不提供口令回退：`connect` 只接受带 `ticket` 的请求；
- `connect` 内部的短退避重试只用同一张票重发**尚未提交成功**的 join（本地 -1），
  不会重放已提交的 `jti`；提交成功后由 state 事件上报结果；
- 终态失败（`TICKET_INVALID` 等）立即返回 `ok:false`，由壳决定是否换票重试。

## C1 bridge 票据（hop B 客户端，P0-2）

契约：main 仓 `contracts/bridge-ticket.md` §3（C1）、§3.4（crossdesk-server 先验）、
§3.5（bridge 二次绑定）、§3.6/§10.1（v2 PoP）、§12 #8（viewer 消费内容）。
拓扑：viewer 是 **hop B 客户端**，join 的目标是 rendezvous id；crossdesk-server
（fork +6）先验 C1 并把已验证的 join 上下文转发给 bridge host，二次绑定（§3.5）
由 bridge 侧完成，**不在 viewer**。

- **取票**：壳调用 control `POST /v1/machines/{machine_id}/bridge-ticket`，把返回的
  `ticket` 通过控制 socket `connect` 交给 viewer；响应里的 additive 字段
  （`machine`/`target_machine`/`bridge_sid`/`bridge_host`/`worker_id`/`transport`）
  可选地原样放进 `connect.params`（见上节），viewer 用它们与票据 claims 做本地
  一致性校验 + 诊断日志，不据此做信任决策。旧壳只传 `service`/`ticket` 也兼容。
- **aud 识别与 canonical**：viewer 解析 JWT payload 的 `aud`（只解码、不验签）：
  - `aud=crossdesk-bridge` → bridge C1，按 §3.6 用 **v2 canonical**
    （`lattice-pop-bridge-v1` + `bridge_sid`/`target_machine`）；
  - `aud=crossdesk-host`（或无 `aud` 的历史票）→ 直连，保持 **v1 canonical**
    `lattice-pop-v1`，字节序列与旧实现一致；
  - 其它/非字符串 `aud` → 本地 `TICKET_INVALID`（终态，不重试同一张票）。
- **claims 校验（fail fast）**：C1 票的 `machine` 必须是 rendezvous id、
  `bridge_sid`/`bridge_host`/`worker_id`/`target_machine` 必须存在且符合
  `bridge-ticket.md` §1.2 的冻结 ID 形状；`sub` 不得是 `bridge:*`。缺失/形状
  错误在本地直接失败，日志不含票据正文。直连票的未知/附加声明仍按 additive
  忽略（旧票回归）。
- **join 呈递不变**：字段仍是 `ticket`/`cnf_sig`/`cnf_ts`（`MiniRtcSetJoinExtraFields`
  合并到 `join_transmission` 顶层）；`transmission_id` = 票据 `machine` =
  rendezvous id。媒体栈（MiniRTC 参数、TURN、编码）零改动。
- **会话 key 映射（G2：viewer connected/stats 闭环）**：+11 现场 e2e 的阻塞 A
  是**应用层 key 不匹配**：viewer 的 `remote_sessions_` 以 C1 票据 rendezvous
  （`brg-…`，= `connect` 的 `service`）为会话 key，而 MiniRTC 传输回调
  （`OnConnectionStatus`/`OnNetStatusReport`/媒体/数据回调）携带的是**上游 hop B
  bridge host 的线上 peer id**（worker 登录信令后由服务端分配的 CrossDesk 设备
  id，`C-…`）。票据里没有这个 id（只有 `bridge_host` `bh-…`/`worker_id` `w-…`
  等公开 ID），所以 `DispatchConnectionStatus` 查不到会话：媒体已经通了，但
  `state=connected` 与 `stats` 全 null。现在：
  - `connect` 时控制面 C1 claims 被标进本会话的 join 材料
    （`PopJoinAuth.bridge_c1/bridge_sid/target_machine`，只含公开 ID，不参与
    信任决策；`ConnectWithPopTicket` 还会再核对一次 `machine == service`）；
  - 会话创建时给该会话**独有的** `PeerEventHandler` 装上
    `bridge_session_key.h` 的映射（每个会话一个 MiniRTC peer，viewer 作为 guest
    只有一个上游，因此不存在歧义）；第一个传输回调把线上 peer id 绑定到
    rendezvous，之后 `ConnectionKey()` 一律返回 rendezvous，`WireId()` 反向返回
    线上 peer id（显式寻址发送用）；
  - 空标识、join 失败行/leave 直接带的 `transmission_id`（= rendezvous）不参与
    绑定；绑定之后出现的**其它**远端 id 不并入本会话（原样返回、查不到会话即
    忽略，避免多 peer 串会话）；换票重试对同一 rendezvous 幂等，新 rendezvous
    重置绑定；
  - 效果：连接状态机、`connected` state 事件、流窗口/会话 rail（host info 数据
    回调现在命中会话，`remote_host_name_` 等字段可填）、`stats` 的
    `connected`/`video_rtp_packets`/`render_fps`/码率/RTT 都与会话对齐；
  - **旧直连不变**：直连票/旧口令 join 从不 Attach，映射保持直通
    （`ConnectionKey` 只多读一个原子标志），行为与 +11 逐字节一致；
  - 日志（只含公开 ID，无票据/cnf 证据）：
    `viewer: bridge C1 session rendezvous=[brg-…] bridge_sid=[bs-…] target_machine=[…]; transport peer id is mapped on first callback`、
    `viewer: bridge C1 session rendezvous=[brg-…] mapped to transport peer [C-…] (bridge_sid=[bs-…]); connected/stats follow the session key`。
- **hop B bridge 行（只读消费）**：信令消息里若带 `bridge`（§3.4 转发给 bridge
  host 的 join 上下文标记 / §5.2 冻结行形状），`viewer/bridge_row.h` 按
  `{v:1, bridge_sid, bridge_host, worker_id, target_machine}` 容错解析并在
  `PeerEventHandler::OnSignalMessage` 记 `INFO`（accepted）或 `WARN`（invalid，
  reason 只含字段名）。`admission`/`ticket`/`cnf_*` 对 viewer 不透明：不解析、
  不记录、不回显；行内容不参与授权、不改变 join/媒体行为；无 `bridge` 键的旧行
  完全不受影响。
- **失败码**：join 失败行（`user_join_transmission status=failed`）的
  `error_code` 会记 WARN（`TICKET_*`/`CNF_*`/`BRIDGE_*` 都是终态，重试必须由壳
  换新票/新会话，`bridge-ticket.md` §11.2）；不重放已提交的 `jti`。
- **测试**：`apps/desktop/tests/viewer_pop_key_test.cpp`（120 checks）覆盖
  `contracts/bridge-vectors.json` 的 v1/v2 canonical 与固定签名向量、
  `tampered-bridge-sid`/`tampered-target-machine`/`tampered-cnf-ts`/
  `v1-canonical-confusion` 负向量、错 aud、C1 冻结 claims 形状、旧票回归、
  bridge-ticket 响应字段一致性、bridge 行容错解析与 ID 形状。
  `xmake b viewer_pop_key_test && xmake r viewer_pop_key_test`，或独立编译
  `g++ -std=c++17 apps/desktop/tests/viewer_pop_key_test.cpp
  apps/desktop/src/viewer/pop_key.cpp -Iapps/desktop/src -I<json-include>
  -lcrypto -lpthread`。
  `apps/desktop/tests/bridge_session_key_test.cpp`（57 checks）覆盖会话 key 映射：
  直连/旧票直通回归、首次回调绑定正/反向映射、空标识与 join 失败行
  （`transmission_id`）不绑定、绑定后的外来 peer id 不并入、换票重试幂等、
  新 rendezvous 重置、`Clear` 复位、`DispatchConnectionStatus`/`OnNetStatusReport`
  查表语义（映射前 miss / 映射后 hit）。
  `xmake b bridge_session_key_test && xmake r bridge_session_key_test`，或独立编译
  `g++ -std=c++17 apps/desktop/tests/bridge_session_key_test.cpp
  -Iapps/desktop/src`（纯头文件，无 nlohmann/OpenSSL/MiniRTC 依赖）。
- **未覆盖**：真实 server/bridge host 的端到端联调（hop B host 属 P0-1 worker
  信令客户端；G2 的 connected/stats key 映射只有本地单测 + 独立编译，
  **真实 TURN 链路与 UI 截图仍待现场 e2e 验证**）、`target_machine`/`transport`
  的 UI 展示（当前只进日志；壳可取 control 响应自行展示）、按 `perms` 关闭输入
  转发（属媒体/策略层，本次不改媒体栈）、多会话切换。

## 托管主机配置与设备 ID（M1）

被控端（`--no-ui`）不再从控制面轮询 `/v1/host-config`（该端点已删除）。启动配置由
`viewer/config_source.*` 在内存中组装：

```
--config-file <path> > CROSSDESK_CONFIG_FILE > $HOME/.cache/CrossDesk/config.ini   （INI 基线，可选）
CROSSDESK_<KEY> > <KEY>（lattice-agent 的 agent.env）                              （白名单覆盖）
```

白名单键（与 `PUT /v1/machines/{id}/settings` 的 5 个键一致，另加自建部署所需的
信令地址）：`auto_virtual_display`、`lock_on_disconnect`、`enable_turn`、
`video_encode_format`、`turn_mode`、`enable_self_hosted`、`signal_server_host`、
`signal_server_port`、`reset_device_cache_on_auth_failure`（M2 遗留 4，默认
`true`）。托管模式下 `ConfigCenter` 以只读方式构造：`Save()`/`CommitIni()`
不落盘，值只在内存生效；INI 文件变化时热加载（`Tick()`），env 变化需重启进程。
完整契约见 `deploy/host-units/README.md`。

信令登录成功后（`PeerEventHandler::OnSignalStatus` → `MiniRtcSignalStatus::
MiniRtcSignalConnected`）调用 `viewer::PublishDeviceId(client_id_)`：去掉 `C-` 前缀后
原子写 `/run/crossdesk/device-id`（目录 0755、文件 0644、内容 ID+换行），
`CROSSDESK_DEVICE_ID_FILE` 可覆盖路径；仅托管主机启用。`lattice-agent` 用
`--desk-device-file` 同路径读取并 `POST /v1/host/report`。

## 服务端设备库重建后的缓存失效（M2 遗留 4）

现场 e2e（`docs/field-e2e.md` §8.2）：自建信令服务的设备库重建/换库后，客户端
`secure_cache_v3.enc` 里的旧设备 ID 会被服务端 `LoginWithKey` 拒绝
（`error_code=AUTHENTICATION_FAILED`），表现为登录失败、host 无法重新注册。

自动恢复（默认开启；env `CROSSDESK_RESET_DEVICE_CACHE_ON_AUTH_FAILURE=false` 或
INI `reset_device_cache_on_auth_failure=false` 关闭，托管主机走 env > INI 白名单）：

1. 触发点是**终端认证失败**：`DeviceLogin::Exchange` 在 `type=login`、
   `status=fail`、`error_code=AUTHENTICATION_FAILED` 且本次发送的是缓存身份时置
   `Recovery::Rejected`；服务端要求密码但缓存身份没有密码（换库后丢失 key 绑定）
   同样不可继续认证，也置 `Rejected`。随后的 `MiniRtcSignalFailed` 回调把事件交给
   UI 线程（传输/TLS/限流等非终态失败不会触发）。
2. UI tick（`GuiRuntime::HandleDeviceIdentityRecovery`）在「开关开启 + 自建信令服务
   + 预算未用」时：把 `secure_cache_v3.enc`/`secure_cache_v2.enc`/
   `secure_cache.enc` 逐个改名为 `<name>.invalid-<UTC>`（`0600`，重名 `-1`/`-2`），
   再写一份无设备身份的缓存（保留缩略图 key/iv 与另一侧服务器身份）。
3. 以空设备 ID `ForceSignalReconnect(true)` 重新注册一次：服务端分配新 device id；
   成功后 `PersistSelfHostedIdentity` 写回新身份，`OnSignalStatus::Connected` 的
   `PublishDeviceId` 把新 ID 写到 `/run/crossdesk/device-id`。
4. **单个失败 episode 只重试一次**：若重连仍未认证成功，停止自动恢复并打印
   `ERROR`（提示手动重置），界面继续提供“注册新设备 ID”入口（`CanRegisterDevice`
   兼容手动流程）；成功后才重新武装预算，供以后再次换库使用。

纯逻辑（开关/自建判定、重试预算、备份命名与文件搬移）在
`gui/runtime/device_cache_reset.*`，单测 `apps/desktop/tests/device_cache_reset_test.cpp`；
假信令协议（AUTHENTICATION_FAILED → 单次空 ID 重注册 → 成功/手动入口）单测见
`apps/desktop/tests/device_login_recovery_test.cpp`。
日志只打印设备 ID 部分，不打印口令；关键字：
`rejected the cached device identity`、`Backed up rejected device credential cache`、
`Re-registering the device`、`Registered a new device identity`、
`giving up on the automatic retry`。

## C4 容器 admission 校验钩子（M1-6）

契约：main 仓 `contracts/bridge-ticket.md` §6。control 为每个 bridge 会话签发一次性
JWT（`aud=lattice-bridge-admission`、`kid=admission-1`、RS256、TTL 60 s、一次性
`jti`），bridge worker 在 hop A 的 join 扩展行里带给容器：

```json
{ "type": "join_transmission", "transmission_id": "<容器 device id>", ...
  "bridge": { "v": 1, "admission": "<C4 JWT>", "bridge_sid": "bs-…",
              "bridge_host": "bh-…", "worker_id": "w-…",
              "target_machine": "<容器 device id>" } }
```

容器 host fork 在**信号层把 join 交给 MiniRTC 之前**离线校验它（`viewer/bridge_admission.*`，
纯逻辑、无 Slint/MiniRTC/网络依赖）：

| §6.3 | 校验 | 失败码 |
|---|---|---|
| 1 | join 带 `bridge` 行、`v==1`、`admission` 非空 JWT | `BRIDGE_ADMISSION_MISSING` |
| 2 | RS256 验签（本地公钥，`kid` 选择；未知 `kid` 只触发一次本地文件刷新，绝不联网）、`aud`/`iss` 精确匹配 | `BRIDGE_ADMISSION_INVALID` |
| 3 | `nbf <= now+60`、`exp >= now-60`、`exp <= now+300`、`nbf < exp` | `BRIDGE_ADMISSION_EXPIRED` |
| 4 | `target_machine == 本机 device id`（`client_id_`） | `BRIDGE_ADMISSION_INVALID` |
| 5 | `bridge_sid`/`bridge_host`/`worker_id` 与 join 行一致；`sub == bridge:<bridge_host>`；join 带 C3 `ticket` 时 `C4.sub == ticket.sub` | `BRIDGE_ADMISSION_INVALID` |
| 6 | `jti` 进程内一次性缓存（TTL=`exp`，容量上限 4096；重放/缓存耗尽都 fail closed） | `BRIDGE_ADMISSION_REPLAY` |
| 7 | 通过后记录审计 `bridge.admission.accept`；拒绝记录 `bridge.admission.reject`（只带 code/reason/jti 前缀，不含 token） | — |

- **token 来源**：契约路径是 hop A join 的 `bridge` 扩展字段（`MiniRtcSetJoinExtraFields`
  在 worker 侧写入）。当前 `crossdesk-server` fork 的 `FinishJoin` 尚未把该行转发给容器
  host（M0-2 剩余接线），所以真实链路里钩子还看不到 token；一旦 server 转发，钩子即生效。
  容器不另设文件/控制 socket 通道：非契约通道无法把 token 绑定到具体 join。
- **集成点**：`PeerEventHandler::OnSignalExchange`（MiniRTC `IncomingMessage` 阶段）在
  `device_login_` 未占用时调用 `viewer::FilterIncomingJoinSignal`。接受 → 原样交给
  MiniRTC；拒绝 → **消费该 join**（MiniRTC 不建 peer、不协商媒体）并向信令服务回
  `{"type":"bridge_admission_rejected","error_code":…,"reason":…}`（不含 token；
  当前 server 对未知类型仅 WARN，guest 由 delivery 超时失败，等效 fail closed）。
  回包放不进 8 KiB 缓冲时返回 `-1` 直接失败，绝不降级放行。
- **直连模式不变**：没有 `bridge` 行的 join 原样放行，不做任何 C4 处理；
  `status=failed` 的 join 失败通知（guest 侧错误路径）也不是 admission 判定，原样放行。
  超过 64 KiB 且仍带 `bridge`/`join_transmission` 特征的信号无法安全解析 → 按 fail closed 消费。
- **配置**（启动时读一次，具体见 `AdmissionConfigFromEnvironment`）：

| 变量 | 默认 | 说明 |
|---|---|---|
| `CROSSDESK_BRIDGE_ADMISSION_PUBKEY_FILE` | 未设置 | control admission 公钥文件（JWKS / 单 JWK / PEM），**未配置且 enforce 开启 → 拒绝 bridge join（fail closed，启动 ERROR 日志）** |
| `CROSSDESK_BRIDGE_ADMISSION_ENFORCE` | `true` | 仅 lab 可关；关闭时 WARN + 按「无 C4」放行，日志标记 degraded。非法值保持开启 |
| `CROSSDESK_BRIDGE_ADMISSION_ISSUER` | `https://control.lattice.internal` | issuer 精确匹配；私有部署可覆盖 |

- 审计关键字：`Bridge admission enabled`、`Bridge admission accepted`、
  `Bridge admission rejected: code=… reason=…`、`Bridge admission is enforced but unusable`。
- 单测（RSA 密钥在测试进程内生成，不提交任何密钥/密文）：
  `xmake b bridge_admission_test && xmake r bridge_admission_test`，或独立编译
  `g++ -std=c++17 apps/desktop/tests/bridge_admission_test.cpp apps/desktop/src/viewer/bridge_admission.cpp -Iapps/desktop/src -lcrypto -lpthread`
  （覆盖正/过期/时钟窗/错 aud/iss/kid/未知 key/错签/篡改/重放/JWKS 轮换/绑定字段/
  enforce 关闭/未配置公钥/回包溢出/超大 join/失败通知 等 150 checks）。
- **未覆盖**：真实 control JWKS 轮换分发（当前按本地文件替换 + 未知 kid 刷新）、
  网络获取（按契约不做，避免阻塞 join）、真实三端 e2e。`crossdesk-server`
  `+6`（`lattice-1.1.43+6`）已在 C3 验签后原生转发白名单 `bridge` 行，钩子
  已具备真实输入。

## 未做

- 独立 `crossdesk-viewer` 构建目标（V1–V4 瘦身，目前仍是同一二进制的运行模式）；
- socket 对端校验（`SO_PEERCRED`），同用户进程可复用票据；
- `max_kbps → quality` 的精确映射与多会话切换；
- 票据到期前的自动续票（壳按 300s TTL 重新取票）；bridge C1 的会话 key 映射
  已接入 connected/stats/会话查找（`viewer/bridge_session_key.h`），但
  `target_machine`/`transport` 的专门 UI 展示仍仅进日志（壳可先直接用 control
  响应展示）；按 C1 `perms` 关闭输入转发未做（属媒体/策略层）；
- 真实 viewer ↔ 真实 crossdesk-server/bridge host 的 hop B 端到端联调
  （依赖 P0-1 worker 信令客户端与真实 TURN）；
- 设备 ID 的「agent 侧变化重报」：host 只在每次信令连接成功时写文件，而
  `lattice-agent` 目前只在启动时读一次；启动顺序/重报策略见
  `deploy/host-units/README.md`；
- 白名单环境变量只在进程启动时读取（systemd 重启生效）；INI 文件变化会热加载，
  但不会回写。
