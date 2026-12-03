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
| `pop_key.h/.cpp` | 会话 Ed25519 密钥（OpenSSL EVP，仅内存）、canonical 原文、票据声明解析与签名 |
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
- viewer 从 JWT payload 解出 `jti`、`machine`（只解码，不验签——票据真实性
  由控制面/信令服务端校验），本地核对 `machine == service` 防止误连。
- join 前用会话私钥签名 canonical 原文，`cnf_ts` 取发起连接时的 Unix 秒：

```
lattice-pop-v1
<jti>
<machine>
<cnf_ts>
```

  UTF-8，字段以单个 `\n` 分隔，末尾不加换行；Ed25519 签名 64 字节，
  base64url 无填充（RFC 4648 §5），与 `contracts/ticket.md` §4 一致。
  签名只在 viewer 进程内做，不从控制 socket 接收。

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
  > 子模块指针已 pin 在 `72be858`（`ce755baa`），但 `.gitmodules` 的 URL 仍指
  > 上游 `vivym/lattice-minirtc`：拉取子模块时需要把 URL 换成 fork（本分支不
  > 改 `.gitmodules`、不改子模块；集成方按 build-verify 的取源方式处理）。
  >
  > 该 API 把 JSON object（≤8 KiB；`type`/`user_id`/`transmission_id`/
  > `request_id` 属于协议保留键，传入返回 -3）合并进下一次
  > `join_transmission` 顶层，构造请求后清空；返回 0 成功，-1 peer/参数非法，
  > -2 JSON 为空/超长/非法/非 object。viewer 在调用前按 8000 字节预检票据
  > （票据 + `cnf_sig` + `cnf_ts` 的 JSON 外壳要放得下；当前控制面票据约 650
  > 字节）。返回非 0 时 viewer 记录日志；`-1`（signaling 不可用）由 `connect`
  > 在预算内短退避重试，重试用尽后返回 `code=NOT_READY`——不降级为口令
  > join，也不把票据塞回 password。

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

## 未做

- 独立 `crossdesk-viewer` 构建目标（V1–V4 瘦身，目前仍是同一二进制的运行模式）；
- socket 对端校验（`SO_PEERCRED`），同用户进程可复用票据；
- `max_kbps → quality` 的精确映射与多会话切换；
- 票据到期前的自动续票（壳按 300s TTL 重新取票）；
- 设备 ID 的「agent 侧变化重报」：host 只在每次信令连接成功时写文件，而
  `lattice-agent` 目前只在启动时读一次；启动顺序/重报策略见
  `deploy/host-units/README.md`；
- 白名单环境变量只在进程启动时读取（systemd 重启生效）；INI 文件变化会热加载，
  但不会回写。
