# viewer/ —— 流窗口的控制面

`crossdesk-viewer` 是"只有流窗口"的独立进程，由客户端壳通过 Unix socket 驱动。
本目录实现控制面，不碰管理 UI。

## 文件

| 文件 | 作用 |
|---|---|
| `session_controller.h` | 抽象接口（connect / set_stream / set_policy / set_title / stats / disconnect / quit） |
| `control_server.h/.cpp` | Unix socket 服务端：`chmod 0600`、单客户端、逐行 JSON |
| `hook_session_controller.h/.cpp` | 用 `ViewerHooks` 注入实现，把调用切到 UI 线程 |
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
`{"id":N,"ok":false,"error":"..."}`；
事件：`{"event":"state","state":"connecting|connected|disconnected|error","reason":"..."}`，
`{"event":"stats","fps":..,"kbps":..}`。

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
  > 当前 worktree 的子模块仍 pin 在 `eb20825`，缺该声明，因此本 worktree 无法
  > 单独编译；合并时由集成方更新子模块指针与 fork URL（本分支不改
  > `.gitmodules`、不改子模块）。
  >
  > 该 API 把 JSON object（≤8 KiB；`type`/`user_id`/`transmission_id`/
  > `request_id` 属于协议保留键，传入返回 -3）合并进下一次
  > `join_transmission` 顶层，构造请求后清空；返回 0 成功，-1 peer/参数非法，
  > -2 JSON 为空/超长/非法/非 object。viewer 在调用前按 8000 字节预检票据
  > （票据 + `cnf_sig` + `cnf_ts` 的 JSON 外壳要放得下；当前控制面票据约 650
  > 字节）。返回非 0 时 viewer 记录日志并让 `connect` 失败——不降级为口令
  > join，也不把票据塞回 password。

### 票据生命周期与重试

- 一张票对应一次会话：`jti` 单次使用，重连必须由壳重新取票并重新 `connect`；
- viewer 不提供口令回退：`connect` 只接受带 `ticket` 的请求；
- 失败时控制面返回 `ok:false` 与原因（票据解析/machine 不匹配等），
  join 失败通过 state 事件上报；重试由壳换新票后再次 `connect`。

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
`signal_server_port`。托管模式下 `ConfigCenter` 以只读方式构造：`Save()`/`CommitIni()`
不落盘，值只在内存生效；INI 文件变化时热加载（`Tick()`），env 变化需重启进程。
完整契约见 `deploy/host-units/README.md`。

信令登录成功后（`PeerEventHandler::OnSignalStatus` → `MiniRtcSignalStatus::
MiniRtcSignalConnected`）调用 `viewer::PublishDeviceId(client_id_)`：去掉 `C-` 前缀后
原子写 `/run/crossdesk/device-id`（目录 0755、文件 0644、内容 ID+换行），
`CROSSDESK_DEVICE_ID_FILE` 可覆盖路径；仅托管主机启用。`lattice-agent` 用
`--desk-device-file` 同路径读取并 `POST /v1/host/report`。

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
