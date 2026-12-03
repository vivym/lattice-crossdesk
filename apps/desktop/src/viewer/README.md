# viewer/ —— 流窗口的控制面

`crossdesk-viewer` 是"只有流窗口"的独立进程，由客户端壳通过 Unix socket 驱动。
本目录实现控制面，不碰管理 UI。

## 文件

| 文件 | 作用 |
|---|---|
| `session_controller.h` | 抽象接口（connect / set_stream / set_policy / set_title / stats / disconnect / quit） |
| `control_server.h/.cpp` | Unix socket 服务端：`chmod 0600`、单客户端、逐行 JSON |
| `hook_session_controller.h/.cpp` | 用 `ViewerHooks` 注入实现，把调用切到 UI 线程 |
| `ui_thread.h` | `slint::blocking_invoke_from_event_loop` 封装 |
| `control_config.h/.cpp` | `--viewer` / `--no-ui` 等全局运行标志 |
| `config_source.h/.cpp` | 从控制面拉配置（`CROSSDESK_CONFIG_URL` + `X-Host-Token`） |
| `policy_audit.h/.cpp` | 方向性策略拦截事件写本地 JSONL，供壳 flush |

## 接线状态

`GuiApplication::StartViewerControl()` 已装配 6 个钩子（connect / set_stream / set_title /
stats / disconnect / quit），并在 `Tick()` 里推送 `state` 事件；`--viewer` 无
`--control-socket` 时直接退出。`connect` 已用真实信令端到端验证（见
`docs/viewer-refactor.md` §9.1）。

## 协议

请求：`{"id":N,"cmd":"connect","params":{...}}`；响应：`{"id":N,"ok":true}` 或 `{"id":N,"ok":false,"error":"..."}`；
事件：`{"event":"state","state":"connecting|connected|disconnected|error","reason":"..."}`，
`{"event":"stats","fps":..,"kbps":..}`。

票据只走 socket，不进 argv（`ps` 可见）。

## 未做

- 独立 `crossdesk-viewer` 构建目标（V1–V4 瘦身，目前仍是同一二进制的运行模式）；
- socket 对端校验（`SO_PEERCRED`），同用户进程可复用票据；
- `max_kbps → quality` 的精确映射与多会话切换。
