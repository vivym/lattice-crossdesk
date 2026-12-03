# CrossDesk host 单元（M1 托管配置与设备 ID 输出）

本目录是 CrossDesk fork 侧的部署资产，供被控端 `lattice-agent`（主仓 `agent/`）
配套使用；主仓 `deploy/host-units/` 里的同名文件是 POC 版本，合并时以本文件替换。

```
lattice-agent         enroll / bootstrap（写 /run/lattice/agent.env）/ 心跳
   │  EnvironmentFile=-/run/lattice/agent.env
   ├── crossdesk-xorg   :99 Xorg
   ├── crossdesk-desktop
   └── crossdesk-host   读 env + 可选 INI，启动后写 /run/crossdesk/device-id
```

## 配置来源（env > INI，只在内存生效）

- `crossdesk-host` 以 `--no-ui` 运行时进入**托管配置模式**：不读也不写本地
  `config.ini`，配置在内存中由「白名单环境变量 > 可选 INI」组装。
  - INI 路径：`--config-file <path>` > `CROSSDESK_CONFIG_FILE` > `$HOME/.cache/CrossDesk/config.ini`；
  - INI 是可选的：缺失时只用环境变量与内置默认值。
- 白名单环境变量（`CROSSDESK_<KEY>` 形式，或与 `lattice-agent` bootstrap 输出一致的
  裸 `KEY` 形式；前者优先）：

| agent.env 键 | 环境变量 | INI 键 | 取值 |
|---|---|---|---|
| `auto_virtual_display` | `CROSSDESK_AUTO_VIRTUAL_DISPLAY` | `auto_virtual_display` | `true`/`false` |
| `lock_on_disconnect` | `CROSSDESK_LOCK_ON_DISCONNECT` | `lock_on_disconnect` | `true`/`false` |
| `enable_turn` | `CROSSDESK_ENABLE_TURN` | `enable_turn` | `true`/`false` |
| `video_encode_format` | `CROSSDESK_VIDEO_ENCODE_FORMAT` | `video_encode_format` | `0`(H.264/H.265)/`1`(AV1)，也接受 `h264`/`h265`/`av1` |
| `turn_mode` | `CROSSDESK_TURN_MODE` | `turn_mode` | `0`..`3`（off/auto/udp/tcp），也接受名字 |
| `enable_self_hosted` | `CROSSDESK_SELF_HOSTED` | `enable_self_hosted` | `true`/`false` |
| `signal_server_host` | `CROSSDESK_SIGNAL_SERVER_HOST` | `signal_server_host` | 主机名 |
| `signal_server_port` | `CROSSDESK_SIGNAL_SERVER_PORT` | `signal_server_port` | `1`..`65535` |
| `reset_device_cache_on_auth_failure` | `CROSSDESK_RESET_DEVICE_CACHE_ON_AUTH_FAILURE` | `reset_device_cache_on_auth_failure` | `true`/`false`（默认 `true`） |

  `enable_turn` 与 `turn_mode` 互相补全（`turn_mode` 优先），保证旧的布尔开关和新的
  模式枚举不会打架。非法值只记日志并忽略，不影响启动。
- 配置文件只在内存生效：`ConfigCenter` 以只读模式构造，`Save()`/`CommitIni()` 是
  空操作；headless 控制台改设置也只改内存（重启回到 env/INI 值）。

## 设备 ID 输出

信令登录成功后（`PeerEventHandler::OnSignalStatus` 收到
`MiniRtcSignalStatus::MiniRtcSignalConnected`，此时 `client_id_` 已是信令分配的
transmission id），host 调用 `viewer::PublishDeviceId()`：

- 路径 `/run/crossdesk/device-id`，可用 `CROSSDESK_DEVICE_ID_FILE` 覆盖；
- 目录 0755、文件 0644，内容为纯 ID + `\n`（去掉 `C-` 前缀）；
- 同目录临时文件 + `rename()` 原子替换，ID 变化时覆盖，同 ID 重复发布不写盘；
- 只在 `--no-ui` 托管主机（或显式设置 `CROSSDESK_DEVICE_ID_FILE`）时启用，普通客户端
  不会在被控机之外写运行时文件。

`lattice-agent` 侧对应 `--desk-device-file /run/crossdesk/device-id`
（`DESK_DEVICE_FILE`）。M1 假设：agent 启动时读取该文件上报一次；若 host 在 agent
之后才写出 ID，需要 agent 侧「文件变化重报」或部署在 host 就绪后重启 agent，见主仓
`deploy/host-units/README.md` 的后续项。

## 服务端设备库重建后的缓存失效（M2 遗留 4）

现场 e2e（`docs/field-e2e.md` §8.2）：自建信令服务的设备库是持久的，重建/换库/灾备
后，客户端 `secure_cache_v*.enc` 里的旧设备 ID 会被 `LoginWithKey` 直接拒绝
（`error_code=AUTHENTICATION_FAILED`），host 一直登录失败、无法重新注册。

现在的自动恢复路径（默认开启，`CROSSDESK_RESET_DEVICE_CACHE_ON_AUTH_FAILURE=false`
可关闭）：

1. 信令登录收到服务端终态 `AUTHENTICATION_FAILED`（且发送的是缓存身份），或服务端
   要求密码而本地缓存身份没有密码（同一终态，无法继续认证）→ `DeviceLogin` 置
   `IdentityRejected`，`MiniRtcSignalFailed` 回调只记录事件；UI tick 判定开关、
   是否自建信令服务（公有云设备库持久，不自动重置）；
2. 备份并清除凭据缓存：`secure_cache_v3.enc` / `secure_cache_v2.enc` /
   `secure_cache.enc` 逐个改名为 `<name>.invalid-<UTC>`（权限 `0600`，重名追加
   `-1`/`-2`）；写回一份不含设备身份的缓存，保留本地缩略图加密 key/iv 和另一个
   服务器（公有云/自建）的身份，避免顺带丢历史预览或另一侧的设备 ID；
3. 以空设备 ID 重连注册一次（服务端分配新 device id），成功后
   `PersistSelfHostedIdentity` 写回新身份，`OnSignalStatus::Connected` 调
   `PublishDeviceId` 把新 ID 原子写到 `/run/crossdesk/device-id`；
4. **同一失败 episode 只重试一次**：重连仍失败则停止自动恢复，日志给出
   `ERROR` 与手动重置提示，界面/状态保留“注册新设备 ID”入口（等价旧的手动流程）。

日志关键字（不含密钥，只打印 ID 部分）：`rejected the cached device identity`、
`Backed up rejected device credential cache`、`Re-registering the device`、
`Registered a new device identity`、`giving up on the automatic retry`。

## 已知限制

- agent.env 只承载 5 个 UX 白名单键；信令服务地址（`enable_self_hosted`、
  `signal_server_host`、`signal_server_port`）目前需由镜像内 INI 或单元
  `Environment=` 提供（本目录的单元里给了注释示例）。若要全 env 化，需要控制面
  把这些值加进 `HostBootstrap.values` 并由 agent 原样写入 agent.env（host 已支持
  裸键）。
- `RuntimeDirectory=crossdesk` 在 host 停止时清理 `/run/crossdesk`，设备 ID 文件随之
  消失；agent 若采用轮询/监听需容忍文件缺失。
