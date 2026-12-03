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

## 已知限制

- agent.env 只承载 5 个 UX 白名单键；信令服务地址（`enable_self_hosted`、
  `signal_server_host`、`signal_server_port`）目前需由镜像内 INI 或单元
  `Environment=` 提供（本目录的单元里给了注释示例）。若要全 env 化，需要控制面
  把这些值加进 `HostBootstrap.values` 并由 agent 原样写入 agent.env（host 已支持
  裸键）。
- `RuntimeDirectory=crossdesk` 在 host 停止时清理 `/run/crossdesk`，设备 ID 文件随之
  消失；agent 若采用轮询/监听需容忍文件缺失。
