// crossdesk-viewer: 控制面接口
// 由 Tauri 主应用通过 Unix socket 驱动；实现方负责把调用切到 UI 线程。
#ifndef CROSSDESK_VIEWER_SESSION_CONTROLLER_H_
#define CROSSDESK_VIEWER_SESSION_CONTROLLER_H_

#include <cstdint>
#include <functional>
#include <optional>
#include <string>

#include <nlohmann/json.hpp>

#include "pop_key.h"

namespace crossdesk::viewer {

struct ConnectRequest {
  std::string service;   // 目标设备 ID（= join 的 transmission_id；bridge 模式为
                         // rendezvous id，契约 bridge-ticket.md §3.2）
  // 控制服务签发的 JWT 票据（contracts/ticket.md §2、bridge-ticket.md §3）。
  // 只经 socket 传给 viewer：不进 argv、不再塞进 join 的 password。viewer 用
  // 会话密钥对 canonical 原文签名（按 aud 选 v1/v2），join 时以
  // ticket/cnf_sig/cnf_ts 独立字段呈递。
  std::string ticket;
  int display = 0;
  int fps = 0;           // 0 = 不指定
  std::string codec;     // h264 / h265 / av1，空 = 默认
  // 控制面 bridge-ticket 响应的 additive 字段（bridge-ticket.md §3.2/§12 #8）。
  // 新壳取票后可在 connect 里原样透传；旧壳不传时全空，行为与旧版一致。
  // viewer 只做与票据 claims 的本地一致性校验和诊断，不据此做信任决策。
  BridgeTicketResponseFields bridge_response;
};

struct TransferPolicy {
  bool clipboard_client_to_host = true;
  bool clipboard_host_to_client = true;
  bool file_transfer_client_to_host = true;
  bool file_transfer_host_to_client = true;
};

// 一次 `stats` 快照。字段/单位/不可用语义见 viewer/README.md 的
// “stats 命令”一节；序列化（含 null 规则）在 viewer/viewer_stats.h。
//
// 前三个字段是 proto 1 就有的旧字段，始终出现在响应的顶层，含义保持稳定：
//   fps    —— 实测解码帧率（收到媒体的速率，不是配置的目标帧率）；
//   kbps   —— 实测接收码率（kbit/s，传输层上报的最近区间平均值）；
//   rtt_ms —— 实测 RTT（毫秒，取整）；0 表示不可用（旧协议没有 null）。
// 其余字段都是新增的可选字段，不可用时为 null（尺寸类为 0）。
struct ViewerStats {
  int fps = 0;
  int kbps = 0;
  int rtt_ms = 0;

  // “stats_version” 协议版本：2 = 本结构（新增字段只做加法，proto 仍为 1）。
  static constexpr int kVersion = 2;

  bool connected = false;
  // 传输层报告 Connected 至今的毫秒数；未连接/未知为 null。
  std::optional<int64_t> uptime_ms;
  // 协商/已确认的目标帧率（encoder 目标或预览上限），未知为 null。
  std::optional<int> target_fps;
  // 实际呈现到流窗口的帧率（渲染帧计数/时间）；窗口不可见或未呈现时为 0，
  // 从未测量为 null。
  std::optional<int> render_fps;
  // 分媒体接收码率（kbit/s）；没有新鲜传输报告时为 null（0 是合法值）。
  std::optional<int> video_kbps;
  std::optional<int> audio_kbps;
  std::optional<int> data_kbps;
  // 总发送码率（kbit/s）；没有新鲜传输报告时为 null。
  std::optional<int> outbound_kbps;
  // 传输层原始 RTT（毫秒，0 是合法值）；rtt_ms 的精确版本，null = 不可用。
  std::optional<double> rtt_raw_ms;
  // 展示用平滑 RTT（毫秒）；null = 没有 3s 内的新鲜样本。
  std::optional<double> rtt_smoothed_ms;
  // 视频接收丢包率，百分比 [0,100]；只有收到视频包且样本有限时为数值。
  std::optional<double> video_loss_pct;
  // 累计 RTP 包数（传输层计数，从会话建立起算）。
  std::optional<uint64_t> video_rtp_packets;
  std::optional<uint64_t> audio_rtp_packets;
  // 最近解码帧尺寸；0 表示还没有帧。
  int width = 0;
  int height = 0;
  // "p2p" / "relay" / "unknown"（MiniRTC 观测到的传输路径）。
  std::string traversal = "unknown";
  // MiniRTC 会话状态：connecting/connected/gathering/disconnected/failed/
  // closed/incorrect_password/no_such_transmission_id/remote_unavailable。
  // 公共 API 没有独立的 ICE candidate-pair 状态，gathering/connected 是
  // 唯一与 ICE 相关的阶段，因此该字段是 ICE 状态的最佳近似。
  std::string connection = "closed";
  // 传输层确认的 SRTP 是否启用；没有新鲜报告时为 null（不能用本地偏好推断）。
  std::optional<bool> srtp;
  // 直连时的本地/远端 ICE 端点（IPv4:port 或 [IPv6]:port）；中继/未知为空串。
  std::string local_endpoint;
  std::string remote_endpoint;
  // 距最近一次传输报告的时间（毫秒）；没有报告为 null。
  std::optional<int64_t> stats_age_ms;
};

// 所有命令方法都可能从控制线程调用；实现方用 slint::invoke_from_event_loop
// 把实际 UI 操作切到主线程，并同步等待结果。
class SessionController {
 public:
  using EventSink = std::function<void(const nlohmann::json&)>;
  virtual ~SessionController() = default;

  // 由 ControlServer::Start 注入；实现方用它推送 state/stats 事件。
  virtual void SetEventSink(EventSink sink) = 0;

  // code 写出可选的机器可读错误码（控制 socket 响应里新增的 `code` 字段，
  // 见 viewer/connect_ready.h）；实现方没有分类时留空，响应就不带该字段，
  // 旧壳（只读 ok/error）行为不变。
  virtual bool Connect(const ConnectRequest& req, std::string* error,
                       std::string* code) = 0;
  virtual bool SetStream(int fps, int max_kbps, std::string* error) = 0;
  virtual bool SetTitle(const std::string& title, std::string* error) = 0;
  virtual bool SetPolicy(const TransferPolicy& policy, std::string* error) = 0;
  virtual bool GetStats(ViewerStats* out, std::string* error) = 0;
  virtual bool Disconnect(std::string* error) = 0;
  virtual void Quit() = 0;
};

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_SESSION_CONTROLLER_H_
