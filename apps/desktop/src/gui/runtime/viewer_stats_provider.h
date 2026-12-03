// crossdesk-viewer: GUI 运行时的 viewer 统计采集
//
// 两层拆分，便于单测且不把 MiniRTC/Slint 拖进测试：
//   1. ViewerStatsObservation —— 一次观测的原始输入（本文件，纯数据）；
//   2. BuildViewerStats()      —— 原始输入 -> `stats` 快照（本文件，纯函数，
//      负责 null/0 语义、取整、陈旧报告的降级）；
//   3. ObserveViewerStats()    —— 从 RemoteSession 读计数器的适配层
//      （runtime/viewer_stats_session.h，需要 MiniRTC 类型）。
#ifndef CROSSDESK_VIEWER_STATS_PROVIDER_H_
#define CROSSDESK_VIEWER_STATS_PROVIDER_H_

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>

#include "viewer/session_controller.h"

namespace crossdesk::gui_detail {

// UI 线程对当前会话统计状态的一次快照。时间由调用方传入，便于确定性单测。
struct ViewerStatsObservation {
  bool connected = false;
  // 解码帧率（ReceivedVideoStats，收到媒体的速率）；nullopt = 尚未测满一个窗口。
  std::optional<int> decoded_fps;
  // 呈现帧率（RemoteSession::fps_，流窗口实际呈现的帧）。
  int render_fps = 0;
  // 协商/已确认的目标帧率；nullopt = 未知。
  std::optional<int> target_fps;
  int width = 0;
  int height = 0;
  // 传输层统计：has_transport_report 为 false（或报告已过期）时所有速率/RTT
  // 字段都不可信，BuildViewerStats 会输出 null。
  bool has_transport_report = false;
  std::optional<int64_t> stats_age_ms;
  std::optional<double> rtt_raw_ms;       // 传输层原始 RTT，>= 0 才有效
  std::optional<double> rtt_smoothed_ms;  // 展示用平滑 RTT
  uint32_t total_in_bps = 0;
  uint32_t video_in_bps = 0;
  uint32_t audio_in_bps = 0;
  uint32_t data_in_bps = 0;
  uint32_t total_out_bps = 0;
  std::optional<double> video_loss_fraction;  // [0, 1]
  std::optional<uint32_t> video_rtp_packets;
  std::optional<uint32_t> audio_rtp_packets;
  // 传输层确认的 SRTP 状态；没有新鲜报告时 nullopt（不能用本地偏好推断）。
  std::optional<bool> srtp;
  // "p2p" / "relay" / "unknown"
  std::string traversal = "unknown";
  // "connecting" / "connected" / "gathering" / ...（MiniRTC 会话状态）
  std::string connection = "closed";
  std::optional<int64_t> uptime_ms;
  std::string local_endpoint;
  std::string remote_endpoint;
};

// 把一次观测映射成 `stats` 快照：
//   - fps = 解码帧率（真实媒体帧率，不依赖窗口是否可见）；
//   - render_fps = 呈现帧率（渲染帧计数/时间）；
//   - kbps/rtt_ms 等旧字段 0 表示不可用；新增字段用 null 表示不可用；
//   - 只在 connected 且有新鲜传输报告时输出速率/RTT/SRTP/端点。
viewer::ViewerStats BuildViewerStats(const ViewerStatsObservation& observation);

}  // namespace crossdesk::gui_detail

#endif  // CROSSDESK_VIEWER_STATS_PROVIDER_H_
