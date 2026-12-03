#include "runtime/viewer_stats_session.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <optional>

#include "minirtc.h"
#include "runtime/remote_session.h"

namespace crossdesk::gui_detail {

namespace {

int64_t SteadyMs(std::chrono::steady_clock::time_point time) {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             time.time_since_epoch())
      .count();
}

std::string TraversalName(MiniRtcTraversalMode mode) {
  switch (mode) {
    case MiniRtcTraversalP2P:
      return "p2p";
    case MiniRtcTraversalRelay:
      return "relay";
    default:
      return "unknown";
  }
}

// MiniRTC 没有独立的 ICE candidate-pair 状态；gathering/connected 是公共 API
// 唯一与 ICE 相关的阶段，因此 connection 字段就是 ICE 状态的最佳近似。
std::string ConnectionName(MiniRtcConnectionStatus status) {
  switch (status) {
    case MiniRtcConnectionConnecting:
      return "connecting";
    case MiniRtcConnectionConnected:
      return "connected";
    case MiniRtcConnectionGathering:
      return "gathering";
    case MiniRtcConnectionDisconnected:
      return "disconnected";
    case MiniRtcConnectionFailed:
      return "failed";
    case MiniRtcConnectionIncorrectPassword:
      return "incorrect_password";
    case MiniRtcConnectionNoSuchTransmissionId:
      return "no_such_transmission_id";
    case MiniRtcConnectionRemoteUnavailable:
      return "remote_unavailable";
    case MiniRtcConnectionClosed:
    default:
      return "closed";
  }
}

std::string FixedString(const char* data, size_t capacity) {
  size_t length = 0;
  while (length < capacity && data[length] != '\0') ++length;
  return std::string(data, length);
}

}  // namespace

ViewerStatsObservation ObserveViewerStats(
    const RemoteSession& session,
    std::chrono::steady_clock::time_point now) {
  ViewerStatsObservation observation;
  observation.connected =
      session.connection_status_.load() ==
      MiniRtcConnectionStatus::MiniRtcConnectionConnected;
  observation.connection = ConnectionName(session.connection_status_.load());
  // LAN 传输没有 MiniRTC 传输报告；直连路径由传输类型本身确定。
  observation.traversal =
      session.lan_session_ ? "p2p"
                           : TraversalName(session.traversal_mode_.load());

  observation.render_fps = session.fps_;
  observation.target_fps = session.confirmed_frame_rate_.Get();
  // 解码帧率在解码投递处测量，覆盖 wall-only/后台会话，不依赖窗口是否可见。
  const auto decoded = session.received_video_stats_.Get(now);
  observation.decoded_fps = decoded.fps;
  observation.width = decoded.width;
  observation.height = decoded.height;

  const NetTrafficStatsCache& cache = session.net_traffic_stats_;
  observation.has_transport_report = cache.HasRecentReport(now);
  observation.stats_age_ms = cache.ReportAgeMs(now);
  observation.rtt_smoothed_ms = cache.SmoothedRttMs(now);

  const MiniRtcNetTrafficStats stats = cache.Load();
  // MiniRTC 用 -1 表示“没有有效样本”；0 是合法 RTT。
  if (std::isfinite(stats.rtt_ms) && stats.rtt_ms >= 0.0)
    observation.rtt_raw_ms = stats.rtt_ms;
  observation.total_in_bps = stats.total_inbound_stats.bitrate;
  observation.video_in_bps = stats.video_inbound_stats.bitrate;
  observation.audio_in_bps = stats.audio_inbound_stats.bitrate;
  observation.data_in_bps = stats.data_inbound_stats.bitrate;
  observation.total_out_bps = stats.total_outbound_stats.bitrate;
  if (observation.has_transport_report) {
    observation.video_rtp_packets = stats.video_inbound_stats.rtp_packet_count;
    observation.audio_rtp_packets = stats.audio_inbound_stats.rtp_packet_count;
    if (stats.video_inbound_stats.rtp_packet_count > 0 &&
        std::isfinite(stats.video_inbound_stats.loss_rate)) {
      observation.video_loss_fraction =
          static_cast<double>(stats.video_inbound_stats.loss_rate);
    }
    observation.srtp = stats.srtp_active;
  }
  observation.local_endpoint =
      FixedString(stats.local_endpoint, sizeof(stats.local_endpoint));
  observation.remote_endpoint =
      FixedString(stats.remote_endpoint, sizeof(stats.remote_endpoint));

  if (observation.connected) {
    const int64_t connected_at_ms = session.connected_at_ms_.load();
    if (connected_at_ms > 0)
      observation.uptime_ms =
          std::max<int64_t>(0, SteadyMs(now) - connected_at_ms);
  }
  return observation;
}

}  // namespace crossdesk::gui_detail
