#include "runtime/viewer_stats_provider.h"

#include <algorithm>
#include <cmath>
#include <limits>

#include "viewer/stats_math.h"

namespace crossdesk::gui_detail {

namespace {

int ClampToInt(double value) {
  if (!std::isfinite(value)) return 0;
  if (value <= 0) return 0;
  if (value >= static_cast<double>(std::numeric_limits<int>::max()))
    return std::numeric_limits<int>::max();
  return static_cast<int>(std::lround(value));
}

std::optional<double> ValidRttMs(const std::optional<double>& rtt_ms) {
  if (!rtt_ms || !std::isfinite(*rtt_ms) || *rtt_ms < 0.0) return std::nullopt;
  if (*rtt_ms > 600000.0) return std::nullopt;  // 10 min：明显是坏样本
  return rtt_ms;
}

}  // namespace

viewer::ViewerStats BuildViewerStats(
    const ViewerStatsObservation& observation) {
  viewer::ViewerStats stats;
  stats.connected = observation.connected;
  stats.connection = observation.connection;
  stats.traversal = observation.traversal;
  stats.width = std::max(0, observation.width);
  stats.height = std::max(0, observation.height);
  stats.target_fps = observation.target_fps;
  stats.render_fps = std::max(0, observation.render_fps);
  stats.fps = observation.decoded_fps.value_or(0);
  stats.uptime_ms = observation.connected ? observation.uptime_ms : std::nullopt;

  // 传输层统计只在“已连接 + 有新鲜报告”时可信。断线/尚无报告时相关字段
  // 保持 null（旧字段 kbps/rtt_ms 为 0），而不是把旧值当实时值报出去。
  if (!observation.connected || !observation.has_transport_report)
    return stats;

  stats.kbps = viewer::KbpsFromBitsPerSecond(observation.total_in_bps);
  stats.video_kbps = viewer::KbpsFromBitsPerSecond(observation.video_in_bps);
  stats.audio_kbps = viewer::KbpsFromBitsPerSecond(observation.audio_in_bps);
  stats.data_kbps = viewer::KbpsFromBitsPerSecond(observation.data_in_bps);
  stats.outbound_kbps =
      viewer::KbpsFromBitsPerSecond(observation.total_out_bps);

  const auto rtt_raw = ValidRttMs(observation.rtt_raw_ms);
  stats.rtt_raw_ms = rtt_raw;
  stats.rtt_ms = rtt_raw ? ClampToInt(*rtt_raw) : 0;
  stats.rtt_smoothed_ms = ValidRttMs(observation.rtt_smoothed_ms);

  if (observation.video_loss_fraction &&
      std::isfinite(*observation.video_loss_fraction) &&
      *observation.video_loss_fraction >= 0.0 &&
      (observation.video_rtp_packets.value_or(0) > 0)) {
    // MiniRTC 的 loss_rate 是 [0,1] 的比例，不是百分比；这里换算成百分比。
    stats.video_loss_pct =
        std::min(100.0, *observation.video_loss_fraction * 100.0);
  }

  if (observation.video_rtp_packets)
    stats.video_rtp_packets = *observation.video_rtp_packets;
  if (observation.audio_rtp_packets)
    stats.audio_rtp_packets = *observation.audio_rtp_packets;

  stats.srtp = observation.srtp;
  stats.stats_age_ms = observation.stats_age_ms;
  // 直连才把 ICE 端点当作可用证据；中继路径 MiniRTC 留空。
  if (stats.traversal == "p2p") {
    stats.local_endpoint = observation.local_endpoint;
    stats.remote_endpoint = observation.remote_endpoint;
  }
  return stats;
}

}  // namespace crossdesk::gui_detail
