#include "viewer_stats.h"

#include <cmath>
#include <optional>

namespace crossdesk::viewer {

namespace {

template <typename T>
nlohmann::json Nullable(const std::optional<T>& value) {
  return value ? nlohmann::json(*value) : nlohmann::json(nullptr);
}

// 固定小数位，避免 float 转 double 后打印出 18.399999618530273 这类噪声。
double RoundTo(double value, int decimals) {
  if (!std::isfinite(value)) return 0.0;
  const double scale = std::pow(10.0, decimals);
  return std::round(value * scale) / scale;
}

}  // namespace

nlohmann::json ViewerStatsPayload(const ViewerStats& stats) {
  nlohmann::json payload = {
      {"stats_version", ViewerStats::kVersion},
      // proto 1 的旧字段，始终在顶层，旧壳无需改动即可读取。
      {"fps", stats.fps},
      {"kbps", stats.kbps},
      {"rtt_ms", stats.rtt_ms},
      // 以下为新增字段（proto 仍为 1，旧壳忽略未知键）。
      {"connected", stats.connected},
      {"uptime_ms", Nullable(stats.uptime_ms)},
      {"target_fps", Nullable(stats.target_fps)},
      {"render_fps", Nullable(stats.render_fps)},
      {"video_kbps", Nullable(stats.video_kbps)},
      {"audio_kbps", Nullable(stats.audio_kbps)},
      {"data_kbps", Nullable(stats.data_kbps)},
      {"outbound_kbps", Nullable(stats.outbound_kbps)},
      {"rtt_raw_ms",
       stats.rtt_raw_ms ? nlohmann::json(RoundTo(*stats.rtt_raw_ms, 1))
                        : nlohmann::json(nullptr)},
      {"rtt_smoothed_ms",
       stats.rtt_smoothed_ms
           ? nlohmann::json(RoundTo(*stats.rtt_smoothed_ms, 1))
           : nlohmann::json(nullptr)},
      {"video_loss_pct",
       stats.video_loss_pct
           ? nlohmann::json(RoundTo(*stats.video_loss_pct, 2))
           : nlohmann::json(nullptr)},
      {"video_rtp_packets", Nullable(stats.video_rtp_packets)},
      {"audio_rtp_packets", Nullable(stats.audio_rtp_packets)},
      {"width", stats.width},
      {"height", stats.height},
      {"traversal", stats.traversal},
      {"connection", stats.connection},
      {"srtp", Nullable(stats.srtp)},
      {"local_endpoint", stats.local_endpoint},
      {"remote_endpoint", stats.remote_endpoint},
      {"stats_age_ms", Nullable(stats.stats_age_ms)},
  };
  return payload;
}

nlohmann::json ViewerStatsLogPayload(const ViewerStats& stats,
                                     const std::string& peer_id) {
  nlohmann::json payload = ViewerStatsPayload(stats);
  payload["peer"] = peer_id;
  return payload;
}

}  // namespace crossdesk::viewer
