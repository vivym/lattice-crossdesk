// crossdesk-viewer: `stats` 命令与 `viewer-stats:` 日志的 JSON 形态
//
// 纯序列化层：不碰 Slint/MiniRTC/线程，只把 ViewerStats 映射成线上字段，
// 固定 null/0 语义，供旧壳、Tauri 壳与 soak/验收脚本共同解析。
// 字段契约见 viewer/README.md（“stats 命令”一节）。
#ifndef CROSSDESK_VIEWER_VIEWER_STATS_H_
#define CROSSDESK_VIEWER_VIEWER_STATS_H_

#include <nlohmann/json.hpp>

#include "session_controller.h"

namespace crossdesk::viewer {

// `stats` 响应里 viewer 负责的字段（id/ok 由 ControlServer 补齐）。
// 所有键始终存在：数值不可用时为 null（尺寸类为 0），调用方不必猜缺键。
nlohmann::json ViewerStatsPayload(const ViewerStats& stats);

// 周期性 `viewer-stats: {...}` INFO 日志的载荷：与响应同名字段 + "peer"。
// 日志是单行 JSON，方便 soak/验收 grep 后直接解析。
nlohmann::json ViewerStatsLogPayload(const ViewerStats& stats,
                                     const std::string& peer_id);

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_VIEWER_STATS_H_
