// crossdesk-viewer: 把 RemoteSession 的计数器读成 ViewerStatsObservation
//
// 适配层（需要 MiniRTC 类型），逻辑越薄越好：只做读取/单位保持/枚举到字符串，
// 所有 null/取整/降级规则都在 viewer_stats_provider.cpp 的 BuildViewerStats()
// （纯函数，有单测）。线程约束：只能在 UI 线程调用（读 RemoteSession 的
// UI-thread 字段 fps_ / confirmed_frame_rate_ / received_video_stats_）。
#ifndef CROSSDESK_VIEWER_STATS_SESSION_H_
#define CROSSDESK_VIEWER_STATS_SESSION_H_

#include <chrono>

#include "runtime/viewer_stats_provider.h"

namespace crossdesk::gui_detail {

struct RemoteSession;

// 读取当前会话的统计输入；`now` 用于报告新鲜度/uptime 计算（便于测试注入）。
ViewerStatsObservation ObserveViewerStats(
    const RemoteSession& session,
    std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());

}  // namespace crossdesk::gui_detail

#endif  // CROSSDESK_VIEWER_STATS_SESSION_H_
