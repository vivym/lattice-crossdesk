// crossdesk-viewer: 统计计算的纯函数（无 Slint/MiniRTC/nlohmann 依赖）
//
// viewer 的 `stats` 命令与周期性 `viewer-stats: {...}` 日志都基于这些换算；
// 独立单测见 apps/desktop/tests/viewer_stats_test.cpp（窗口边界、取整、饱和）。
#ifndef CROSSDESK_VIEWER_STATS_MATH_H_
#define CROSSDESK_VIEWER_STATS_MATH_H_

#include <chrono>
#include <cmath>
#include <cstdint>
#include <limits>

namespace crossdesk::viewer {

// 一个统计窗口内的帧数 -> 取整的 fps。
//
// 边界语义（单测固定）：
//   - 帧数为 0 或窗口 <= 0（首个 1s 窗口之前、时钟回拨/重置）返回 0，
//     快照永远不会除零；
//   - 按四舍五入（std::lround）取整，0.5 向上；
//   - 异常大的速率饱和到 INT_MAX，而不是溢出成负数；
//   - 窗口可以短于 1s（例如 3s 停顿后的重启窗口），调用方自己决定何时采样。
inline int FpsFromFrames(uint64_t frames, std::chrono::nanoseconds elapsed) {
  if (frames == 0 || elapsed.count() <= 0) return 0;
  const long double fps = static_cast<long double>(frames) * 1.0e9L /
                          static_cast<long double>(elapsed.count());
  if (fps >= static_cast<long double>(std::numeric_limits<int>::max()))
    return std::numeric_limits<int>::max();
  return static_cast<int>(std::lround(fps));
}

// 传输层报告的 bits/s -> 取整的 kbit/s（1 kbit = 1000 bit，不按 1024）。
//
// 边界语义（单测固定）：
//   - 0..499 bit/s 取整为 0，500 向上进 1；
//   - 超过 INT_MAX*1000 的输入饱和到 INT_MAX；
//   - MiniRTC 报告的 bitrate 是“最近一个上报区间的平均速率”，单位 bit/s。
inline int KbpsFromBitsPerSecond(uint64_t bits_per_second) {
  constexpr uint64_t kMaxInt = static_cast<uint64_t>(std::numeric_limits<int>::max());
  if (bits_per_second >= kMaxInt * 1000ull) return std::numeric_limits<int>::max();
  return static_cast<int>((bits_per_second + 500ull) / 1000ull);
}

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_STATS_MATH_H_
