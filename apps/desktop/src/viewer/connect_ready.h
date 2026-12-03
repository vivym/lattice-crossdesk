// crossdesk-viewer: connect 前等待 signaling ready 的纯逻辑（无 Slint/MiniRTC 依赖）
//
// 现场 e2e（docs/field-e2e.md §8.1）：全新 viewer 的 signaling 首登（设备
// Ed25519 挑战 + 服务端建库）比控制 socket 慢；壳在 hello 后立刻发 `connect`，
// 此时 MiniRTC 的信令还不可用，`MiniRtcJoinConnection` 返回 -1，连接被吞成
// 壳侧超时。修复方式：connect 在控制线程上等待 `MiniRtcSignalConnected`
// （PeerEventHandler::OnSignalStatus 置位的 signal_connected_），并在同一条
// connect 内对本地提交失败做短退避重试；超时才返回结构化错误 NOT_READY。
//
// 本文件只包含可独立编译、可确定性测试的纯逻辑；真正的 UI 调用与状态读取由
// GuiApplication::StartViewerControl() 的 connect 钩子注入。
#ifndef CROSSDESK_VIEWER_CONNECT_READY_H_
#define CROSSDESK_VIEWER_CONNECT_READY_H_

#include <chrono>
#include <functional>
#include <string>

namespace crossdesk::viewer {

// connect 失败响应里新增的可选 `code` 字段取值（控制 socket proto 仍为 1；
// `code` 是新增字段，旧壳只读 ok/error，未知字段被忽略，因此向后兼容）。
//
// NOT_READY：signaling 在预算内没有就绪，或 join 本地提交失败后重试耗尽。
// 语义是“暂时不可用”，壳可以换一张新票重试，而不是把它当终态。
inline constexpr char kConnectCodeNotReady[] = "NOT_READY";
// TICKET_INVALID：票据无法解析、machine 与请求的 service 不符等终态错误，
// 重试同一张票没有意义（壳应快速失败）。
inline constexpr char kConnectCodeTicketInvalid[] = "TICKET_INVALID";

// 一次 connect 的总预算：等待 signaling ready + join 短退避重试共用。
inline constexpr int kDefaultConnectReadyTimeoutMs = 10000;
// 覆盖总预算的环境变量（毫秒）。
inline constexpr char kConnectReadyTimeoutEnv[] =
    "CROSSDESK_CONNECT_READY_TIMEOUT_MS";
// 同一 connect 内两次 join 尝试之间的短退避。
inline constexpr int kConnectReadyRetryIntervalMs = 200;
// 轮询 signaling 状态的粒度；足够及时，又不会空转控制线程。
inline constexpr int kConnectReadyPollIntervalMs = 25;
// 环境变量上限：壳的 per-attempt 超时默认 20s，再大就会先被壳打断。
inline constexpr int kMaxConnectReadyTimeoutMs = 120000;

struct ConnectReadyPolicy {
  int timeout_ms = kDefaultConnectReadyTimeoutMs;
  int retry_interval_ms = kConnectReadyRetryIntervalMs;
  int poll_interval_ms = kConnectReadyPollIntervalMs;
};

using ConnectReadyClock = std::chrono::steady_clock;

// 解析超时文本（毫秒）。nullptr/空串/非法/负数 -> 默认值；超过上限 -> 上限；
// "0" 合法，表示不等待（只尝试一次，未就绪立即 NOT_READY）。
int ParseConnectReadyTimeoutMs(const char* text);

// 读取 kConnectReadyTimeoutEnv 生成策略；retry/poll 取默认值。
ConnectReadyPolicy LoadConnectReadyPolicy();

// 以 runtime 的当前时间为基准计算截止时间。
ConnectReadyClock::time_point ConnectReadyDeadline(
    const ConnectReadyPolicy& policy,
    ConnectReadyClock::time_point now);

// 可注入的时钟与睡眠：单元测试用假时钟即可确定性覆盖“等待/超时/重试”。
struct ConnectReadyRuntime {
  std::function<ConnectReadyClock::time_point()> now;
  std::function<void(int ms)> sleep_ms;
};

// 真实时钟 + std::this_thread::sleep_for（只睡调用线程，不碰 UI 线程）。
ConnectReadyRuntime DefaultConnectReadyRuntime();

enum class ConnectWaitResult {
  kReady,    // ready() 为真（或 join 成功）
  kTimeout,  // 预算耗尽
  kAborted,  // abort() 为真（viewer 正在退出）
};

// 轮询 ready() 直到为真 / abort() 为真 / deadline 到。只在调用线程睡眠，
// 不持有任何锁，也不切线程。第一次先检查 ready()，因此 timeout_ms=0 等价于
// “立即判断一次”。kTimeout 时 *out 不写。
ConnectWaitResult WaitForConnectReady(
    const std::function<bool()>& ready,
    const std::function<bool()>& abort,
    const ConnectReadyPolicy& policy,
    ConnectReadyClock::time_point deadline,
    const ConnectReadyRuntime& runtime);

// 一条 connect 命令内部的等待 + join 短退避重试流水线：
//   ① 等到 ready()（signaling 登录完成）；
//   ② 调 join(&error)，由调用方把单次 join 提交切到 UI 线程执行；
//   ③ join 返回 false 且总预算未用完时，睡眠 retry_interval_ms 后回到 ①。
//
// join 的 false 对应 MiniRTC 本地提交失败（-1：信令不可用，join 请求根本没有
// 发出），所以用同一张票重试是安全的；一旦提交成功（0）就立刻返回 kReady，
// 后续由壳的状态机接管，不再重试（避免同一 jti 重复提交）。
//
// join_error 收到最后一次 join 的错误（未 join 过则为空）；join_attempts 收到
// 实际 join 尝试次数（供日志/测试使用，可为 nullptr）。
ConnectWaitResult RunConnectWithRetry(
    const std::function<bool()>& ready,
    const std::function<bool(std::string*)>& join,
    const std::function<bool()>& abort,
    const ConnectReadyPolicy& policy,
    const ConnectReadyRuntime& runtime, std::string* join_error,
    int* join_attempts = nullptr);

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_CONNECT_READY_H_
