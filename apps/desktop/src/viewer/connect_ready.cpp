#include "connect_ready.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <thread>

namespace crossdesk::viewer {
namespace {

int CleanPollIntervalMs(const ConnectReadyPolicy& policy) {
  return policy.poll_interval_ms > 0 ? policy.poll_interval_ms : 1;
}

int CleanRetryIntervalMs(const ConnectReadyPolicy& policy) {
  return policy.retry_interval_ms > 0 ? policy.retry_interval_ms : 1;
}

ConnectReadyClock::time_point NowOrReal(
    const ConnectReadyRuntime& runtime) {
  if (runtime.now) return runtime.now();
  return ConnectReadyClock::now();
}

void SleepOrReal(const ConnectReadyRuntime& runtime, int ms) {
  if (ms <= 0) return;
  if (runtime.sleep_ms) {
    runtime.sleep_ms(ms);
    return;
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

}  // namespace

int ParseConnectReadyTimeoutMs(const char* text) {
  if (text == nullptr || text[0] == '\0') {
    return kDefaultConnectReadyTimeoutMs;
  }
  errno = 0;
  char* end = nullptr;
  const long parsed = std::strtol(text, &end, 10);
  if (end == text || errno == ERANGE) {
    return kDefaultConnectReadyTimeoutMs;
  }
  // 允许尾随空白（systemd/env 文件可能带换行），其余字符视为非法输入。
  while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') ++end;
  if (*end != '\0') return kDefaultConnectReadyTimeoutMs;
  if (parsed < 0) return kDefaultConnectReadyTimeoutMs;  // 负值非法，用默认
  if (parsed > kMaxConnectReadyTimeoutMs) return kMaxConnectReadyTimeoutMs;
  return static_cast<int>(parsed);
}

ConnectReadyPolicy LoadConnectReadyPolicy() {
  ConnectReadyPolicy policy;
  policy.timeout_ms = ParseConnectReadyTimeoutMs(std::getenv(kConnectReadyTimeoutEnv));
  policy.retry_interval_ms = kConnectReadyRetryIntervalMs;
  policy.poll_interval_ms = kConnectReadyPollIntervalMs;
  return policy;
}

ConnectReadyClock::time_point ConnectReadyDeadline(
    const ConnectReadyPolicy& policy, ConnectReadyClock::time_point now) {
  const int timeout_ms = std::max(0, policy.timeout_ms);
  return now + std::chrono::milliseconds(timeout_ms);
}

ConnectReadyRuntime DefaultConnectReadyRuntime() {
  ConnectReadyRuntime runtime;
  runtime.now = []() { return ConnectReadyClock::now(); };
  runtime.sleep_ms = [](int ms) {
    if (ms <= 0) return;
    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
  };
  return runtime;
}

ConnectWaitResult WaitForConnectReady(
    const std::function<bool()>& ready, const std::function<bool()>& abort,
    const ConnectReadyPolicy& policy, ConnectReadyClock::time_point deadline,
    const ConnectReadyRuntime& runtime) {
  const int poll_ms = CleanPollIntervalMs(policy);
  for (;;) {
    // ready 优先：timeout_ms=0 时这就是唯一一次判断，不留竞态窗口。
    if (ready && ready()) return ConnectWaitResult::kReady;
    if (abort && abort()) return ConnectWaitResult::kAborted;
    const auto current = NowOrReal(runtime);
    if (current >= deadline) return ConnectWaitResult::kTimeout;
    // 睡到下次轮询；剩余不足 1ms 时睡 1ms，避免 busy loop。
    long long remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 deadline - current)
                                 .count();
    if (remaining_ms < 1) remaining_ms = 1;
    SleepOrReal(runtime,
                static_cast<int>(std::min<long long>(poll_ms, remaining_ms)));
  }
}

ConnectWaitResult RunConnectWithRetry(
    const std::function<bool()>& ready,
    const std::function<bool(std::string*)>& join,
    const std::function<bool()>& abort, const ConnectReadyPolicy& policy,
    const ConnectReadyRuntime& runtime, std::string* join_error,
    int* join_attempts) {
  const auto deadline =
      ConnectReadyDeadline(policy, NowOrReal(runtime));
  const int retry_ms = CleanRetryIntervalMs(policy);
  std::string last_error;
  int attempts = 0;
  for (;;) {
    if (abort && abort()) {
      if (join_attempts) *join_attempts = attempts;
      if (join_error) *join_error = last_error;
      return ConnectWaitResult::kAborted;
    }
    const ConnectWaitResult waited =
        WaitForConnectReady(ready, abort, policy, deadline, runtime);
    if (waited == ConnectWaitResult::kAborted) {
      if (join_attempts) *join_attempts = attempts;
      if (join_error) *join_error = last_error;
      return ConnectWaitResult::kAborted;
    }
    if (waited == ConnectWaitResult::kTimeout) {
      // 没等到 signaling：join 一次都没提交过，last_error 通常为空。
      if (join_attempts) *join_attempts = attempts;
      if (join_error) *join_error = last_error;
      return ConnectWaitResult::kTimeout;
    }
    std::string error;
    ++attempts;
    const bool joined = join && join(&error);
    if (joined) {
      if (join_attempts) *join_attempts = attempts;
      return ConnectWaitResult::kReady;
    }
    last_error = std::move(error);
    // 提交失败只花了一次本地调用；预算还有就短退避后再来一轮。
    if (NowOrReal(runtime) >= deadline) {
      if (join_attempts) *join_attempts = attempts;
      if (join_error) *join_error = last_error;
      return ConnectWaitResult::kTimeout;
    }
    SleepOrReal(runtime, retry_ms);
  }
}

}  // namespace crossdesk::viewer
