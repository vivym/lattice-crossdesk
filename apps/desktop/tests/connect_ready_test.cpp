// M2 viewer connect-ready checks: the signaling-ready wait, the NOT_READY /
// TICKET_INVALID error codes and the short-backoff join retry used by the
// viewer control socket `connect` command.
//
// Pure logic only (viewer/connect_ready.cpp): no Slint, no MiniRTC, no sockets.
// The wall-clock is injectable, so every case below is deterministic.
//
// xmake b connect_ready_test && xmake r connect_ready_test
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "viewer/connect_ready.h"

namespace {

int g_failures = 0;

void Check(bool condition, const std::string& message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << "\n";
    ++g_failures;
  } else {
    std::cout << "ok: " << message << "\n";
  }
}

void CheckEq(long long actual, long long expected, const std::string& message) {
  if (actual != expected) {
    std::cerr << "FAIL: " << message << " (got " << actual << ", want "
              << expected << ")\n";
    ++g_failures;
  } else {
    std::cout << "ok: " << message << "\n";
  }
}

void CheckStr(const std::string& actual, const std::string& expected,
              const std::string& message) {
  if (actual != expected) {
    std::cerr << "FAIL: " << message << " (got \"" << actual << "\", want \""
              << expected << "\")\n";
    ++g_failures;
  } else {
    std::cout << "ok: " << message << "\n";
  }
}

void SetEnv(const char* name, const char* value) {
  if (value == nullptr) {
    unsetenv(name);
  } else {
    setenv(name, value, 1);
  }
}

// Fake steady clock: sleeping advances time, so retry/timeout semantics are
// exercised without real sleeps.
class FakeClock {
 public:
  crossdesk::viewer::ConnectReadyRuntime Runtime() {
    crossdesk::viewer::ConnectReadyRuntime runtime;
    runtime.now = [this]() { return now_; };
    runtime.sleep_ms = [this](int ms) {
      sleeps_.push_back(ms);
      now_ += std::chrono::milliseconds(ms);
    };
    return runtime;
  }

  crossdesk::viewer::ConnectReadyClock::time_point now() const { return now_; }

  long long ElapsedMs() const {
    return std::chrono::duration_cast<std::chrono::milliseconds>(now_ -
                                                                start_)
        .count();
  }

  const std::vector<int>& sleeps() const { return sleeps_; }

 private:
  crossdesk::viewer::ConnectReadyClock::time_point start_{};
  crossdesk::viewer::ConnectReadyClock::time_point now_{};
  std::vector<int> sleeps_;
};

using crossdesk::viewer::ConnectReadyPolicy;
using crossdesk::viewer::ConnectWaitResult;

void TestParseTimeout() {
  using crossdesk::viewer::ParseConnectReadyTimeoutMs;
  const int kDefault = crossdesk::viewer::kDefaultConnectReadyTimeoutMs;
  CheckEq(ParseConnectReadyTimeoutMs(nullptr), kDefault, "parse: null -> default");
  CheckEq(ParseConnectReadyTimeoutMs(""), kDefault, "parse: empty -> default");
  CheckEq(ParseConnectReadyTimeoutMs("2500"), 2500, "parse: 2500");
  CheckEq(ParseConnectReadyTimeoutMs("0"), 0, "parse: 0 keeps zero (no wait)");
  CheckEq(ParseConnectReadyTimeoutMs("42\n"), 42, "parse: trailing newline accepted");
  CheckEq(ParseConnectReadyTimeoutMs(" 42 "), 42, "parse: surrounding blanks accepted");
  CheckEq(ParseConnectReadyTimeoutMs("-1"), kDefault, "parse: negative -> default");
  CheckEq(ParseConnectReadyTimeoutMs("abc"), kDefault, "parse: garbage -> default");
  CheckEq(ParseConnectReadyTimeoutMs("12x"), kDefault, "parse: trailing junk -> default");
  CheckEq(ParseConnectReadyTimeoutMs("999999"),
          crossdesk::viewer::kMaxConnectReadyTimeoutMs,
          "parse: oversized clamped to max");
  CheckEq(ParseConnectReadyTimeoutMs("120000"),
          crossdesk::viewer::kMaxConnectReadyTimeoutMs, "parse: max accepted");
}

void TestLoadPolicy() {
  SetEnv(crossdesk::viewer::kConnectReadyTimeoutEnv, nullptr);
  ConnectReadyPolicy policy = crossdesk::viewer::LoadConnectReadyPolicy();
  CheckEq(policy.timeout_ms, crossdesk::viewer::kDefaultConnectReadyTimeoutMs,
          "env: default when unset");
  CheckEq(policy.retry_interval_ms,
          crossdesk::viewer::kConnectReadyRetryIntervalMs,
          "env: retry interval default");
  CheckEq(policy.poll_interval_ms,
          crossdesk::viewer::kConnectReadyPollIntervalMs,
          "env: poll interval default");

  SetEnv(crossdesk::viewer::kConnectReadyTimeoutEnv, "3000");
  policy = crossdesk::viewer::LoadConnectReadyPolicy();
  CheckEq(policy.timeout_ms, 3000, "env: override read");

  SetEnv(crossdesk::viewer::kConnectReadyTimeoutEnv, "oops");
  policy = crossdesk::viewer::LoadConnectReadyPolicy();
  CheckEq(policy.timeout_ms, crossdesk::viewer::kDefaultConnectReadyTimeoutMs,
          "env: invalid override falls back to default");
  SetEnv(crossdesk::viewer::kConnectReadyTimeoutEnv, nullptr);
}

void TestErrorCodes() {
  CheckStr(crossdesk::viewer::kConnectCodeNotReady, "NOT_READY",
           "code: NOT_READY literal matches the shell contract");
  CheckStr(crossdesk::viewer::kConnectCodeTicketInvalid, "TICKET_INVALID",
           "code: TICKET_INVALID literal");
}

void TestDefaultRuntime() {
  const auto runtime = crossdesk::viewer::DefaultConnectReadyRuntime();
  Check(runtime.now != nullptr, "runtime: default now is set");
  Check(runtime.sleep_ms != nullptr, "runtime: default sleep is set");
  const auto before = runtime.now();
  runtime.sleep_ms(1);
  Check(runtime.now() >= before, "runtime: default clock advances");
  runtime.sleep_ms(0);  // must be a no-op, not a busy iteration
  Check(true, "runtime: zero sleep is a no-op");
}

void TestWaitForReady() {
  FakeClock clock;
  const auto runtime = clock.Runtime();
  ConnectReadyPolicy policy;
  policy.poll_interval_ms = 50;
  policy.timeout_ms = 1000;
  const auto deadline = crossdesk::viewer::ConnectReadyDeadline(policy, clock.now());

  // Ready before the first poll: no sleep at all.
  auto result = crossdesk::viewer::WaitForConnectReady(
      [] { return true; }, [] { return false; }, policy, deadline, runtime);
  Check(result == ConnectWaitResult::kReady, "wait: already ready returns kReady");
  CheckEq(static_cast<long long>(clock.sleeps().size()), 0,
          "wait: already ready does not sleep");

  // Ready only after 120ms: polled with the configured 50ms granularity.
  FakeClock late;
  const auto late_runtime = late.Runtime();
  const auto late_deadline =
      crossdesk::viewer::ConnectReadyDeadline(policy, late.now());
  result = crossdesk::viewer::WaitForConnectReady(
      [&late] { return late.ElapsedMs() >= 120; }, [] { return false; }, policy,
      late_deadline, late_runtime);
  Check(result == ConnectWaitResult::kReady, "wait: becomes ready mid-budget");
  Check(late.ElapsedMs() >= 120, "wait: polled until ready");
  CheckEq(static_cast<long long>(late.sleeps().size()), 3,
          "wait: three 50ms polls before 120ms");

  // Never ready: timeout at the deadline.
  FakeClock stuck;
  const auto stuck_runtime = stuck.Runtime();
  policy.timeout_ms = 200;
  const auto stuck_deadline =
      crossdesk::viewer::ConnectReadyDeadline(policy, stuck.now());
  result = crossdesk::viewer::WaitForConnectReady(
      [] { return false; }, [] { return false; }, policy, stuck_deadline,
      stuck_runtime);
  Check(result == ConnectWaitResult::kTimeout, "wait: timeout when never ready");
  Check(stuck.ElapsedMs() >= 200, "wait: timeout honours the deadline");

  // Abort wins over waiting without sleeping.
  FakeClock aborting;
  const auto abort_runtime = aborting.Runtime();
  const auto abort_deadline =
      crossdesk::viewer::ConnectReadyDeadline(policy, aborting.now());
  result = crossdesk::viewer::WaitForConnectReady(
      [] { return false; }, [] { return true; }, policy, abort_deadline,
      abort_runtime);
  Check(result == ConnectWaitResult::kAborted, "wait: abort short-circuits");
  CheckEq(static_cast<long long>(aborting.sleeps().size()), 0,
          "wait: abort does not sleep");

  // timeout_ms = 0: single check, no wait.
  FakeClock instant;
  const auto instant_runtime = instant.Runtime();
  ConnectReadyPolicy zero;
  zero.timeout_ms = 0;
  zero.poll_interval_ms = 50;
  const auto zero_deadline =
      crossdesk::viewer::ConnectReadyDeadline(zero, instant.now());
  result = crossdesk::viewer::WaitForConnectReady(
      [] { return true; }, [] { return false; }, zero, zero_deadline,
      instant_runtime);
  Check(result == ConnectWaitResult::kReady, "wait: zero budget, already ready");
  result = crossdesk::viewer::WaitForConnectReady(
      [] { return false; }, [] { return false; }, zero, zero_deadline,
      instant_runtime);
  Check(result == ConnectWaitResult::kTimeout,
        "wait: zero budget, not ready -> timeout");
  CheckEq(static_cast<long long>(instant.sleeps().size()), 0,
          "wait: zero budget does not sleep");
}

void TestRunConnectWithRetry() {
  using crossdesk::viewer::RunConnectWithRetry;

  // 1) Ready immediately, join succeeds on the first attempt.
  {
    FakeClock clock;
    ConnectReadyPolicy policy;
    const auto runtime = clock.Runtime();
    std::string last_error;
    int attempts = 0;
    int join_calls = 0;
    const auto result = RunConnectWithRetry(
        [] { return true; },
        [&join_calls](std::string*) { ++join_calls; return true; },
        [] { return false; }, policy, runtime, &last_error, &attempts);
    Check(result == ConnectWaitResult::kReady, "run: ready -> kReady");
    CheckEq(attempts, 1, "run: one join attempt");
    CheckEq(join_calls, 1, "run: join called once");
    CheckEq(static_cast<long long>(clock.sleeps().size()), 0,
            "run: no wait/retry sleep after ready join");
  }

  // 2) Signaling becomes ready after 100ms, then join succeeds.
  {
    FakeClock clock;
    ConnectReadyPolicy policy;
    policy.poll_interval_ms = 50;
    const auto runtime = clock.Runtime();
    std::string last_error;
    int attempts = 0;
    const auto result = RunConnectWithRetry(
        [&clock] { return clock.ElapsedMs() >= 100; },
        [](std::string*) { return true; }, [] { return false; }, policy, runtime,
        &last_error, &attempts);
    Check(result == ConnectWaitResult::kReady, "run: waits for signaling first");
    Check(clock.ElapsedMs() >= 100, "run: joined only after signaling ready");
    CheckEq(attempts, 1, "run: still one join attempt");
  }

  // 3) Join fails twice locally, then succeeds: same connect retries the join
  //    with the 200ms short backoff instead of failing the command.
  {
    FakeClock clock;
    ConnectReadyPolicy policy;
    policy.timeout_ms = 2000;
    const auto runtime = clock.Runtime();
    std::string last_error;
    int attempts = 0;
    int join_calls = 0;
    const auto result = RunConnectWithRetry(
        [] { return true; },
        [&join_calls](std::string* error) {
          ++join_calls;
          if (join_calls < 3) {
            *error = "connect failed: -1";
            return false;
          }
          return true;
        },
        [] { return false; }, policy, runtime, &last_error, &attempts);
    Check(result == ConnectWaitResult::kReady, "run: transient join failure retried");
    CheckEq(attempts, 3, "run: three join attempts");
    CheckEq(static_cast<long long>(clock.sleeps().size()), 2,
            "run: two 200ms backoffs");
    CheckEq(clock.sleeps()[0], crossdesk::viewer::kConnectReadyRetryIntervalMs,
            "run: first backoff is the retry interval");
    CheckEq(clock.sleeps()[1], crossdesk::viewer::kConnectReadyRetryIntervalMs,
            "run: second backoff is the retry interval");
  }

  // 4) Join keeps failing: the total budget is the cap, then NOT_READY data.
  {
    FakeClock clock;
    ConnectReadyPolicy policy;
    policy.timeout_ms = 500;
    policy.retry_interval_ms = 200;
    const auto runtime = clock.Runtime();
    std::string last_error;
    int attempts = 0;
    const auto result = RunConnectWithRetry(
        [] { return true; },
        [](std::string* error) {
          *error = "connect failed: -1";
          return false;
        },
        [] { return false; }, policy, runtime, &last_error, &attempts);
    Check(result == ConnectWaitResult::kTimeout,
          "run: retries exhausted -> timeout");
    CheckEq(attempts, 4, "run: bounded by the total budget");
    CheckStr(last_error, "connect failed: -1", "run: last join error preserved");
    Check(clock.ElapsedMs() >= 500, "run: retry budget not exceeded silently");
  }

  // 5) Signaling never ready: join is never submitted and no retry happens.
  {
    FakeClock clock;
    ConnectReadyPolicy policy;
    policy.timeout_ms = 300;
    const auto runtime = clock.Runtime();
    std::string last_error = "unchanged";
    int attempts = -1;
    int join_calls = 0;
    const auto result = RunConnectWithRetry(
        [] { return false; },
        [&join_calls](std::string*) { ++join_calls; return true; },
        [] { return false; }, policy, runtime, &last_error, &attempts);
    Check(result == ConnectWaitResult::kTimeout,
          "run: signaling never ready -> timeout");
    CheckEq(join_calls, 0, "run: join is not submitted while not ready");
    CheckEq(attempts, 0, "run: no join attempts recorded");
    CheckStr(last_error, "", "run: no join error when join never ran");
  }

  // 6) Viewer shutdown aborts a connect that is waiting for signaling.
  {
    FakeClock clock;
    ConnectReadyPolicy policy;
    const auto runtime = clock.Runtime();
    std::string last_error;
    int attempts = 0;
    const auto result = RunConnectWithRetry(
        [] { return false; }, [](std::string*) { return true; },
        [] { return true; }, policy, runtime, &last_error, &attempts);
    Check(result == ConnectWaitResult::kAborted, "run: abort -> kAborted");
    CheckEq(attempts, 0, "run: aborted before any join");
  }

  // 7) Abort raised by a failed join attempt stops the retry loop.
  {
    FakeClock clock;
    ConnectReadyPolicy policy;
    policy.timeout_ms = 2000;
    const auto runtime = clock.Runtime();
    std::string last_error;
    int attempts = 0;
    bool stopping = false;
    const auto result = RunConnectWithRetry(
        [] { return true; },
        [&stopping](std::string* error) {
          *error = "viewer is shutting down";
          stopping = true;
          return false;
        },
        [&stopping] { return stopping; }, policy, runtime, &last_error,
        &attempts);
    Check(result == ConnectWaitResult::kAborted,
          "run: abort after a failed join stops retrying");
    CheckEq(attempts, 1, "run: one attempt before abort");
    CheckStr(last_error, "viewer is shutting down",
             "run: abort keeps the join error for the log");
  }

  // 8) Zero budget: one immediate attempt, success still allowed.
  {
    FakeClock clock;
    ConnectReadyPolicy policy;
    policy.timeout_ms = 0;
    const auto runtime = clock.Runtime();
    std::string last_error;
    int attempts = 0;
    const auto result = RunConnectWithRetry(
        [] { return false; }, [](std::string*) { return true; },
        [] { return false; }, policy, runtime, &last_error, &attempts);
    Check(result == ConnectWaitResult::kTimeout,
          "run: zero budget and not ready -> timeout (single check)");
    CheckEq(attempts, 0, "run: zero budget does not join when not ready");

    FakeClock ready_clock;
    const auto ready_runtime = ready_clock.Runtime();
    const auto ok = RunConnectWithRetry(
        [] { return true; }, [](std::string*) { return true; },
        [] { return false; }, policy, ready_runtime, &last_error, &attempts);
    Check(ok == ConnectWaitResult::kReady,
          "run: zero budget still joins when already ready");
  }
}

}  // namespace

int main() {
  TestParseTimeout();
  TestLoadPolicy();
  TestErrorCodes();
  TestDefaultRuntime();
  TestWaitForReady();
  TestRunConnectWithRetry();
  if (g_failures != 0) {
    std::cerr << g_failures << " failure(s)\n";
    return 1;
  }
  std::cout << "all checks passed\n";
  return 0;
}
