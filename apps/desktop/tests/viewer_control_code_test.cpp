// M2 viewer control-socket contract check: a failed `connect` reply carries the
// new optional machine-readable `code` field while every pre-existing field
// (id/ok/error) and every success/hello/unknown-command reply stays byte-for-byte
// compatible with shells built before the NOT_READY contract.
//
// This drives the real ControlServer over a Unix socket, so it also pins the
// JSON-RPC envelope: proto stays 1 and `code` is additive only.
//
// xmake b viewer_control_code_test && xmake r viewer_control_code_test
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>

#include <nlohmann/json.hpp>

#include "viewer/connect_ready.h"
#include "viewer/control_server.h"
#include "viewer/session_controller.h"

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

class FakeController final : public crossdesk::viewer::SessionController {
 public:
  void SetEventSink(EventSink sink) override { sink_ = std::move(sink); }

  // true = no live session data yet; the reply must fall back to the proto-1
  // zero values plus null for every additive field.
  bool default_stats = false;

  // Last connect request seen by the controller (additive field pass-through).
  crossdesk::viewer::ConnectRequest last_request;

  bool Connect(const crossdesk::viewer::ConnectRequest& req,
               std::string* error, std::string* code) override {
    last_request = req;
    if (req.ticket == "not-ready") {
      if (error) *error = "signaling not ready";
      if (code) *code = crossdesk::viewer::kConnectCodeNotReady;
      return false;
    }
    if (req.ticket == "bad-ticket") {
      if (error) *error = "ticket: cannot parse ticket";
      if (code) *code = crossdesk::viewer::kConnectCodeTicketInvalid;
      return false;
    }
    if (req.ticket == "no-code") {
      if (error) *error = "connect failed: -1";
      return false;
    }
    if (req.ticket == "wait-ready" || req.ticket == "never-ready") {
      // Field e2e §8.1 end-to-end shape: the connect lands before signaling is
      // ready. The controller must wait on the calling (control) thread and
      // only submit the join once readiness arrives; a timeout becomes NOT_READY.
      const bool should_become_ready = req.ticket == "wait-ready";
      std::atomic<bool> ready{false};
      std::thread flipper;
      if (should_become_ready) {
        flipper = std::thread([&ready]() {
          std::this_thread::sleep_for(std::chrono::milliseconds(150));
          ready.store(true);
        });
      }
      crossdesk::viewer::ConnectReadyPolicy policy;
      policy.timeout_ms = should_become_ready ? 2000 : 150;
      policy.poll_interval_ms = 10;
      policy.retry_interval_ms = 20;
      std::string join_error;
      const auto result = crossdesk::viewer::RunConnectWithRetry(
          [&ready]() { return ready.load(); },
          [&ready](std::string* attempt_error) {
            if (!ready.load()) {
              *attempt_error = "connect failed: -1";
              return false;
            }
            return true;
          },
          []() { return false; }, policy,
          crossdesk::viewer::DefaultConnectReadyRuntime(), &join_error);
      if (flipper.joinable()) flipper.join();
      if (result != crossdesk::viewer::ConnectWaitResult::kReady) {
        if (error) {
          *error = "signaling not ready after " +
                   std::to_string(policy.timeout_ms) + " ms";
          if (!join_error.empty()) *error += ": " + join_error;
        }
        if (code) *code = crossdesk::viewer::kConnectCodeNotReady;
        return false;
      }
      return true;
    }
    return true;
  }

  bool SetStream(int, int, std::string*) override { return true; }
  bool SetTitle(const std::string&, std::string*) override { return true; }
  bool SetPolicy(const crossdesk::viewer::TransferPolicy&,
                 std::string*) override {
    return true;
  }
  bool GetStats(crossdesk::viewer::ViewerStats* out, std::string*) override {
    if (!out) return false;
    if (default_stats) {
      // 尚无会话数据（connecting / 刚 Reset）：只有旧字段的零值和 null。
      return true;
    }
    // 真实统计形状：旧字段 + 新增可选字段（proto 1 只做加法）。
    out->fps = 59;
    out->kbps = 8123;
    out->rtt_ms = 18;
    out->connected = true;
    out->uptime_ms = 65000;
    out->target_fps = 60;
    out->render_fps = 58;
    out->video_kbps = 7900;
    out->audio_kbps = 96;
    out->data_kbps = 21;
    out->outbound_kbps = 34;
    out->rtt_raw_ms = 18.4;
    out->rtt_smoothed_ms = 17.6;
    out->video_loss_pct = 1.23;
    out->video_rtp_packets = 1234;
    out->audio_rtp_packets = 567;
    out->width = 1920;
    out->height = 1080;
    out->traversal = "p2p";
    out->connection = "connected";
    out->srtp = true;
    out->local_endpoint = "10.0.0.2:41234";
    out->remote_endpoint = "10.0.0.9:50000";
    out->stats_age_ms = 420;
    return true;
  }
  bool Disconnect(std::string*) override { return true; }
  void Quit() override {}

 private:
  EventSink sink_;
};

std::string TempSocketPath() {
  char directory[] = "/tmp/crossdesk-control-test-XXXXXX";
  if (::mkdtemp(directory) == nullptr) return {};
  return std::string(directory) + "/control.sock";
}

bool ReadLine(int fd, std::string* line) {
  line->clear();
  char chunk[1024];
  while (true) {
    const ssize_t read_size = ::read(fd, chunk, sizeof(chunk));
    if (read_size <= 0) return false;
    for (ssize_t i = 0; i < read_size; ++i) {
      if (chunk[i] == '\n') return true;
      line->push_back(chunk[i]);
    }
  }
}

bool SendCommand(const std::string& socket_path,
                 const nlohmann::json& request, nlohmann::json* response) {
  const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return false;
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  std::strncpy(address.sun_path, socket_path.c_str(),
               sizeof(address.sun_path) - 1);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) !=
      0) {
    std::cerr << "connect(" << socket_path << "): " << std::strerror(errno)
              << "\n";
    ::close(fd);
    return false;
  }
  const std::string line = request.dump() + "\n";
  if (::write(fd, line.data(), line.size()) !=
      static_cast<ssize_t>(line.size())) {
    ::close(fd);
    return false;
  }
  std::string reply;
  const bool got_line = ReadLine(fd, &reply);
  ::close(fd);
  if (!got_line) return false;
  try {
    *response = nlohmann::json::parse(reply);
  } catch (const std::exception& error) {
    std::cerr << "bad reply " << reply << ": " << error.what() << "\n";
    return false;
  }
  return true;
}

nlohmann::json ConnectRequest(int id, const std::string& ticket) {
  return {{"id", id},
          {"cmd", "connect"},
          {"params", {{"service", "123456789"}, {"ticket", ticket}}}};
}

}  // namespace

int main() {
  const std::string socket_path = TempSocketPath();
  if (socket_path.empty()) {
    std::cerr << "cannot create a temporary directory\n";
    return 1;
  }

  FakeController controller;
  crossdesk::viewer::ControlServer server(socket_path, &controller);
  std::string start_error;
  if (!server.Start(&start_error)) {
    std::cerr << "cannot start control server: " << start_error << "\n";
    return 1;
  }

  nlohmann::json response;

  // 1) NOT_READY: the new structured code is present, the legacy fields are
  //    untouched (id/ok/error), and no event-shaped fields leak in.
  Check(SendCommand(socket_path, ConnectRequest(1, "not-ready"), &response),
        "send connect (signaling not ready)");
  Check(response.value("id", -1) == 1, "not-ready: id echoed");
  Check(response.value("ok", true) == false, "not-ready: ok=false");
  Check(response.contains("error") && response["error"].is_string() &&
            !response["error"].get<std::string>().empty(),
        "not-ready: legacy error field still set");
  Check(response.contains("code") && response["code"] == "NOT_READY",
        "not-ready: code=NOT_READY");
  Check(!response.contains("event"), "not-ready: reply is not an event");

  // 2) TICKET_INVALID: the second structured code the viewer emits.
  Check(SendCommand(socket_path, ConnectRequest(2, "bad-ticket"), &response),
        "send connect (bad ticket)");
  Check(response.value("ok", true) == false, "bad-ticket: ok=false");
  Check(response.contains("code") && response["code"] == "TICKET_INVALID",
        "bad-ticket: code=TICKET_INVALID");

  // 3) A failure without a code keeps the exact pre-NOT_READY shape: this is
  //    what an old viewer produced, and what old shells must keep seeing.
  Check(SendCommand(socket_path, ConnectRequest(3, "no-code"), &response),
        "send connect (failure without a code)");
  Check(response.value("ok", true) == false, "no-code: ok=false");
  Check(response.contains("error"), "no-code: error present");
  Check(!response.contains("code"), "no-code: code omitted when empty");

  // 4) Success keeps the legacy reply: {"id":N,"ok":true} only.
  Check(SendCommand(socket_path, ConnectRequest(4, "ok"), &response),
        "send connect (success)");
  Check(response.value("ok", false) == true, "success: ok=true");
  Check(response.value("id", -1) == 4, "success: id echoed");
  Check(!response.contains("error"), "success: no error field");
  Check(!response.contains("code"), "success: no code field");

  // 5) hello keeps proto 1 and adds no code (PoP handshake unchanged).
  Check(SendCommand(socket_path, {{"id", 5}, {"cmd", "hello"}}, &response),
        "send hello");
  Check(response.value("ok", false) == true, "hello: ok=true");
  Check(response.value("proto", 0) == 1, "hello: proto stays 1");
  Check(response.contains("pubkey") && response["pubkey"].is_string() &&
            !response["pubkey"].get<std::string>().empty(),
        "hello: pubkey present");
  Check(!response.contains("code"), "hello: no code field");

  // 6) Unknown commands and malformed requests are unchanged (no code).
  Check(SendCommand(socket_path, {{"id", 6}, {"cmd", "nope"}}, &response),
        "send unknown command");
  Check(response.value("ok", true) == false, "unknown: ok=false");
  Check(response.contains("error") &&
            response["error"].get<std::string>().find("unknown cmd") !=
                std::string::npos,
        "unknown: error names the command");
  Check(!response.contains("code"), "unknown: no code field");

  Check(SendCommand(socket_path, ConnectRequest(7, ""), &response),
        "send connect without a ticket");
  Check(response.value("ok", true) == false,
        "missing material: ok=false");
  Check(!response.contains("code"), "missing material: no code field");

  // 7) The field race itself: the connect reply is deferred until signaling
  //    becomes ready instead of failing immediately with `connect failed: -1`.
  {
    const auto started = std::chrono::steady_clock::now();
    Check(SendCommand(socket_path, ConnectRequest(8, "wait-ready"), &response),
          "send connect before signaling is ready");
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - started)
                                .count();
    Check(response.value("ok", false) == true,
          "wait-ready: connect succeeds once signaling is up");
    Check(elapsed_ms >= 140,
          "wait-ready: reply was deferred until signaling became ready");
    Check(!response.contains("code"), "wait-ready: success has no code field");
  }

  // 8) Budget exhausted while signaling stays down: NOT_READY, not a silent
  //    `connect failed: -1` and not a shell-visible timeout.
  {
    const auto started = std::chrono::steady_clock::now();
    Check(SendCommand(socket_path, ConnectRequest(9, "never-ready"), &response),
          "send connect while signaling never becomes ready");
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - started)
                                .count();
    Check(response.value("ok", true) == false,
          "never-ready: connect fails after the budget");
    Check(elapsed_ms >= 140, "never-ready: failure waited for the budget");
    Check(response.contains("code") && response["code"] == "NOT_READY",
          "never-ready: code=NOT_READY");
    Check(response.contains("error") &&
              response["error"].get<std::string>().find("signaling not ready") !=
                  std::string::npos,
          "never-ready: error explains the signaling wait");
  }

  // 9) `stats`：proto 1 的 fps/kbps/rtt_ms 仍在顶层，新增字段只做加法；
  //    不可用字段为 null（这里由 FakeController 给出全量真实形状）。
  Check(SendCommand(socket_path, {{"id", 10}, {"cmd", "stats"}}, &response),
        "send stats");
  Check(response.value("ok", false) == true, "stats: ok=true");
  Check(response.value("id", -1) == 10, "stats: id echoed");
  Check(response.value("fps", -1) == 59, "stats: legacy fps is measured");
  Check(response.value("kbps", -1) == 8123, "stats: legacy kbps");
  Check(response.value("rtt_ms", -1) == 18, "stats: legacy rtt_ms");
  Check(response.value("stats_version", 0) == 2,
        "stats: stats_version=2");
  Check(response.value("connected", false), "stats: connected");
  Check(response.value("render_fps", -1) == 58, "stats: render fps");
  Check(response.value("target_fps", -1) == 60, "stats: target fps");
  Check(response.value("video_kbps", -1) == 7900, "stats: video kbps");
  Check(response.value("audio_kbps", -1) == 96, "stats: audio kbps");
  Check(response.value("uptime_ms", -1) == 65000, "stats: uptime");
  Check(response["rtt_raw_ms"].is_number_float() &&
            response["rtt_raw_ms"].get<double>() == 18.4,
        "stats: raw rtt");
  Check(response["srtp"].is_boolean() && response["srtp"].get<bool>(),
        "stats: transport-confirmed srtp");
  Check(response.value("traversal", "") == "p2p", "stats: traversal");
  Check(response.value("connection", "") == "connected",
        "stats: connection state");
  Check(response.value("local_endpoint", "") == "10.0.0.2:41234",
        "stats: local endpoint");
  Check(!response.contains("event"), "stats: reply is not an event");

  // 10) `stats` 在会话尚无数据时（connecting / 刚 Reset）的形状：旧字段为 0、
  //     新增字段为 null（不可用不能用猜测值填充），stats_version 不变。
  controller.default_stats = true;
  Check(SendCommand(socket_path, {{"id", 11}, {"cmd", "stats"}}, &response),
        "send stats without session data");
  Check(response.value("ok", false) == true, "empty stats: ok=true");
  Check(response.value("fps", -1) == 0, "empty stats: legacy fps=0");
  Check(response.value("kbps", -1) == 0, "empty stats: legacy kbps=0");
  Check(response.value("rtt_ms", -1) == 0, "empty stats: legacy rtt_ms=0");
  Check(response.value("connected", true) == false,
        "empty stats: connected=false");
  Check(response.value("stats_version", 0) == 2,
        "empty stats: stats_version=2");
  Check(response["uptime_ms"].is_null(), "empty stats: uptime is null");
  Check(response["video_kbps"].is_null(), "empty stats: video kbps is null");
  Check(response["rtt_raw_ms"].is_null(), "empty stats: raw rtt is null");
  Check(response["srtp"].is_null(), "empty stats: srtp is null, not guessed");
  Check(response["stats_age_ms"].is_null(), "empty stats: stats age is null");
  Check(response.value("traversal", "") == "unknown",
        "empty stats: traversal unknown");
  Check(response.value("connection", "") == "closed",
        "empty stats: connection closed");
  controller.default_stats = false;

  // 11) Additive bridge-ticket response fields: old shells omit them (all
  //    empty, exactly the legacy request); new shells can pass the control
  //    plane response through, and the viewer hands them to the controller
  //    verbatim for local consistency checks + diagnostics (proto stays 1).
  Check(SendCommand(socket_path, ConnectRequest(13, "ok"), &response),
        "send connect without bridge response fields");
  Check(controller.last_request.bridge_response.empty(),
        "legacy connect: no bridge response fields");
  const nlohmann::json bridge_connect = {
      {"id", 14},
      {"cmd", "connect"},
      {"params",
       {{"service", "brg-Q6FU0K7znAnQlKfrZZR2ag"},
        {"ticket", "ok"},
        {"target_machine", "456064246"},
        {"bridge_sid", "bs-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f"},
        {"bridge_host", "bh-3e9c1a72b4f08d51"},
        {"worker_id", "w-1a2b3c4d"},
        {"transport", "bridge"},
        {"machine", "brg-Q6FU0K7znAnQlKfrZZR2ag"}}}};
  Check(SendCommand(socket_path, bridge_connect, &response),
        "send connect with bridge response fields");
  Check(response.value("ok", false) == true,
        "bridge connect: ok=true (additive params accepted)");
  Check(controller.last_request.bridge_response.target_machine == "456064246",
        "bridge connect: target_machine passed through");
  Check(controller.last_request.bridge_response.bridge_sid ==
            "bs-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f",
        "bridge connect: bridge_sid passed through");
  Check(controller.last_request.bridge_response.bridge_host ==
            "bh-3e9c1a72b4f08d51",
        "bridge connect: bridge_host passed through");
  Check(controller.last_request.bridge_response.worker_id == "w-1a2b3c4d",
        "bridge connect: worker_id passed through");
  Check(controller.last_request.bridge_response.transport == "bridge",
        "bridge connect: transport passed through");
  Check(controller.last_request.bridge_response.machine ==
            "brg-Q6FU0K7znAnQlKfrZZR2ag",
        "bridge connect: machine passed through");
  // Non-string additive params are treated as absent (old shells/robustness).
  Check(SendCommand(socket_path,
                    {{"id", 15},
                     {"cmd", "connect"},
                     {"params",
                      {{"service", "123456789"},
                       {"ticket", "ok"},
                       {"target_machine", 42}}}},
                    &response),
        "send connect with malformed bridge response field");
  Check(controller.last_request.bridge_response.empty(),
        "malformed additive field ignored (no crash, legacy behaviour)");

  server.Stop();
  ::unlink(socket_path.c_str());
  const auto directory = socket_path.substr(0, socket_path.rfind('/'));
  ::rmdir(directory.c_str());

  if (g_failures != 0) {
    std::cerr << g_failures << " failure(s)\n";
    return 1;
  }
  std::cout << "all checks passed\n";
  return 0;
}
