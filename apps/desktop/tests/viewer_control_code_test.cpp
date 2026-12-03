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

  bool Connect(const crossdesk::viewer::ConnectRequest& req,
               std::string* error, std::string* code) override {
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
  bool GetStats(crossdesk::viewer::ViewerStats*, std::string*) override {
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
