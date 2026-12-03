// crossdesk-viewer: 控制 socket 服务端（JSON-RPC over Unix Domain Socket）
#ifndef CROSSDESK_VIEWER_CONTROL_SERVER_H_
#define CROSSDESK_VIEWER_CONTROL_SERVER_H_

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include <nlohmann/json.hpp>

#include "session_controller.h"

namespace crossdesk::viewer {

class ControlServer {
 public:
  ControlServer(std::string socket_path, SessionController* controller);
  ~ControlServer();

  // 绑定 socket（0600）并启动接收线程。
  bool Start(std::string* error);
  void Stop();

  // 线程安全：向已连接的主应用推送事件（state/stats）。
  void Emit(const nlohmann::json& event);
  void EmitState(const std::string& state, const std::string& reason = {});
  void EmitStats(const ViewerStats& stats);

 private:
  void Loop();
  void HandleLine(const std::string& line);
  void Reply(const nlohmann::json& response);
  static bool WriteAll(int fd, const std::string& data);

  std::string socket_path_;
  SessionController* controller_ = nullptr;

  int listen_fd_ = -1;
  int client_fd_ = -1;
  std::mutex write_mutex_;
  std::atomic<bool> running_{false};
  std::thread thread_;
};

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_CONTROL_SERVER_H_
