// crossdesk-viewer: 控制面接口
// 由 Tauri 主应用通过 Unix socket 驱动；实现方负责把调用切到 UI 线程。
#ifndef CROSSDESK_VIEWER_SESSION_CONTROLLER_H_
#define CROSSDESK_VIEWER_SESSION_CONTROLLER_H_

#include <functional>
#include <string>

#include <nlohmann/json.hpp>

namespace crossdesk::viewer {

struct ConnectRequest {
  std::string service;   // 目标设备 ID（= join 的 transmission_id）
  // 控制服务签发的 JWT 票据（contracts/ticket.md §2）。只经 socket 传给
  // viewer：不进 argv、不再塞进 join 的 password。viewer 用会话密钥对
  // canonical 原文签名，join 时以 ticket/cnf_sig/cnf_ts 独立字段呈递。
  std::string ticket;
  int display = 0;
  int fps = 0;           // 0 = 不指定
  std::string codec;     // h264 / h265 / av1，空 = 默认
};

struct TransferPolicy {
  bool clipboard_client_to_host = true;
  bool clipboard_host_to_client = true;
  bool file_transfer_client_to_host = true;
  bool file_transfer_host_to_client = true;
};

struct ViewerStats {
  int fps = 0;
  int kbps = 0;
  int rtt_ms = 0;
};

// 所有命令方法都可能从控制线程调用；实现方用 slint::invoke_from_event_loop
// 把实际 UI 操作切到主线程，并同步等待结果。
class SessionController {
 public:
  using EventSink = std::function<void(const nlohmann::json&)>;
  virtual ~SessionController() = default;

  // 由 ControlServer::Start 注入；实现方用它推送 state/stats 事件。
  virtual void SetEventSink(EventSink sink) = 0;

  // code 写出可选的机器可读错误码（控制 socket 响应里新增的 `code` 字段，
  // 见 viewer/connect_ready.h）；实现方没有分类时留空，响应就不带该字段，
  // 旧壳（只读 ok/error）行为不变。
  virtual bool Connect(const ConnectRequest& req, std::string* error,
                       std::string* code) = 0;
  virtual bool SetStream(int fps, int max_kbps, std::string* error) = 0;
  virtual bool SetTitle(const std::string& title, std::string* error) = 0;
  virtual bool SetPolicy(const TransferPolicy& policy, std::string* error) = 0;
  virtual bool GetStats(ViewerStats* out, std::string* error) = 0;
  virtual bool Disconnect(std::string* error) = 0;
  virtual void Quit() = 0;
};

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_SESSION_CONTROLLER_H_
