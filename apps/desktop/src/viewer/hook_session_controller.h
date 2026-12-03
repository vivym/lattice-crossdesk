// crossdesk-viewer: 基于函数钩子的 SessionController 实现
// GuiApplication 在启动时填充 ViewerHooks（lambda 内负责切 UI 线程），
// 控制线程只调用钩子，不直接触碰 UI 对象。
#ifndef CROSSDESK_VIEWER_HOOK_SESSION_CONTROLLER_H_
#define CROSSDESK_VIEWER_HOOK_SESSION_CONTROLLER_H_

#include <functional>

#include "session_controller.h"

namespace crossdesk::viewer {

struct ViewerHooks {
  // code：可选的机器可读错误码（如 NOT_READY），由 connect 钩子填充。
  std::function<bool(const ConnectRequest&, std::string*, std::string* code)>
      connect;
  std::function<bool(int fps, int max_kbps, std::string*)> set_stream;
  std::function<bool(const TransferPolicy&, std::string*)> set_policy;
  std::function<bool(const std::string& title, std::string*)> set_title;
  std::function<bool(ViewerStats*, std::string*)> get_stats;
  std::function<bool(std::string*)> disconnect;
  std::function<void()> quit;
};

class HookSessionController final : public SessionController {
 public:
  explicit HookSessionController(ViewerHooks hooks);

  void SetEventSink(EventSink sink) override;
  bool Connect(const ConnectRequest& req, std::string* error,
               std::string* code) override;
  bool SetStream(int fps, int max_kbps, std::string* error) override;
  bool SetTitle(const std::string& title, std::string* error) override;
  bool SetPolicy(const TransferPolicy& policy, std::string* error) override;
  bool GetStats(ViewerStats* out, std::string* error) override;
  bool Disconnect(std::string* error) override;
  void Quit() override;

  // 供 GuiApplication 推送 state/stats 事件（SetEventSink 之后可用）。
  EventSink event_sink() const { return event_sink_; }

 private:
  ViewerHooks hooks_;
  EventSink event_sink_;
};

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_HOOK_SESSION_CONTROLLER_H_
