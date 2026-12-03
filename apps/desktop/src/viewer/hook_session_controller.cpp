#include "hook_session_controller.h"

namespace crossdesk::viewer {

namespace {
bool Missing(const char* what, std::string* error) {
  if (error) *error = std::string("viewer hook not wired: ") + what;
  return false;
}
}  // namespace

HookSessionController::HookSessionController(ViewerHooks hooks)
    : hooks_(std::move(hooks)) {}

void HookSessionController::SetEventSink(EventSink sink) {
  // 事件出口由 ControlServer 注入；钩子不直接持有 server。
  event_sink_ = std::move(sink);
}

bool HookSessionController::Connect(const ConnectRequest& req,
                                    std::string* error, std::string* code) {
  if (!hooks_.connect) return Missing("connect", error);
  return hooks_.connect(req, error, code);
}

bool HookSessionController::SetStream(int fps, int max_kbps,
                                      std::string* error) {
  if (!hooks_.set_stream) return Missing("set_stream", error);
  return hooks_.set_stream(fps, max_kbps, error);
}

bool HookSessionController::SetPolicy(const TransferPolicy& policy,
                                      std::string* error) {
  if (!hooks_.set_policy) {
    if (error) *error = "policy unsupported";
    return false;
  }
  return hooks_.set_policy(policy, error);
}

bool HookSessionController::SetTitle(const std::string& title,
                                     std::string* error) {
  if (!hooks_.set_title) return Missing("set_title", error);
  return hooks_.set_title(title, error);
}

bool HookSessionController::GetStats(ViewerStats* out, std::string* error) {
  if (!hooks_.get_stats) return Missing("stats", error);
  return hooks_.get_stats(out, error);
}

bool HookSessionController::Disconnect(std::string* error) {
  if (!hooks_.disconnect) return Missing("disconnect", error);
  return hooks_.disconnect(error);
}

void HookSessionController::Quit() {
  if (hooks_.quit) hooks_.quit();
}

}  // namespace crossdesk::viewer
