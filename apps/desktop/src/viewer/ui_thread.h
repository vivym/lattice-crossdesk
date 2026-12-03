// crossdesk-viewer: 把控制线程的调用切到 Slint 事件循环线程并同步取回结果。
#ifndef CROSSDESK_VIEWER_UI_THREAD_H_
#define CROSSDESK_VIEWER_UI_THREAD_H_

#include <utility>

#include <slint.h>

namespace crossdesk::viewer {

// 注意：只能从非 UI 线程调用；事件循环未运行时阻塞，直到循环启动。
template <typename Fn>
auto OnUiThread(Fn&& fn) -> decltype(fn()) {
  return slint::blocking_invoke_from_event_loop(std::forward<Fn>(fn));
}

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_UI_THREAD_H_
