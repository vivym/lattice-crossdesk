#include "viewer/policy_audit.h"
#include "features/clipboard/clipboard_controller.h"

#include <SDL3/SDL_clipboard.h>
#include <SDL3/SDL_error.h>
#include <SDL3/SDL_events.h>

#include <cstring>
#include <shared_mutex>
#include <utility>

#include "rd_log.h"
#include "runtime/gui_runtime.h"
#include "web_clipboard_protocol.h"
#include "clipboard.h"

namespace crossdesk {
namespace {

// Keep a reliable clipboard message within MiniRTC/KCP's single-message
// fragmentation window (MTU is configured to 1200 bytes).
constexpr size_t kMaxClipboardTextBytes = 128 * 1024;

bool ConnectedViewer(const gui_detail::RemoteSession& session) {
  return !session.closing_ && session.peer_ &&
         session.connection_status_ == MiniRtcConnectionStatus::MiniRtcConnectionConnected;
}

} // namespace

struct ClipboardController::WebSession {
  std::weak_ptr<PeerEventHandler> events;
  web_clipboard::Assembler assembler;
  std::atomic<bool> ready{false};
};

ClipboardController::ClipboardController(GuiRuntime &owner) : owner_(owner) {}
ClipboardController::~ClipboardController() { Shutdown(); }

void ClipboardController::SetEventType(uint32_t event_type) {
  event_type_ = event_type;
}

uint32_t ClipboardController::event_type() const { return event_type_; }

void ClipboardController::Initialize() {
  sampled_change_.reset();
  next_poll_ = {};
  last_text_.clear();
  deferred_local_session_.reset();
  last_files_.clear();
  local_files_ = false;
  deferred_file_session_.reset();

  events_enabled_.store(true, std::memory_order_release);
}

void ClipboardController::Shutdown() {
  events_enabled_.store(false, std::memory_order_release);
  StopFiles();
  deferred_local_session_.reset();
  {
    std::lock_guard lock(web_sessions_mutex_);
    web_sessions_.clear();
  }
  std::lock_guard<std::mutex> lock(pending_mutex_);
  pending_remote_text_.reset();
  pending_complete_ = {};
  pending_allowed_ = {};
  pending_reads_.clear();
}

bool ClipboardController::WebSessionActive(
    const std::string& remote_id, const std::shared_ptr<WebSession>& session) {
  if (!session || !events_enabled_.load(std::memory_order_acquire) ||
      !owner_.IsAuthorizedController(remote_id)) return false;
  const auto events = session->events.lock();
  if (!events || events != owner_.ControllerEvents(remote_id) ||
      !events->DataAllowed()) return false;
  std::lock_guard lock(web_sessions_mutex_);
  const auto found = web_sessions_.find(remote_id);
  return found != web_sessions_.end() && found->second == session;
}

void ClipboardController::ForgetWeb(const std::string& remote_id) {
  std::lock_guard lock(web_sessions_mutex_);
  web_sessions_.erase(remote_id);
}

void ClipboardController::ReceiveWeb(const char* data, size_t size,
                                      const std::string& remote_id,
                                      PeerEventHandler* source) {
  namespace clip = web_clipboard;
  if (!events_enabled_.load(std::memory_order_acquire) || owner_.unattended_host_ ||
      !owner_.IsAuthorizedController(remote_id) || !data ||
      size < clip::kHeaderBytes || size > clip::kHeaderBytes + clip::kChunkBytes)
    return;
  const auto events = owner_.ControllerEvents(remote_id);
  if (!events || events.get() != source || !events->DataAllowed()) return;
  const auto kind = clip::Read32(data), request = clip::Read32(data + 4);
  const bool hello = kind == clip::kHello && !request && size == clip::kHeaderBytes &&
                     clip::Read32(data + 8) == clip::kVersion && !clip::Read32(data + 12);
  std::shared_ptr<WebSession> session;
  std::string message;
  {
    std::lock_guard lock(web_sessions_mutex_);
    if (!events_enabled_.load(std::memory_order_relaxed)) return;
    auto found = web_sessions_.find(remote_id);
    if (hello) {
      // A new application handshake also invalidates unfinished writes from
      // an earlier channel on the same controller connection.
      session = std::make_shared<WebSession>();
      session->events = events;
      web_sessions_[remote_id] = session;
    } else {
      if (found == web_sessions_.end() || found->second->events.lock() != events) return;
      session = found->second;
    }
    if (!hello && kind != clip::kRead && kind != clip::kClear) {
      if (!session->ready.load(std::memory_order_acquire) ||
          kind != clip::kText || !request) return;
      message = session->assembler.Receive(std::string_view(data, size));
    }
  }
  if (hello) {
    if (!WebSessionActive(remote_id, session)) return;
    const auto ready = clip::Frame(clip::kReady, 0, clip::kVersion);
    if (owner_.SendControllerData(remote_id, ready.data(), ready.size(),
                                  clip::kStream) == 0)
      session->ready.store(true, std::memory_order_release);
    return;
  }
  if ((kind == clip::kRead || kind == clip::kClear) &&
      (!session->ready.load(std::memory_order_acquire) || !request ||
       size != clip::kHeaderBytes)) return;
  if (kind == clip::kRead) {
    const auto send = [this, remote_id, session](const std::string& frame) {
      return WebSessionActive(remote_id, session) &&
          owner_.SendControllerData(remote_id, frame.data(), frame.size(), clip::kStream) == 0;
    };
    if (!QueueRead([send, request](std::optional<std::string> text) {
      if (!text) send(clip::Frame(clip::kRejected, request));
      else if (text->empty()) send(clip::Frame(clip::kEmpty, request));
      else if (!clip::SendText(*text, request, 16 * 1024, send))
        send(clip::Frame(clip::kRejected, request));
    })) send(clip::Frame(clip::kRejected, request));
    return;
  }
  if (kind == clip::kClear) message = clip::Frame(clip::kText, request);
  if (message.empty()) return;
  const std::weak_ptr<WebSession> weak = session;
  auto allowed = [this, remote_id, weak] {
    return WebSessionActive(remote_id, weak.lock());
  };
  auto complete = [this, remote_id, request, allowed](bool applied) {
    if (!allowed()) return;
    const auto ack = clip::Frame(applied ? clip::kApplied : clip::kRejected, request);
    owner_.SendControllerData(remote_id, ack.data(), ack.size(), clip::kStream);
  };
  QueueRemoteText(message.data() + clip::kHeaderBytes,
                 message.size() - clip::kHeaderBytes, {},
                 std::move(complete), std::move(allowed));
}

int ClipboardController::SendToController(const std::string& remote_id,
                                          const std::string& text) {
  std::shared_ptr<WebSession> session;
  {
    std::lock_guard lock(web_sessions_mutex_);
    const auto found = web_sessions_.find(remote_id);
    if (found != web_sessions_.end()) session = found->second;
  }
  if (!session) return owner_.SendControllerData(
      remote_id, text.data(), text.size(), owner_.clipboard_label_.c_str());
  if (!session->ready.load(std::memory_order_acquire)) return 0;
  // Framing belongs to CrossDesk. Keep each complete packet within 16 KiB.
  return web_clipboard::SendText(text, 0, 16 * 1024,
      [this, &remote_id, &session](const std::string& frame) {
        return WebSessionActive(remote_id, session) &&
               owner_.SendControllerData(remote_id, frame.data(), frame.size(),
                                        web_clipboard::kStream) == 0;
      }) ? 0 : -1;
}

void ClipboardController::QueueRemoteText(const char* data, size_t size,
                                          const std::string& remote_id,
                                          std::function<void(bool)> complete,
                                          std::function<bool()> allowed) {
  if (!events_enabled_.load(std::memory_order_acquire)) {
    return;
  }
  if (!data || (size == 0 && !complete)) {
    return;
  }
  if (size > kMaxClipboardTextBytes) {
    LOG_WARN("Ignore oversized remote clipboard text: {} bytes", size);
    return;
  }
  if (std::memchr(data, '\0', size) != nullptr) {
    LOG_WARN("Ignore remote clipboard text containing an embedded NUL byte");
    return;
  }
  if (owner_.config_center_ && !owner_.config_center_->ClipboardReceiveAllowed()) {
    LOG_WARN("Blocked incoming clipboard text by policy");
    viewer::PolicyAuditRecord("clipboard_text", owner_.config_center_->ReceiveDirection());
    return;
  }

  LOG_INFO("clipboard receive: {} bytes remote={} recv_allowed={}",
           size, remote_id,
           owner_.config_center_ ? owner_.config_center_->ClipboardReceiveAllowed() : true);
  const auto session =
      remote_id.empty() ? nullptr : owner_.FindRemoteSession(remote_id);
  if (!remote_id.empty() && !session) return;
  if (session && !session->clipboard_allowed_.load()) {
    // Keep the newest remote value; ApplyPendingWrite defers it until the
    // viewer is focused again instead of silently losing the clipboard.
    LOG_INFO("clipboard receive deferred until focus: remote={}", remote_id);
  }
  const auto generation = session ? session->input_generation_.load() : 0;
  std::function<void(bool)> superseded;
  {
    std::lock_guard<std::mutex> lock(pending_mutex_);
    if (!events_enabled_.load(std::memory_order_relaxed)) {
      return;
    }
    // Only the newest clipboard value matters. Replacing it also bounds the
    // amount of memory a busy or malicious peer can queue.
    pending_remote_text_ = std::string(data, size);
    pending_remote_id_ = remote_id;
    pending_session_ = session;
    pending_generation_ = generation;
    superseded = std::move(pending_complete_);
    pending_complete_ = std::move(complete);
    pending_allowed_ = std::move(allowed);
  }
  if (superseded) superseded(false);

  SDL_Event event{};
  event.type = event_type_;
  if (event_type_ != 0 && !SDL_PushEvent(&event)) {
    // MainLoop also drains the pending value after its wait timeout.
    LOG_WARN("Failed to wake SDL loop for remote clipboard text: {}",
             SDL_GetError());
  }
}

bool ClipboardController::QueueRead(std::function<void(std::optional<std::string>)> complete) {
  {
    std::lock_guard lock(pending_mutex_);
    if (!events_enabled_.load() || pending_reads_.size() >= 32) return false;
    pending_reads_.push_back(std::move(complete));
  }
  SDL_Event event{};
  event.type = event_type_;
  if (event_type_) SDL_PushEvent(&event);
  return true;
}

void ClipboardController::ApplyPendingRemoteText() {
  if (owner_.config_center_ && !owner_.config_center_->ClipboardReceiveAllowed()) {
    return;
  }
  if (!events_enabled_.load(std::memory_order_acquire)) {
    return;
  }
  ApplyPendingWrite();
  ApplyPendingFiles();
  std::deque<std::function<void(std::optional<std::string>)>> reads;
  {
    std::lock_guard lock(pending_mutex_);
    reads.swap(pending_reads_);
  }
  if (!reads.empty()) {
    char* value = SDL_GetClipboardText();
    const std::optional<std::string> text = value ? std::optional<std::string>{value} : std::nullopt;
    SDL_free(value);
    for (auto& complete : reads) complete(text);
  }
}

void ClipboardController::ApplyPendingWrite() {
  std::optional<std::string> pending_text;
  std::string source_id;
  std::weak_ptr<gui_detail::RemoteSession> source_session;
  uint64_t generation = 0;
  std::function<void(bool)> complete;
  std::function<bool()> allowed;
  {
    std::lock_guard<std::mutex> lock(pending_mutex_);
    pending_text.swap(pending_remote_text_);
    source_id.swap(pending_remote_id_);
    source_session.swap(pending_session_);
    generation = pending_generation_;
    complete.swap(pending_complete_);
    allowed.swap(pending_allowed_);
  }
  if (!source_id.empty()) {
    auto props = owner_.FindRemoteSession(source_id);
    if (!props || props != source_session.lock() ||
        props->input_generation_.load() != generation) {
      LOG_INFO("clipboard apply dropped: remote={} session={} generation={}/{}",
               source_id, props != nullptr, generation,
               props ? props->input_generation_.load() : 0);
      if (complete) complete(false);
      return;
    }
    if (!props->clipboard_allowed_.load()) {
      LOG_INFO("clipboard apply deferred: remote={} allowed=false", source_id);
      // Focus moved away between receive and apply. Keep the pending value
      // for the next focus instead of dropping a legitimate copy.
      std::lock_guard lock(pending_mutex_);
      if (!pending_remote_text_ && pending_text) {
        pending_remote_text_ = std::move(*pending_text);
        pending_remote_id_ = source_id;
        pending_session_ = source_session;
        pending_generation_ = generation;
        pending_complete_ = std::move(complete);
        pending_allowed_ = std::move(allowed);
      } else if (complete) {
        complete(false);
      }
      return;
    }
  }
  if (!pending_text || (allowed && !allowed())) {
    if (complete) complete(false);
    return;
  }

  // Always apply remote writes: the local OS clipboard may have changed since
  // the last poll, even when the received text still matches last_text_.
  LOG_INFO("clipboard apply remote: {} bytes remote={}", pending_text->size(), source_id);
  const bool written = SetLocalTextWithoutSync(std::move(*pending_text));
  if (complete) complete(written);
}

bool ClipboardController::SetLocalTextWithoutSync(std::string text) {
  ClearFileOffer();
  if (!SDL_SetClipboardText(text.c_str())) {
    LOG_ERROR("Failed to write clipboard text: {}", SDL_GetError());
    return false;
  }

  // Record the write before SDL delivers its clipboard update event.
  last_text_ = std::move(text);
  ++clipboard_revision_;
  last_files_.clear(); local_files_ = false;
  deferred_file_session_.reset();
  SendLocalFiles(true);
  deferred_local_session_.reset();
  return true;
}

bool ClipboardController::HasLocalRecipient() {
  {
    std::shared_lock lock(owner_.remote_sessions_mutex_);
    for (const auto& [_, session] : owner_.remote_sessions_) {
      if (!session || !ConnectedViewer(*session)) continue;
      // A file offer can still be pasted after focus or control moves away.
      if (local_files_ || file_offer_ || session->clipboard_allowed_) return true;
      if (session->stream_window_open_ && session->last_focused_stream_ &&
          session->control_mouse_) return true;
    }
  }
  for (const auto& id : owner_.ConnectedControllers())
    if (owner_.IsAuthorizedController(id)) return true;
  return false;
}

void ClipboardController::OnFocusGained() {
  if (!events_enabled_.load(std::memory_order_acquire)) return;
  if (!HasLocalRecipient()) return;
#ifndef __OHOS__
  // File copies are normally made in Finder while the stream window is not
  // focused. The idle poll deliberately ignores clipboard updates without a
  // recipient, so the file list must be re-sampled here, exactly like text.
  auto file_snapshot = Clipboard::GetFiles();
  if (file_snapshot && !file_snapshot->empty()) {
    const bool changed = *file_snapshot != last_files_;
    sampled_change_ = Clipboard::ChangeCount();
    last_files_ = std::move(*file_snapshot);
    last_text_.clear();
    local_files_ = true;
    deferred_local_session_.reset();
    deferred_file_session_.reset();
    if (changed) ++clipboard_revision_;
    LOG_INFO("clipboard focus sync files: {} entries", last_files_.size());
    // Focus is the only reliable moment for a Finder copy: the stream was not
    // focused while the copy happened. Always publish the current offer instead
    // of relying on the (already consumed) change flag.
    SendLocalFiles(true);
    return;
  }
#endif
  char* value = SDL_GetClipboardText();
  if (!value) return;
  std::string text(value);
  SDL_free(value);
  if (text.empty() || text == last_text_) return;
  if (text.size() > kMaxClipboardTextBytes) return;
  LOG_INFO("clipboard focus sync: {} bytes", text.size());
  last_text_ = std::move(text);
  deferred_local_session_.reset();
  ++clipboard_revision_;
  SendToPeers(last_text_);
}

void ClipboardController::HandleLocalUpdate(LocalUpdate update) {
  if (!events_enabled_.load(std::memory_order_acquire)) return;
  if (!HasLocalRecipient()) {
    if (sampled_change_) {
      sampled_change_.reset();
      last_files_.clear();
      last_text_.clear();
      local_files_ = false;
      deferred_file_session_.reset();
      deferred_local_session_.reset();
      SendLocalFiles(true);
    }
    next_poll_ = {};
    return;
  }

  const auto now = std::chrono::steady_clock::now();
  if (update == LocalUpdate::Poll && now < next_poll_) return;
  uint64_t change = 0;
#ifndef __OHOS__
  change = Clipboard::ChangeCount();
#endif
  // SDL notifications and focus changes bypass the fallback delay. Backends
  // without a sequence number only resample occasionally for missed events.
  const auto poll_interval = change ? std::chrono::milliseconds(250) : std::chrono::seconds(2);
  next_poll_ = now + poll_interval;
  if (change && sampled_change_ == change) {
    if (local_files_) SendLocalFiles(false);
    else SendDeferredLocalText();
    return;
  }
  const bool baseline = !sampled_change_;
#ifndef __OHOS__
  if (file_offer_) {
    if (Clipboard::OwnsFileOffer(file_offer_->offer)) {
      sampled_change_ = change;
      return;
    }
    ClearFileOffer();
    ++clipboard_revision_;
  }
  auto snapshot = Clipboard::GetFiles();
  if (!snapshot) return;
  auto files = std::move(*snapshot);
  if (!files.empty()) {
    const bool changed = files != last_files_ || change != sampled_change_ ||
        (change == 0 && update == LocalUpdate::ExternalChange);
    sampled_change_ = change;
    if (changed) {
      if (!baseline) ++clipboard_revision_;
      last_files_ = std::move(files); last_text_.clear(); local_files_ = !baseline;
      deferred_local_session_.reset(); deferred_file_session_.reset();
    }
    if (!baseline) SendLocalFiles(changed);
    return;
  }
#endif
  if (!last_files_.empty()) {
    ++clipboard_revision_;
    last_files_.clear(); local_files_ = false; deferred_file_session_.reset();
    SendLocalFiles(true);
  }
  if (!SDL_HasClipboardText()) {
    sampled_change_ = change;
    if (!last_text_.empty()) ++clipboard_revision_;
    last_text_.clear();
    deferred_local_session_.reset();
    return;
  }

  char *clipboard_text = SDL_GetClipboardText();
  if (!clipboard_text) {
    LOG_WARN("Failed to read local clipboard text: {}", SDL_GetError());
    return;
  }

  std::string text(clipboard_text);
  SDL_free(clipboard_text);
  sampled_change_ = change;
  if (text == last_text_) {
    SendDeferredLocalText();
    return;
  }

  // Record the value before sending. Duplicate SDL notifications and a
  // remote write of the same value must not create a clipboard feedback loop.
  LOG_INFO("clipboard local update: {} bytes baseline={} change={} send_allowed={}",
           text.size(), baseline, change,
           owner_.config_center_ ? owner_.config_center_->ClipboardSendAllowed() : true);
  last_text_ = std::move(text);
  deferred_local_session_.reset();
  if (baseline) return;
  ++clipboard_revision_;
  if (last_text_.empty()) return;
  if (last_text_.size() > kMaxClipboardTextBytes) {
    LOG_WARN("Ignore oversized local clipboard text: {} bytes", last_text_.size());
    return;
  }

  SendToPeers(last_text_);
}

void ClipboardController::SendDeferredLocalText() {
  const auto session = deferred_local_session_.lock();
  if (!session) {
    return;
  }
  if (owner_.config_center_ && !owner_.config_center_->ClipboardSendAllowed()) {
    return;
  }

  std::shared_lock lock(owner_.remote_sessions_mutex_);
  const auto current = owner_.remote_sessions_.find(session->remote_id_);
  if (current == owner_.remote_sessions_.end() || current->second != session ||
      !ConnectedViewer(*session) ||
      !session->stream_window_open_ || !session->last_focused_stream_ ||
      !session->control_mouse_) {
    deferred_local_session_.reset();
    return;
  }
  if (!session->clipboard_allowed_.load()) {
    return;
  }

  const int ret = MiniRtcSendReliableDataFrame(
      session->peer_, last_text_.data(), last_text_.size(),
      session->clipboard_label_.c_str());
  if (ret != 0) {
    LOG_WARN("Failed to send deferred clipboard data, ret={}", ret);
    return;
  }
  deferred_local_session_.reset();
}

int ClipboardController::SendToPeers(const std::string &text) {
  LOG_INFO("clipboard send: {} bytes policy={} sessions={}",
           text.size(),
           owner_.config_center_ ? owner_.config_center_->ClipboardSendAllowed() : true,
           owner_.remote_sessions_.size());
  if (owner_.config_center_ && !owner_.config_center_->ClipboardSendAllowed()) {
    LOG_WARN("Blocked outgoing clipboard text by policy");
    viewer::PolicyAuditRecord("clipboard_text", owner_.config_center_->SendDirection());
    return 0;
  }
  std::shared_lock lock(owner_.remote_sessions_mutex_);
  for (const auto &[remote_id, props] : owner_.remote_sessions_) {
    if (!props || !ConnectedViewer(*props)) {
      continue;
    }
    if (!props->clipboard_allowed_.load()) {
      // Copying in another local app temporarily releases keyboard control.
      // Keep this copy for the same selected stream, without sharing it with
      // background windows or DeskHub previews.
      if (props->stream_window_open_ && props->last_focused_stream_ && props->control_mouse_) {
        deferred_local_session_ = props;
      }
      continue;
    }

    LOG_INFO("clipboard send peer={} allowed={} focused={} control={} label={}",
             remote_id, props->clipboard_allowed_.load(),
             props->last_focused_stream_.load(), props->control_mouse_,
             props->clipboard_label_);
    const int ret =
        MiniRtcSendReliableDataFrame(props->peer_, text.data(), text.size(),
                              props->clipboard_label_.c_str());
    if (ret != 0) {
      LOG_WARN("Failed to send clipboard data, ret={}", ret);
      return ret;
    }
  }

  lock.unlock();
  for (const auto& id : owner_.ConnectedControllers()) {
    const int ret = SendToController(id, text);
    if (ret != 0) return ret;
  }

  return 0;
}

} // namespace crossdesk
