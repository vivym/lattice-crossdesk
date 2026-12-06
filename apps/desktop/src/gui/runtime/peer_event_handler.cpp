#include "runtime/peer_event_handler.h"

#include <SDL3/SDL_timer.h>
#include <remote_action.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "device_controller.h"
#include "file_transfer.h"
#include "localization.h"
#include "platform.h"
#include "platform/video_renderer.h"
#include "rd_log.h"
#include "rendering/video_frame_diagnostics.h"
#include "runtime/gui_runtime.h"
#include "screen_capturer.h"
#include "viewer/bridge_admission.h"
#include "viewer/bridge_row.h"
#include "viewer/device_id_file.h"
#if defined(__linux__) && !defined(__OHOS__)
#include "platform/linux/headless/headless_console.h"
#endif

#if _WIN32
#include "interactive_state.h"
#include "service_host.h"
#endif

namespace crossdesk {
namespace {

#if defined(_WIN32)
constexpr HostPlatform kClientPlatform = HostPlatform::Windows;
#elif defined(__APPLE__)
constexpr HostPlatform kClientPlatform = HostPlatform::MacOS;
#elif defined(__OHOS__)
constexpr HostPlatform kClientPlatform = HostPlatform::HarmonyOS;
#elif (defined(__linux__) && !defined(__OHOS__))
constexpr HostPlatform kClientPlatform = HostPlatform::Linux;
#else
constexpr HostPlatform kClientPlatform = HostPlatform::Unknown;
#endif

}  // namespace

std::string PeerEventHandler::ConnectionKey(const char* id, size_t size) const {
  if (auto session = direct_.lock()) return session->key;
  if (direct_bound_) return std::string{};
  const std::string transport_id = id != nullptr ? std::string(id, size) : std::string{};
  if (!bridge_key_enabled_.load(std::memory_order_acquire)) return transport_id;
  std::lock_guard lock(bridge_key_mutex_);
  // bridge C1：会话以票据 rendezvous 为 key。第一个传输回调把 bridge host 的
  // 线上 peer id 绑定到会话；之后所有回调都按 rendezvous 查 remote_sessions_
  // （连接状态机、stats、媒体/数据回调和流窗口共用同一个 key）。
  const bool unbound = !bridge_key_.has_wire_peer();
  const std::string session_key = bridge_key_.Resolve(transport_id);
  if (unbound && bridge_key_.has_wire_peer()) {
    // 只含公开 ID：不打印票据/cnf 证据/会话密钥。
    LOG_INFO(
        "viewer: bridge C1 session rendezvous=[{}] mapped to transport peer "
        "[{}] (bridge_sid=[{}]); connected/stats follow the session key",
        bridge_key_.session_key(), bridge_key_.wire_peer_id(),
        bridge_key_.bridge_sid());
  }
  return session_key;
}

std::string PeerEventHandler::WireId(const std::string& key) const {
  if (auto session = direct_.lock()) return session->remote_id;
  if (!bridge_key_enabled_.load(std::memory_order_acquire)) return key;
  std::lock_guard lock(bridge_key_mutex_);
  return bridge_key_.WireId(key);
}

void PeerEventHandler::AttachBridgeSession(const std::string& session_key,
                                           const std::string& bridge_sid) {
  if (session_key.empty()) return;
  std::lock_guard lock(bridge_key_mutex_);
  bridge_key_.AttachBridge(session_key, bridge_sid);
  bridge_key_enabled_.store(bridge_key_.bridge(), std::memory_order_release);
}

bool PeerEventHandler::IsBridgeSession() const {
  return bridge_key_enabled_.load(std::memory_order_acquire);
}

std::string PeerEventHandler::BridgeSessionKey() const {
  if (!bridge_key_enabled_.load(std::memory_order_acquire)) return {};
  std::lock_guard lock(bridge_key_mutex_);
  return bridge_key_.session_key();
}

std::string PeerEventHandler::BridgeSid() const {
  if (!bridge_key_enabled_.load(std::memory_order_acquire)) return {};
  std::lock_guard lock(bridge_key_mutex_);
  return bridge_key_.bridge_sid();
}

std::string PeerEventHandler::TransportPeerId() const {
  if (!bridge_key_enabled_.load(std::memory_order_acquire)) return {};
  std::lock_guard lock(bridge_key_mutex_);
  return bridge_key_.wire_peer_id();
}

bool PeerEventHandler::DataAllowed() const {
  if (!direct_bound_) return true;
  auto session = direct_.lock();
  return session && session->authorized && !session->closing;
}

void PeerEventHandler::SendClientInfo(MiniRtcPeerPtr* peer,
                                      const std::string& client_id) {
  if (!peer) {
    return;
  }

  const nlohmann::json message = {{"type", "client_info"},
                                  {"version", CROSSDESK_VERSION},
                                  {"platform", HostPlatformName(kClientPlatform)}};
  const std::string payload = message.dump();
  if (PeerSendSignalMessage(peer, payload.data(), payload.size()) != 0) {
    LOG_WARN("Failed to report client information");
  }
}

PeerEventHandler::PeerEventHandler(GuiRuntime& owner) : owner_(owner) {
  owner_.transfers_.Connected(this, "");
  // C4 bridge admission (contracts/bridge-ticket.md §6.3): load the control
  // plane admission public key once at startup so a missing/unusable key is a
  // loud, fail-closed condition instead of a silent bypass on the first join.
  const auto admission = viewer::EnsureAdmissionBootstrap();
  if (!admission.enforce) {
    LOG_WARN(
        "Bridge admission enforcement is disabled "
        "(CROSSDESK_BRIDGE_ADMISSION_ENFORCE); bridge joins are accepted "
        "without C4 (degraded)");
    if (!admission.keys_loaded && !admission.pubkey_file.empty()) {
      LOG_WARN("Bridge admission key file {} is unusable: {}",
               admission.pubkey_file, admission.error);
    }
  } else if (!admission.keys_loaded) {
    LOG_ERROR(
        "Bridge admission is enforced but unusable ({}); bridge-mode joins "
        "will be rejected",
        admission.error);
  } else {
    LOG_INFO("Bridge admission enabled (key file: {})", admission.pubkey_file);
  }
}

int PeerEventHandler::FilterIncomingJoinForAdmission(const char* message, size_t size,
                                                     char* response, size_t capacity) {
  auto* verifier = viewer::DefaultAdmissionVerifier();
  if (!verifier) return 0;
  const int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
  const auto filter = viewer::FilterIncomingJoinSignal(
      message, size, std::string(owner_.client_id_), *verifier, now, response, capacity);
  if (filter.handle_result == 0) {
    if (filter.admission.degraded) {
      LOG_WARN(
          "Bridge join accepted without C4: enforcement is disabled "
          "(degraded, audit=bridge.admission.degraded)");
    } else if (filter.bridge_join) {
      LOG_INFO(
          "Bridge admission accepted: audit=bridge.admission.accept "
          "transmission=[{}] jti_prefix=[{}]",
          filter.admission.transmission_id, filter.admission.jti_prefix);
    }
    return 0;
  }
  // Fail closed: the join is consumed before MiniRTC can build the session and
  // a token-free rejection is reported to the signal server.
  LOG_WARN(
      "Bridge admission rejected: audit=bridge.admission.reject code={} "
      "reason={} transmission=[{}] user=[{}] jti_prefix=[{}]",
      filter.admission.error_code, filter.admission.reason,
      filter.admission.transmission_id, filter.admission.user_id,
      filter.admission.jti_prefix);
  if (filter.handle_result < 0) {
    LOG_ERROR(
        "Bridge admission rejection reply cannot be delivered; failing closed");
    return -1;
  }
  return filter.handle_result;
}

int PeerEventHandler::OnSignalExchange(MiniRtcSignalExchangeStage stage, const char* message,
    size_t size, char* response, size_t capacity, void* user_data) {
  auto* handler = static_cast<PeerEventHandler*>(user_data);
  if (!handler || !message) return -1;
  auto callback = handler->EnterCallback();
  if (!callback) return -1;
  if (stage == MiniRtcSignalExchangeStage::IncomingMessage) {
    // The container-side C4 admission hook runs before MiniRTC's internal
    // handling of the join: a rejected bridge join is consumed here (no peer,
    // no media) instead of being negotiated and torn down later. It runs even
    // while the device-login exchange is pending so no join path can bypass it.
    const int admission =
        handler->FilterIncomingJoinForAdmission(message, size, response, capacity);
    if (admission != 0) return admission;
    if (!handler->device_login_.Pending()) return 0;
  }
  try {
    return handler->device_login_.Exchange(stage,
        nlohmann::json::parse(message, message + size),
        handler->owner_.trusted_devices_.get(), response, capacity);
  } catch (const std::exception&) {
    LOG_ERROR("Device login protocol or identity unavailable");
    return -1;
  }
}

void PeerEventHandler::OnSignalMessage(const char* message, size_t size,
                                       void* user_data) {
  auto* handler = static_cast<PeerEventHandler*>(user_data);
  if (!handler) return;
  auto callback = handler->EnterCallback();
  if (!callback) return;
  GuiRuntime* runtime = &handler->owner_;
  if (!message || size == 0) {
    return;
  }
  std::string s(message, size);
  auto j = nlohmann::json::parse(s, nullptr, false);
  if (j.is_discarded() || !j.contains("type") || !j["type"].is_string()) {
    return;
  }
  std::string type = j["type"].get<std::string>();
  // hop B bridge 行（bridge-ticket.md §3.4 末/§5.2）：bridge 模式下信令可能
  // 携带 `bridge` 对象或标记。viewer 只做诊断消费：不把行内容当授权依据、
  // 不改变 join/媒体行为；旧消息（无 `bridge` 键）完全跳过。
  {
    viewer::BridgeSignalRow bridge_row;
    const auto bridge_state = viewer::ReadBridgeSignalRow(j, &bridge_row);
    if (bridge_state == viewer::BridgeSignalRowState::kAccepted) {
      LOG_INFO(
          "viewer: bridge signal row accepted [type={}] bridge_sid=[{}] "
          "bridge_host=[{}] worker_id=[{}] target_machine=[{}]",
          type, bridge_row.bridge_sid, bridge_row.bridge_host,
          bridge_row.worker_id, bridge_row.target_machine);
    } else if (bridge_state == viewer::BridgeSignalRowState::kInvalid) {
      LOG_WARN("viewer: ignoring invalid bridge signal row [type={}]: {}", type,
               bridge_row.reason);
    }
  }
#ifdef _WIN32
  if (runtime->unattended_host_ && runtime->local_host_ &&
      (type == "presence" || type == "presence_update" ||
       type == "announcements" || type == "announcements_changed"))
    runtime->local_host_->Send({{"op", "signal"}, {"message", s}});
#endif
  if (type == "join_delivery") {
    const auto props = runtime->FindRemoteSession(j.value("transmission_id", ""));
    if (props && !props->closing_) props->connection_auth_.Delivery(j.value("status", "") == "received");
    return;
  }
  if (type == "user_join_transmission" && j.contains("status") &&
      j["status"] == "failed" && j.contains("transmission_id") &&
      j["transmission_id"].is_string()) {
    const auto props = runtime->FindRemoteSession(j["transmission_id"].get<std::string>());
    if (props && !props->closing_) {
      props->connection_auth_.Rejected(j);
      // bridge-ticket.md §11.2：C1 失败对客户端只暴露粗粒度 code；TICKET_*/
      // CNF_* 是终态（重试必须换新票），日志保留 code 便于壳/运维分类。
      // 不含票据正文/cnf 证据。
      std::string error_code;
      if (j.contains("error_code") && j["error_code"].is_string()) {
        error_code = j["error_code"].get<std::string>();
      }
      const bool ticket_failure =
          error_code.rfind("TICKET_", 0) == 0 ||
          error_code.rfind("CNF_", 0) == 0 ||
          error_code.rfind("BRIDGE_", 0) == 0 ||
          error_code.rfind("bridge_", 0) == 0;
      if (ticket_failure) {
        LOG_WARN("viewer: join rejected code={} (new ticket required)",
                 error_code);
      }
    }
  } else if (type == "announcements_changed") {
    runtime->announcements_.Refresh(j.contains("reset_pages") && j["reset_pages"] == true);
  } else if (type == "announcements") {
    runtime->announcements_.Receive(j);
  } else if (type == "presence") {
    if (j.contains("devices") && j["devices"].is_array()) {
      for (auto& dev : j["devices"]) {
        if (!dev.is_object()) {
          continue;
        }
        if (!dev.contains("id") || !dev["id"].is_string()) {
          continue;
        }
        if (!dev.contains("online") || !dev["online"].is_boolean()) {
          continue;
        }
        std::string id = dev["id"].get<std::string>();
        bool online = dev["online"].get<bool>();
        runtime->device_presence_cache_.SetOnline(id, online);
        {
          std::lock_guard<std::mutex> lock(
              runtime->pending_presence_probe_mutex_);
          if (runtime->pending_presence_probe_ &&
              runtime->pending_presence_remote_id_ == id) {
            runtime->pending_presence_result_ready_ = true;
            runtime->pending_presence_online_ = online;
          }
        }
      }
    }
  } else if (type == "presence_update") {
    if (j.contains("id") && j["id"].is_string() && j.contains("online") &&
        j["online"].is_boolean()) {
      std::string id = j["id"].get<std::string>();
      bool online = j["online"].get<bool>();
      if (!id.empty()) {
        runtime->device_presence_cache_.SetOnline(id, online);
        {
          std::lock_guard<std::mutex> lock(
              runtime->pending_presence_probe_mutex_);
          if (runtime->pending_presence_probe_ &&
              runtime->pending_presence_remote_id_ == id) {
            runtime->pending_presence_result_ready_ = true;
            runtime->pending_presence_online_ = online;
          }
        }
      }
    }
  } else if (type == "change_password") {
    std::lock_guard<std::mutex> lock(runtime->password_change_mutex_);
    if (!runtime->password_change_pending_) {
      LOG_WARN("Ignore unexpected password change response");
      return;
    }

    if (!j.contains("request_id") || !j["request_id"].is_string() ||
        j["request_id"].get<std::string>() !=
            runtime->pending_password_change_request_id_) {
      LOG_WARN("Ignore password change response with unexpected request id");
      return;
    }

    if (j.contains("user_id") && j["user_id"].is_string()) {
      const std::string response_user_id = j["user_id"].get<std::string>();
      if (!response_user_id.empty() &&
          response_user_id != runtime->client_id_) {
        LOG_WARN("Ignore password change response for unexpected device");
        return;
      }
    }

    runtime->password_change_succeeded_ =
        j.contains("status") && j["status"].is_string() &&
        j["status"].get<std::string>() == "success";
    runtime->password_change_error_ =
        j.contains("reason") && j["reason"].is_string()
            ? j["reason"].get<std::string>()
            : "Password change failed";
    // A rejected replay cannot tell us whether the original request committed.
    runtime->password_change_result_uncertain_ = runtime->password_change_recovery_ &&
                                                !runtime->password_change_succeeded_;
    runtime->password_change_result_ready_ = true;
  }
}

void PeerEventHandler::OnSignalStatus(MiniRtcSignalStatus status, const char* user_id,
                                      size_t user_id_size, void* user_data) {
  using RecoveryAction = GuiRuntime::CredentialRecoveryAction;
  auto* handler = static_cast<PeerEventHandler*>(user_data);
  if (!handler) return;
  auto callback = handler->EnterCallback();
  if (!callback) return;
  GuiRuntime* runtime = &handler->owner_;

  std::string client_id(user_id, user_id_size);
  if (client_id == runtime->client_id_) {
    runtime->announcements_.SetConnected(status == MiniRtcSignalStatus::MiniRtcSignalConnected);
    runtime->signal_status_ = status;
    runtime->device_presence_cache_.SetSignalConnected(
        status == MiniRtcSignalStatus::MiniRtcSignalConnected);
    if (MiniRtcSignalStatus::MiniRtcSignalConnecting == status) {
      runtime->signal_connected_ = false;
    } else if (MiniRtcSignalStatus::MiniRtcSignalConnected == status) {
      runtime->signal_connected_ = true;
      runtime->need_to_send_recent_connections_ = true;
      LOG_INFO("Connected to signal server");
      // A successful login while the automatic stale-cache recovery is pending
      // means the re-registration assigned a new device id. The UI thread logs
      // it, re-arms the single-retry budget and clears the manual-reset hint.
      const bool reregistered =
          runtime->device_reset_in_flight_.exchange(false);
      if (reregistered) {
        runtime->device_registration_succeeded_pending_.store(true);
      }
      // Any successful login ends the rejected-identity episode: a manual
      // registration the user started, or a server whose device database was
      // restored, must not keep the "register a new device id" hint visible.
      runtime->device_manual_reset_required_ = false;
      // 托管主机把信令注册得到的 CrossDesk 设备 ID 输出给 lattice-agent。
      // 非托管客户端/没有设备 ID 时 PublishDeviceId 是空操作。
      if (runtime->client_id_[0] != '\0') {
        std::string error;
        const bool published =
            viewer::PublishDeviceId(runtime->client_id_, &error);
        if (!published && !error.empty()) {
          LOG_WARN("Cannot publish CrossDesk device id: {}", error);
        } else if (published && reregistered) {
          LOG_INFO("Published the re-registered device id {} to {}",
                   runtime->client_id_, viewer::DeviceIdFilePath());
        }
      }
      SendClientInfo(runtime->peer_, client_id);
      std::lock_guard<std::mutex> lock(runtime->password_change_mutex_);
      if (runtime->credential_recovery_in_progress_) {
        if (!handler->device_login_.UsedPassword()) {
          runtime->credential_recovery_action_ = RecoveryAction::ResumePending;
        } else if (runtime->credential_recovery_attempt_pending_) {
          runtime->credential_recovery_action_ = RecoveryAction::PromotePending;
        } else {
          runtime->credential_recovery_action_ = RecoveryAction::ClearPending;
        }
      }
    } else if (MiniRtcSignalStatus::MiniRtcSignalFailed == status) {
      runtime->signal_connected_ = false;
      if (handler->device_login_.IdentityRejected()) {
        // The server rejected the cached device identity (its device database
        // was rebuilt). The UI thread performs the one automatic cache reset.
        runtime->device_identity_rejected_pending_.store(true);
      } else if (runtime->device_reset_in_flight_.load()) {
        // The single automatic retry did not authenticate; the UI thread
        // stops retrying and asks for a manual reset.
        runtime->device_retry_failed_pending_.store(true);
      }
      std::lock_guard<std::mutex> lock(runtime->password_change_mutex_);
      if (runtime->credential_recovery_in_progress_ &&
          runtime->credential_recovery_attempt_pending_) {
        runtime->credential_recovery_action_ = RecoveryAction::RetryActive;
      }
    } else if (MiniRtcSignalStatus::MiniRtcSignalClosed == status) {
      runtime->signal_connected_ = false;
    } else if (MiniRtcSignalStatus::MiniRtcSignalReconnecting == status) {
      runtime->signal_connected_ = false;
    } else if (MiniRtcSignalStatus::MiniRtcSignalServerClosed == status) {
      runtime->signal_connected_ = false;
    } else if (MiniRtcSignalStatus::MiniRtcSignalTlsCertError == status) {
      runtime->signal_connected_ = false;
    }
  } else {
    if (client_id.rfind("C-", 0) != 0) {
      return;
    }

    std::string remote_id(client_id.begin() + 2, client_id.end());
    auto props = runtime->FindRemoteSession(remote_id);
    if (!props) return;
    props->signal_status_ = status;
    if (MiniRtcSignalStatus::MiniRtcSignalConnecting == status) {
      props->signal_connected_ = false;
    } else if (MiniRtcSignalStatus::MiniRtcSignalConnected == status) {
      props->signal_connected_ = true;
      LOG_INFO("Connected to signal server");
      SendClientInfo(props->peer_, client_id);
    } else if (MiniRtcSignalStatus::MiniRtcSignalFailed == status) {
      props->signal_connected_ = false;
    } else if (MiniRtcSignalStatus::MiniRtcSignalClosed == status) {
      props->signal_connected_ = false;
    } else if (MiniRtcSignalStatus::MiniRtcSignalReconnecting == status) {
      props->signal_connected_ = false;
    } else if (MiniRtcSignalStatus::MiniRtcSignalServerClosed == status) {
      props->signal_connected_ = false;
    } else if (MiniRtcSignalStatus::MiniRtcSignalTlsCertError == status) {
      props->signal_connected_ = false;
    }
  }
}

void PeerEventHandler::OnConnectionStatus(MiniRtcConnectionStatus status,
                                          const char* user_id, size_t size,
                                          void* context) {
  auto* handler = static_cast<PeerEventHandler*>(context);
  if (!handler) return;
  if (handler->direct_bound_) {
    auto callback = handler->EnterCallback();
    if (callback)
      if (auto session = handler->direct_.lock()) session->Status(status);
    return;
  }
  DispatchConnectionStatus(status, user_id, size, context);
}

void PeerEventHandler::DispatchConnectionStatus(MiniRtcConnectionStatus status,
                                                const char* user_id,
                                                const size_t user_id_size,
                                                void* user_data) {
  auto* handler = static_cast<PeerEventHandler*>(user_data);
  if (!handler) return;
  auto callback = handler->EnterCallback();
  if (!callback) return;
  GuiRuntime* runtime = &handler->owner_;

  std::string remote_id = handler->ConnectionKey(user_id, user_id_size);
  const bool disconnected = status == MiniRtcConnectionStatus::MiniRtcConnectionDisconnected ||
                            status == MiniRtcConnectionStatus::MiniRtcConnectionFailed ||
                            status == MiniRtcConnectionStatus::MiniRtcConnectionClosed;
  if (status == MiniRtcConnectionStatus::MiniRtcConnectionConnected)
    runtime->transfers_.Connected(handler, remote_id);
  else if (disconnected)
    runtime->transfers_.Cancel(handler, remote_id);
  std::shared_ptr<GuiRuntime::RemoteSession> props;
  {
    std::shared_lock lock(runtime->remote_sessions_mutex_);
    auto it = runtime->remote_sessions_.find(remote_id);
    if (it != runtime->remote_sessions_.end()) {
      props = it->second;
    }
  }

  if (!props) {
    if (status == MiniRtcConnectionStatus::MiniRtcConnectionConnected) {
      if (!runtime->BeginControllerTrust(remote_id, handler)) return;
      runtime->BeginDisplayResolutionStartup(remote_id, handler);
    } else {
      runtime->ForgetControllerTrust(remote_id, handler);
      std::lock_guard lock(runtime->display_resolution_commands_mutex_);
      std::erase_if(runtime->display_resolution_commands_, [&](const auto& request) {
        return request.remote_id == remote_id;
      });
      runtime->initial_display_resolutions_.erase(remote_id);
    }
#ifdef _WIN32
    if (runtime->unattended_host_) {
      std::lock_guard lock(runtime->local_host_state_mutex_);
      if (status == MiniRtcConnectionStatus::MiniRtcConnectionConnecting ||
          status == MiniRtcConnectionStatus::MiniRtcConnectionGathering) {
        // Keep early host info across negotiation callbacks. A new negotiation
        // for an admitted ID must discard the previous session's capabilities.
        auto& info = runtime->local_controller_info_[remote_id];
        if (info.contains("epoch")) info.clear();
      } else if (status == MiniRtcConnectionStatus::MiniRtcConnectionConnected) {
        auto& info = runtime->local_controller_info_[remote_id];
        if (!info.contains("epoch")) info["epoch"] = ++runtime->next_controller_epoch_;
      } else if (disconnected) {
        runtime->local_controller_info_.erase(remote_id);
      }
    }
#endif
  }

  if (props) {
    runtime->is_client_mode_ = true;
    props->connection_status_.store(status);
    if (status != MiniRtcConnectionStatus::MiniRtcConnectionConnecting && status != MiniRtcConnectionStatus::MiniRtcConnectionGathering)
      props->connection_auth_.Complete();

    switch (status) {
      case MiniRtcConnectionStatus::MiniRtcConnectionConnected: {
        runtime->ResetRemoteServiceStatus(*props);
        {
          std::lock_guard lock(props->remote_cursor_state_mutex_);
          props->remote_cursor_state_ = {};
          props->remote_cursor_state_received_ = false;
          props->cursor_presentation_ = {};
        }
        {
          const auto msg = runtime->BuildHostInformation(true,
              runtime->remote_resolutions_.Get(props->device_preference_key_));
          const int ret =
              MiniRtcSendReliableDataFrame(props->peer_, msg.data(), msg.size(),
                                    runtime->control_data_label_.c_str());
          if (ret != 0) {
            LOG_WARN("Host information send failed, ret={}", ret);
          }
        }

        // Bridge sessions currently do not reliably deliver the host's first
        // host_info frame: it is sent before the viewer has registered the
        // control_data stream on hop B. Both ends of Lattice's bridge are this
        // CrossDesk fork, so enable the v2 file-clipboard and browser
        // capabilities here instead of silently leaving file paste disabled.
        // Direct/LAN sessions keep using the host_info handshake below.
        if (handler->IsBridgeSession()) {
          runtime->transfers_.SetBrowserSupport(handler, props->remote_id_, true);
          runtime->clipboard_.SetFileSupport(props->remote_id_, handler, true);
          // The first host_info frame is lost on hop B, so the live-video
          // settings capability would stay false and the settings panel would
          // be permanently disabled. Both ends are this CrossDesk fork; ask
          // for the current settings once the session is established.
          {
            std::lock_guard lock(props->video_settings_mutex_);
            props->video_settings_supported_ = true;
            ++props->video_settings_.request_id;
            props->video_settings_pending_ = true;
            props->video_settings_request_tick_ = SDL_GetTicks();
            RemoteAction settings{};
            settings.type = ControlType::video_settings;
            settings.vs = props->video_settings_;
            const auto message = settings.to_json();
            MiniRtcSendReliableDataFrame(
                handler->IsDirect() ? handler->DirectPeer() : props->peer_,
                message.data(), message.size(),
                props->control_data_label_.c_str());
          }
        }
        props->connection_established_ = true;
        props->was_connected_ = true;
        // viewer stats: 记录本次连接开始时刻（steady clock 毫秒），供 uptime。
        // 只在真正的断开后重新计时，重复的 Connected 回调不会重置起点。
        if (props->connected_at_ms_.load() == 0) {
          props->connected_at_ms_.store(
              std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::steady_clock::now().time_since_epoch())
                  .count());
        }
        props->recent_connection_dirty_ = true;
        break;
      }
      case MiniRtcConnectionStatus::MiniRtcConnectionDisconnected:
      case MiniRtcConnectionStatus::MiniRtcConnectionFailed:
      case MiniRtcConnectionStatus::MiniRtcConnectionClosed: {
        runtime->keyboard_.ReleaseRemotePressedKeys(remote_id,
                                                    "connection_closed");
        props->connection_established_ = false;
        {
          std::lock_guard lock(props->remote_version_mutex_);
          props->remote_host_info_received_ = false;
          props->remote_app_version_.clear();
          props->remote_platform_ = HostPlatform::Unknown;
          props->remote_update_dismissed_ = false;
        }
        props->net_traffic_stats_.Reset();
        props->received_video_stats_.Reset();
        // 断开后 uptime 归零；重连时以新的 Connected 回调重新计时。
        props->connected_at_ms_.store(0);
        {
          std::lock_guard lock(props->gallery_frame_mutex_);
          props->gallery_video_latency_->Reset();
          props->gallery_frame_timing_ = {};
        }
        props->traversal_mode_ = MiniRtcTraversalMode::MiniRtcTraversalUnknown;
        props->enable_mouse_control_ = false;
        props->preview_subscription_supported_ = false;
        props->preview_resolution_supported_ = false;
        props->preview_fps15_supported_ = false;
        props->high_frame_rate_supported_ = false;
        props->preview_bandwidth_supported_ = false;
        props->preview_needs_sync_ = true;
        props->audio_allowed_ = false;
        props->clipboard_allowed_ = false;
        runtime->ResetRemoteServiceStatus(*props);
        {
          std::lock_guard lock(props->video_settings_mutex_);
          props->confirmed_frame_rate_ = {};
          props->applied_video_settings_.accepted = false;
          props->video_settings_supported_ = false;
          props->video_settings_pending_ = false;
          props->video_settings_failed_ = false;
        }
        {
          std::lock_guard lock(props->display_resolution_mutex_);
          props->display_resolution_ = {};
        }
        {
          std::lock_guard lock(props->remote_cursor_state_mutex_);
          props->remote_cursor_state_ = {};
          props->remote_cursor_state_received_ = false;
          props->cursor_presentation_ = {};
        }

        std::shared_ptr<std::vector<unsigned char>> native_snapshot;
        int native_snapshot_width = 0;
        int native_snapshot_height = 0;
        bool needs_native_snapshot = false;
        {
          std::lock_guard<std::mutex> lock(props->video_frame_mutex_);
          needs_native_snapshot =
              !props->thumbnail_frame_ || props->thumbnail_frame_->empty();
        }
        if (needs_native_snapshot &&
            runtime->config_center_->IsSaveRemotePreviews()) {
          auto native_renderer = props->GetVideoRenderer();
          auto snapshot = std::make_shared<std::vector<unsigned char>>();
          if (native_renderer &&
              native_renderer->CopyLatestNv12(remote_id, snapshot.get(),
                                              &native_snapshot_width,
                                              &native_snapshot_height)) {
            native_snapshot = std::move(snapshot);
          }
        }
        {
          std::lock_guard<std::mutex> lock(props->video_frame_mutex_);
          LogVideoFrameDiagnostics(props->remote_id_, props->video_latency_->Reset());
          props->video_frame_timing_ = {};
          props->front_frame_.reset();
          props->back_frame_.reset();
          if (native_snapshot &&
              (!props->thumbnail_frame_ || props->thumbnail_frame_->empty())) {
            props->thumbnail_frame_ = std::move(native_snapshot);
            props->thumbnail_width_ = native_snapshot_width;
            props->thumbnail_height_ = native_snapshot_height;
          }
          props->video_width_ = 0;
          props->video_height_ = 0;
          props->video_size_ = 0;
          props->render_rect_dirty_ = true;
          props->stream_cleanup_pending_ = true;
        }
        auto native_renderer = props->GetVideoRenderer();
        if (native_renderer) {
          native_renderer->DiscardStream(remote_id);
        }
        runtime->NotifyVideoFrameReady(*props);

        if (status == MiniRtcConnectionStatus::MiniRtcConnectionClosed) {
          props->remote_close_pending_.store(true, std::memory_order_release);
        }

        break;
      }
      default:
        break;
    }
  } else {
    runtime->is_client_mode_ = false;
    if (disconnected) {
      runtime->HandleServerControllerDisconnected(remote_id, "connection_closed");
      return;
    }
    {
      std::unique_lock lock(runtime->connection_status_mutex_);
      if (status == MiniRtcConnectionStatus::MiniRtcConnectionConnected) {
        const auto previous = runtime->connection_status_.find(remote_id);
        if (previous == runtime->connection_status_.end() || previous->second != status)
          runtime->preview_subscriptions_.Remove(remote_id);
        runtime->disconnect_lock_.Connected(remote_id);
        // Local privacy requires explicit desktop capability. Host info may
        // arrive before Connected; consume that saved capability here.
        const bool automatic_enable = runtime->privacy_sessions_.Connected(
            remote_id, runtime->config_center_->IsEnablePrivacyScreen());
        runtime->ApplyPrivacyAdmission(automatic_enable);
      }
      runtime->connection_status_[remote_id] = status;
      runtime->incoming_controllers_changed_ = true;
      if (status == MiniRtcConnectionStatus::MiniRtcConnectionConnected)
        runtime->remote_input_.Connect(remote_id);
#if _WIN32
      runtime->windows_rdp_handoff_connected_->store(std::any_of(
          runtime->connection_status_.begin(), runtime->connection_status_.end(),
          [](const auto& entry) { return entry.second == MiniRtcConnectionStatus::MiniRtcConnectionConnected; }),
          std::memory_order_relaxed);
#endif
      runtime->devices_.OnControllerConnectionsChanged();
    }

    if (status == MiniRtcConnectionStatus::MiniRtcConnectionConnected) {
#if _WIN32
      runtime->last_windows_service_status_tick_ = 0;
#endif
      // The bridge's first host_info frame is lost in both directions before
      // the control stream is attached. Both hops are this CrossDesk fork, so
      // enable the v2 file-clipboard and browser capabilities on the host side
      // too; otherwise the host receives the clipboard-file offer but has no
      // FileSession and silently drops it.
      if (handler->IsBridgeSession()) {
        runtime->transfers_.SetBrowserSupport(handler, remote_id, true);
        runtime->clipboard_.SetFileSupport(remote_id, handler, true);
      }
      if (!runtime->managed_host_frontend_ || handler->IsDirect())
        runtime->AnnounceHostCapabilities(remote_id);

      runtime->is_server_mode_ = true;
      runtime->devices_.StartSpeakerCapturer();
      runtime->remote_client_id_ = remote_id;
      if (!runtime->managed_host_frontend_ || handler->IsDirect())
        runtime->start_mouse_controller_ = true;
    }
  }
}

void PeerEventHandler::OnNetStatusReport(
    const char* client_id, size_t client_id_size, MiniRtcTraversalMode mode,
    const MiniRtcNetTrafficStats* net_traffic_stats, const char* user_id,
    const size_t user_id_size, void* user_data) {
  auto* handler = static_cast<PeerEventHandler*>(user_data);
  if (!handler) return;
  auto callback = handler->EnterCallback();
  if (!callback) return;
  GuiRuntime* runtime = &handler->owner_;

  if (const char* at_pos = handler->IsDirect() ? nullptr : strchr(client_id, '@');
      at_pos && strchr(user_id, '-') == nullptr) {
    const std::string id(client_id, at_pos - client_id);
    const std::string password(at_pos + 1);

    bool is_self_hosted = runtime->config_center_->IsSelfHosted();

    if (is_self_hosted) {
      memset(&runtime->client_id_, 0, sizeof(runtime->client_id_));
      strncpy(runtime->client_id_, id.c_str(), sizeof(runtime->client_id_) - 1);
      runtime->client_id_[sizeof(runtime->client_id_) - 1] = '\0';

      memset(&runtime->password_saved_, 0, sizeof(runtime->password_saved_));
      strncpy(runtime->password_saved_, password.c_str(),
              sizeof(runtime->password_saved_) - 1);
      runtime->password_saved_[sizeof(runtime->password_saved_) - 1] = '\0';

      memset(&runtime->self_hosted_id_, 0, sizeof(runtime->self_hosted_id_));
      strncpy(runtime->self_hosted_id_, client_id,
              sizeof(runtime->self_hosted_id_) - 1);
      runtime->self_hosted_id_[sizeof(runtime->self_hosted_id_) - 1] = '\0';

      LOG_DEBUG("Use self-hosted client id [{}] and save to cache file", id);

      runtime->settings_.PersistSelfHostedIdentity(client_id);
    } else {
      memset(&runtime->client_id_, 0, sizeof(runtime->client_id_));
      strncpy(runtime->client_id_, id.c_str(), sizeof(runtime->client_id_) - 1);
      runtime->client_id_[sizeof(runtime->client_id_) - 1] = '\0';

      memset(&runtime->password_saved_, 0, sizeof(runtime->password_saved_));
      strncpy(runtime->password_saved_, password.c_str(),
              sizeof(runtime->password_saved_) - 1);
      runtime->password_saved_[sizeof(runtime->password_saved_) - 1] = '\0';

      memset(&runtime->client_id_with_password_, 0,
             sizeof(runtime->client_id_with_password_));
      strncpy(runtime->client_id_with_password_, client_id,
              sizeof(runtime->client_id_with_password_) - 1);
      runtime
          ->client_id_with_password_[sizeof(runtime->client_id_with_password_) -
                                     1] = '\0';

      LOG_DEBUG("Use client id [{}] and save id into cache file", id);
      runtime->settings_.Save();
    }
#if defined(__linux__) && !defined(__OHOS__)
    HeadlessConsole::Instance().SetIdentity(id + "@" + password);
#endif
  }

  std::string remote_id = handler->ConnectionKey(user_id, user_id_size);
  auto props = runtime->FindRemoteSession(remote_id);
  if (!props) {
    bool report_codecs = false;
    {
      std::shared_lock lock(runtime->connection_status_mutex_);
      const auto status = runtime->connection_status_.find(remote_id);
      report_codecs = runtime->codec_status_controllers_.count(remote_id) != 0 &&
          status != runtime->connection_status_.end() &&
          status->second == MiniRtcConnectionStatus::MiniRtcConnectionConnected;
    }
    if (net_traffic_stats && report_codecs) {
      RemoteAction action{};
      action.type = ControlType::video_codec_status;
      std::snprintf(action.vcs.encoder, sizeof(action.vcs.encoder), "%.*s",
                    static_cast<int>(sizeof(net_traffic_stats->video_encoder)),
                    net_traffic_stats->video_encoder);
      const auto message = action.to_json();
      // Report only to this controller, after releasing the status lock.
      runtime->SendControllerData(remote_id, message.data(), message.size(),
                                  runtime->control_data_label_.c_str());
    }
    return;
  }
  if (props->traversal_mode_ != mode) {
    props->net_traffic_stats_.ResetLatency();
    props->traversal_mode_ = mode;
    LOG_INFO("Net mode: [{}]", int(props->traversal_mode_.load()));
  }

  if (!net_traffic_stats) {
    return;
  }

  // only display client side net status if connected to itself
  if (!(runtime->peer_reserved_ && !strstr(client_id, "C-"))) {
    props->net_traffic_stats_.Store(*net_traffic_stats);
  }
}
std::string GuiRuntime::BuildHostInformation(bool advertise_trust,
    const std::vector<DisplayResolutionPreference>& preferences) {
  auto action = MakeHostInformation(GetHostName(), devices_.host_display_list(),
      UserSessionFeaturesAvailable(), CROSSDESK_VERSION, kClientPlatform);
  action.display_resolutions = QueryHostDisplayResolutions();
  action.preferred_display_resolutions = preferences;
  action.i.supports_video_settings = true;
  action.i.supports_high_frame_rate = ScreenCapturer::kSupportsHighFrameRate;
  action.i.supports_video_codec_status = true;
  action.i.supports_text_input = devices_.SupportsTextInput();
  action.i.supports_native_touch = devices_.SupportsNativeTouch();
  action.i.supports_relative_mouse = HostSupportsRelativeMouse();
  action.i.supports_deskhub_preview = true;
  action.i.supports_deskhub_resolution = true;
  action.i.supports_deskhub_fps15 = true;
  action.i.supports_deskhub_bandwidth = true;
  action.i.supports_file_browser = UserSessionFeaturesAvailable();
#ifndef __OHOS__
  action.i.supports_file_clipboard = UserSessionFeaturesAvailable();
  action.i.file_clipboard_version = action.i.supports_file_clipboard ? 2 : 0;
#endif
  for (std::size_t i = 0; i < action.i.display_num; ++i)
    LOG_INFO("Local display [{}:{}]", i + 1, action.i.display_list[i]);
  auto message = action.to_json();
  FreeRemoteAction(action);
  auto information = nlohmann::json::parse(message);
  // Older desktop builds advertise native directory RPC, but their Web
  // control router cannot carry it. Negotiate the Web route independently.
  information["host_info"]["supports_web_file_browser"] = UserSessionFeaturesAvailable();
  if (advertise_trust) information["device_trust_version"] = 1;
  return information.dump();
}

void GuiRuntime::AnnounceHostCapabilities(const std::string& id) {
  const auto message = BuildHostInformation();
  const int ret = SendControllerData(id, message.data(), message.size(), control_data_label_.c_str());
  if (ret != 0) LOG_WARN("Host information send failed, ret={}", ret);
}

}  // namespace crossdesk
