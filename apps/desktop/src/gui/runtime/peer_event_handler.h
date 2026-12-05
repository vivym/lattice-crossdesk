/*
 * @Author: DI JUNKUN
 * @Date: 2026-09-04
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _PEER_EVENT_HANDLER_H_
#define _PEER_EVENT_HANDLER_H_

#include <atomic>
#include <cstddef>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "minirtc.h"
#include "runtime/session_lifecycle.h"
#include "runtime/device_login.h"
#include "viewer/bridge_session_key.h"

namespace crossdesk {

class GuiRuntime;
namespace lan {
struct Session;
}

// Adapts MiniRTC C callbacks to the GUI runtime.
class PeerEventHandler {
public:
  explicit PeerEventHandler(GuiRuntime &owner);

  void BindDirect(const std::shared_ptr<lan::Session>& session) {
    direct_ = session;
    direct_bound_ = true;
  }
  std::string ConnectionKey(const char* id, size_t size) const;
  std::string WireId(const std::string& key) const;
  // bridge C1 hop B（contracts/bridge-ticket.md §3）：viewer 会话以票据
  // rendezvous 为 key，MiniRTC 传输回调上报的却是上游 bridge host 的线上
  // peer id。`session_key` = connect 的 service（rendezvous），第一个传输
  // 回调会把线上 id 绑定到它；之后 ConnectionKey()/WireId() 双向翻译。
  // 直连/旧路径不调用（默认直通，行为不变）。
  void AttachBridgeSession(const std::string& session_key,
                           const std::string& bridge_sid);
  bool IsBridgeSession() const;
  std::string BridgeSessionKey() const;
  std::string BridgeSid() const;
  // 已绑定的线上 peer id；第一个传输回调到达前为空。
  std::string TransportPeerId() const;
  bool DataAllowed() const;
  DeviceLogin& Login() { return device_login_; }
  bool IsDirect() const { return direct_bound_; }
  void SetDirectPeer(MiniRtcPeerPtr* peer) { direct_peer_ = peer; }
  MiniRtcPeerPtr* DirectPeer() const { return direct_peer_; }
  void FlushEarlyData();
  void ApplyConnectionStatus(MiniRtcConnectionStatus status, const std::string& id) {
    DispatchConnectionStatus(status, id.data(), id.size(), this);
  }
  bool StopAcceptingIfIdle() { return callbacks_.StopAcceptingIfIdle(); }
  void StopAccepting() { callbacks_.StopAccepting(); }
  bool IsActive() const { return callbacks_.IsActive(); }
  auto EnterCallback() { return callbacks_.Enter(); }
  void Deactivate() { callbacks_.Close(); }

  static void OnReceiveVideoBuffer(const MiniRtcVideoFrame *video_frame,
                                   const char *user_id, size_t user_id_size,
                                   const char *src_id, size_t src_id_size,
                                   void *user_data);
  static void OnReceiveAudioBuffer(const char *data, size_t size,
                                   const char *user_id, size_t user_id_size,
                                   const char *src_id, size_t src_id_size,
                                   void *user_data);
  static void OnReceiveDataBuffer(const char *data, size_t size,
                                  const char *user_id, size_t user_id_size,
                                  const char *src_id, size_t src_id_size,
                                  void *user_data);
  static void OnSignalStatus(MiniRtcSignalStatus status, const char *user_id,
                             size_t user_id_size, void *user_data);
  static void OnSignalMessage(const char *message, size_t size,
                              void *user_data);
  static int OnSignalExchange(MiniRtcSignalExchangeStage stage, const char* message,
                              size_t size, char* response, size_t capacity,
                              void* user_data);
  static void OnConnectionStatus(MiniRtcConnectionStatus status, const char *user_id,
                                 size_t user_id_size, void *user_data);
  static void OnNetStatusReport(const char *client_id, size_t client_id_size,
                                MiniRtcTraversalMode mode,
                                const MiniRtcNetTrafficStats *net_traffic_stats,
                                const char *user_id, size_t user_id_size,
                                void *user_data);

private:
  static void DispatchConnectionStatus(MiniRtcConnectionStatus status, const char* id,
                                       size_t size, void* context);
  static void SendClientInfo(MiniRtcPeerPtr* peer, const std::string& client_id);
  // C4 bridge admission (contracts/bridge-ticket.md §6.3). Returns 0 to hand the
  // signal to MiniRTC, a positive reply length to consume the join and send a
  // rejection to the signal server, or -1 to fail closed when the rejection
  // cannot be delivered.
  int FilterIncomingJoinForAdmission(const char* message, size_t size, char* response,
                                     size_t capacity);
  bool QueueEarlyData(const char* data, size_t size, const char* label,
                      size_t label_size);
  std::weak_ptr<lan::Session> direct_;
  bool direct_bound_ = false;
  MiniRtcPeerPtr* direct_peer_ = nullptr;
  std::mutex early_data_mutex_;
  std::vector<std::string> early_data_;
  size_t early_data_bytes_ = 0;
  // bridge C1 hop B：会话 key（C1 rendezvous）与线上 peer id 的映射。传输回调
  // 来自解码/网络等多个线程，读多写少（只在第一次绑定时改），用互斥量串行化。
  // 非 bridge 会话只读一个原子标志，不拿锁（直连/托管主机路径零改动）。
  std::atomic<bool> bridge_key_enabled_{false};
  mutable std::mutex bridge_key_mutex_;
  mutable viewer::BridgeSessionKey bridge_key_;

  GuiRuntime& owner_;
  DeviceLogin device_login_;
  gui_detail::SessionCallbackGate callbacks_;
};

} // namespace crossdesk

#endif
