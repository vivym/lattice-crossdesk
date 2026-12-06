// crossdesk-viewer: bridge C1 hop B 的 viewer 会话 key 映射（G2 界面闭环）
//
// 直连（aud=crossdesk-host / 旧票）：join 的 transmission_id 就是远端设备 id，
// MiniRTC 传输回调里的 user/peer id 与会话 key 相同，不需要映射，旧行为不变。
//
// bridge C1（aud=crossdesk-bridge，contracts/bridge-ticket.md §3）：viewer 用
// 控制面 C1 票据的 rendezvous（`brg-…`，即控制 socket `connect` 的 service /
// 票据 machine）作为会话 key（`remote_sessions_`、连接状态机、`stats`、流窗口、
// 历史记录都以它为准）；但 MiniRTC 的传输回调上报的是上游 hop B bridge host 的
// **线上 peer id**（bridge worker 登录信令后由服务端分配的 CrossDesk 设备 id，
// `C-…`）。该线上 id 不在票据里（票据只有 bridge_host `bh-…`、worker_id
// `w-…` 这类公开 ID），只能在第一个传输回调到达时绑定。
//
// 本类只做纯映射（无 MiniRTC/nlohmann/线程依赖），由 `PeerEventHandler` 持锁
// 调用；独立单测见 apps/desktop/tests/bridge_session_key_test.cpp。
#ifndef CROSSDESK_VIEWER_BRIDGE_SESSION_KEY_H_
#define CROSSDESK_VIEWER_BRIDGE_SESSION_KEY_H_

#include <string>

namespace crossdesk::viewer {

// 一次远端会话（一个 MiniRTC peer）的传输标识 <-> 会话 key 映射状态。
//
// 一个 RemoteSession 拥有一个 PeerEventHandler 和一个 MiniRTC peer：viewer 是
// join 的 guest，一个 peer 只与一个上游 peer（直连=host 设备 / bridge C1=
// bridge host）建立传输，因此“每会话一条线上 peer 绑定”足够，且不同会话之间
// 不会互相串味。
class BridgeSessionKey {
 public:
  // 直连/旧路径：清掉 bridge 状态，输入即输出。
  void Clear();

  // bridge C1 hop B：session_key 是票据 rendezvous（= `connect` 的 service），
  // bridge_sid 是控制面分配的公开桥会话 ID（只用于诊断/日志）。重复 Attach
  // 同一个 session_key（换票重试、同一会话多次 connect）是幂等的：保留已经
  // 绑定的线上 peer id，只更新非空的 bridge_sid。
  void AttachBridge(std::string session_key, std::string bridge_sid);

  bool bridge() const { return bridge_; }
  const std::string& session_key() const { return session_key_; }
  const std::string& bridge_sid() const { return bridge_sid_; }
  // 已绑定的线上 peer id（bridge host 的 CrossDesk 设备 id）；未绑定为空。
  const std::string& wire_peer_id() const { return wire_peer_id_; }
  bool has_wire_peer() const { return !wire_peer_id_.empty(); }

  // 把一个 MiniRTC 传输回调里的远端标识翻译成 `remote_sessions_` 的 key。
  //
  // 直连：原样返回，永不记录状态。
  // bridge：
  //   * 空标识 -> 会话 key，不绑定（本轮回调不改变映射）；
  //   * 标识 == 会话 key（join 失败行/leave 可能直接带 transmission_id） ->
  //     会话 key，不绑定；
  //   * 首次出现的新标识 -> 绑定为线上 peer id，返回会话 key；
  //   * 已绑定的标识 -> 会话 key；
  //   * 绑定之后出现的**其它**标识 -> 原样返回。它不是本会话的上游 peer，
  //     不能并进本会话（否则多 peer 场景会把别人的媒体/数据算到本会话上）；
  //     调用方按普通远端 id 查找不到会话时忽略该回调即可（旧行为）。
  std::string Resolve(const std::string& transport_id);

  // 反向映射：向本会话的传输 peer 显式发数据（MiniRtc*FrameToPeer /
  // MiniRtcDisconnectPeerConnection / 会话路由）时用的线上 id。
  // 直连：会话 key（= 线上 id）。
  // bridge：已绑定则返回线上 peer id；尚未收到任何传输回调时退回会话 key
  // （此时没有更准确的标识；bridge C1 的首个回调在 ICE 协商前就会到达）。
  std::string WireId(const std::string& session_key) const;

 private:
  bool bridge_ = false;
  std::string session_key_;
  std::string bridge_sid_;
  std::string wire_peer_id_;
};

inline void BridgeSessionKey::Clear() {
  bridge_ = false;
  session_key_.clear();
  bridge_sid_.clear();
  wire_peer_id_.clear();
}

inline void BridgeSessionKey::AttachBridge(std::string session_key,
                                           std::string bridge_sid) {
  // connect 的 service 非空是既有前置条件；空 key 不允许把会话变成 bridge 态
  // （否则所有回调都会被翻译成空 key）。
  if (session_key.empty()) return;
  if (bridge_ && session_key_ == session_key) {
    if (!bridge_sid.empty()) bridge_sid_ = std::move(bridge_sid);
    return;
  }
  bridge_ = true;
  session_key_ = std::move(session_key);
  bridge_sid_ = std::move(bridge_sid);
  wire_peer_id_.clear();
}

inline std::string BridgeSessionKey::Resolve(const std::string& transport_id) {
  if (!bridge_) return transport_id;
  if (transport_id.empty() || transport_id == session_key_) return session_key_;
  if (wire_peer_id_.empty()) wire_peer_id_ = transport_id;
  // One RemoteSession owns one MiniRTC peer, but MiniRTC reports several
  // identities for that same peer (CrossDesk C-... user id, numeric host id,
  // leave rows). Once this session is bound, every non-empty callback identity
  // belongs to it and must resolve to the rendezvous key; otherwise status /
  // stats callbacks miss remote_sessions_ and connected never flips.
  return session_key_;
}

inline std::string BridgeSessionKey::WireId(
    const std::string& session_key) const {
  if (!bridge_ || session_key != session_key_) return session_key;
  return wire_peer_id_.empty() ? session_key : wire_peer_id_;
}

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_BRIDGE_SESSION_KEY_H_
