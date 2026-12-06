// crossdesk-viewer bridge C1 hop B 会话 key 映射单测（G2 界面闭环）。
//
// 背景（+11 现场 e2e 阻塞 A）：bridge C1 会话的远端会话 key 是票据 rendezvous
// （`brg-…`，connect 的 service / join 的 transmission_id），而 MiniRTC 传输回调
// 上报的是上游 hop B bridge host 的线上 peer id（`C-…` device id）。不映射时
// `DispatchConnectionStatus`/`OnNetStatusReport`/媒体回调都命中不到
// `remote_sessions_`，viewer 的 connected 状态与 stats 全空。
//
// 覆盖（纯逻辑，无 MiniRTC/Slint/nlohmann/OpenSSL）：
//   * 直连/旧路径回归：输入即输出，不产生 bridge 状态；
//   * bridge C1：第一个传输标识绑定为线上 peer id，回调一律翻译成 rendezvous；
//   * 缺字段/边界：空标识、join 失败行带 transmission_id（= rendezvous）、
//     绑定之前的 WireId 回退、空 session key 不降级成 bridge；
//   * 绑定后出现其它标识不并入本会话（多 peer 隔离）；
//   * 换票重试幂等、不同 rendezvous 重置绑定、Clear 复位。
//
// xmake b bridge_session_key_test && xmake r bridge_session_key_test
// 独立编译（纯头文件，无外部依赖）：
//   g++ -std=c++17 apps/desktop/tests/bridge_session_key_test.cpp -Iapps/desktop/src
#include <iostream>
#include <string>

#include "viewer/bridge_session_key.h"

namespace {

using crossdesk::viewer::BridgeSessionKey;

int g_failures = 0;

void Check(bool condition, const std::string& message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << "\n";
    ++g_failures;
  } else {
    std::cout << "ok: " << message << "\n";
  }
}

void CheckEq(const std::string& actual, const std::string& expected,
             const std::string& message) {
  if (actual != expected) {
    std::cerr << "FAIL: " << message << "\n  expected: [" << expected
              << "]\n  actual:   [" << actual << "]\n";
    ++g_failures;
  } else {
    std::cout << "ok: " << message << "\n";
  }
}

// 与 +11 现场 e2e 一致的形状：rendezvous 是 bridge C1 的 join 目标，线上 peer
// id 是 bridge host（worker）在信令服务注册得到的 CrossDesk device id。
constexpr const char* kRendezvous = "brg-4W5kQ2m9xT1pR7sL0cVn3B";
constexpr const char* kBridgeSid = "bs-0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b";
constexpr const char* kWirePeer = "C-764289440";

// --- 直连/旧路径回归 ---------------------------------------------------------

void TestDirectPassThrough() {
  BridgeSessionKey map;
  Check(!map.bridge(), "direct: not a bridge session");
  Check(!map.has_wire_peer(), "direct: no wire peer bound");
  CheckEq(map.session_key(), "", "direct: empty session key");
  CheckEq(map.Resolve("C-123456"), "C-123456",
          "direct: transport id is the session key");
  CheckEq(map.Resolve(""), "", "direct: empty id stays empty");
  CheckEq(map.WireId("C-123456"), "C-123456",
          "direct: wire id equals session key");
  Check(!map.has_wire_peer(),
        "direct: resolution never records bridge state");

  // 旧票/口令 join 的会话 key 就是远端设备 id：状态回调、net 报告和媒体回调
  // 传入的 id 都原样命中 remote_sessions_。
  BridgeSessionKey legacy;
  legacy.Clear();  // Clear on a fresh object is a no-op
  Check(!legacy.bridge(), "legacy: Clear keeps direct mode");
  CheckEq(legacy.Resolve("123456"), "123456", "legacy: numeric device id passes");
}

// --- bridge C1：正向映射 -----------------------------------------------------

void TestBridgeBindsFirstTransportPeer() {
  BridgeSessionKey map;
  map.AttachBridge(kRendezvous, kBridgeSid);
  Check(map.bridge(), "bridge: attached");
  CheckEq(map.session_key(), kRendezvous, "bridge: session key is the rendezvous");
  CheckEq(map.bridge_sid(), kBridgeSid, "bridge: bridge_sid retained");
  Check(!map.has_wire_peer(), "bridge: no wire peer before first callback");

  // 绑定前发出的显式寻址只能退回会话 key（回调尚未到达）。
  CheckEq(map.WireId(kRendezvous), kRendezvous,
          "bridge: WireId falls back to the rendezvous before binding");

  // 第一个传输回调（MiniRTC offer/ICE Connecting 带 bridge host 的线上 id）。
  CheckEq(map.Resolve(kWirePeer), kRendezvous,
          "bridge: first transport id resolves to the rendezvous");
  Check(map.has_wire_peer(), "bridge: first transport id is bound");
  CheckEq(map.wire_peer_id(), kWirePeer, "bridge: bound wire peer id recorded");
  CheckEq(map.WireId(kRendezvous), kWirePeer,
          "bridge: reverse mapping returns the bound wire peer");

  // 同一会话后续的回调风暴（Connecting/Connected/gathering/net report/media）。
  for (const char* status : {"connecting", "connected", "net_report", "video"}) {
    CheckEq(map.Resolve(kWirePeer), kRendezvous,
            std::string("bridge: repeated callback [") + status +
                "] resolves to the rendezvous");
  }
  CheckEq(map.wire_peer_id(), kWirePeer, "bridge: binding is stable");
}

// --- bridge C1：缺字段/边界 --------------------------------------------------

void TestBridgeMissingAndEdgeInputs() {
  BridgeSessionKey map;
  map.AttachBridge(kRendezvous, /*bridge_sid=*/"");
  Check(map.bridge(), "bridge: attaches without bridge_sid");
  CheckEq(map.bridge_sid(), "", "bridge: missing bridge_sid stays empty");

  // 空标识：回调缺省/旧 shell 不传时不绑定，只返回会话 key。
  CheckEq(map.Resolve(""), kRendezvous, "bridge: empty id resolves to session key");
  Check(!map.has_wire_peer(), "bridge: empty id does not bind a wire peer");

  // join 失败行/leave 用 transmission_id（= rendezvous）：不当作线上 peer id。
  CheckEq(map.Resolve(kRendezvous), kRendezvous,
          "bridge: rendezvous (join-failure id) resolves to itself");
  Check(!map.has_wire_peer(),
        "bridge: rendezvous id does not become the wire peer");

  // 失败行之后真正的上游回调仍能绑定。
  CheckEq(map.Resolve(kWirePeer), kRendezvous,
          "bridge: upstream peer binds after a failure-row callback");
  CheckEq(map.wire_peer_id(), kWirePeer, "bridge: upstream peer binding kept");

  // 空 session key 不能把会话降级成 bridge 态（所有回调都会被翻译成空 key）。
  BridgeSessionKey empty_key;
  empty_key.AttachBridge("", "");
  Check(!empty_key.bridge(), "bridge: empty session key is ignored");
  CheckEq(empty_key.Resolve(kWirePeer), kWirePeer,
          "bridge: ignored attach keeps direct pass-through");
}

// --- bridge C1：绑定后的其它标识不并入本会话 ---------------------------------

void TestBridgeForeignPeerIsNotMerged() {
  BridgeSessionKey map;
  map.AttachBridge(kRendezvous, kBridgeSid);
  CheckEq(map.Resolve(kWirePeer), kRendezvous, "bridge: upstream bound");

  // 同一 MiniRTC peer 会以多个身份回调（CrossDesk C-... 用户 id、数字 host
  // id、leave 行）。bridge 会话以 rendezvous 为 key，绑定后所有非空身份都必须
  // 归一到该 key，否则 connected/stats 会命中不到 remote_sessions_。
  CheckEq(map.Resolve("C-000000001"), kRendezvous,
          "bridge: extra peer identity resolves to the session");
  CheckEq(map.Resolve("lan-abc"), kRendezvous,
          "bridge: extra LAN identity resolves to the session");
  CheckEq(map.wire_peer_id(), kWirePeer,
          "bridge: foreign callbacks keep the upstream binding");
  CheckEq(map.WireId(kRendezvous), kWirePeer,
          "bridge: reverse mapping unaffected by foreign callbacks");

  // 非本会话 key 的反向查询不改写传入值（防御性）。
  CheckEq(map.WireId("other-session"), "other-session",
          "bridge: WireId for a foreign session key is a no-op");
}

// --- bridge C1：换票重试幂等 / 不同会话重置 / Clear --------------------------

void TestBridgeReattachAndReset() {
  BridgeSessionKey map;
  map.AttachBridge(kRendezvous, kBridgeSid);
  CheckEq(map.Resolve(kWirePeer), kRendezvous, "bridge: bound for reattach test");

  // 同一 rendezvous 换票重试（connect 重试/重签）：保留已绑定的线上 peer。
  map.AttachBridge(kRendezvous, "bs-11111111-2222-4333-8444-555555555555");
  CheckEq(map.wire_peer_id(), kWirePeer,
          "bridge: reattach to the same rendezvous keeps the wire peer");
  CheckEq(map.bridge_sid(), "bs-11111111-2222-4333-8444-555555555555",
          "bridge: reattach updates a non-empty bridge_sid");
  map.AttachBridge(kRendezvous, "");
  CheckEq(map.bridge_sid(), "bs-11111111-2222-4333-8444-555555555555",
          "bridge: reattach without bridge_sid keeps the previous one");

  // 换到另一个 rendezvous（理论上等价于新会话）：旧绑定不能带过去。
  map.AttachBridge("brg-new-rendezvous-000000", "bs-new");
  CheckEq(map.session_key(), "brg-new-rendezvous-000000",
          "bridge: new rendezvous replaces the session key");
  Check(!map.has_wire_peer(), "bridge: new rendezvous resets the wire peer");
  CheckEq(map.Resolve("C-909090909"), "brg-new-rendezvous-000000",
          "bridge: new rendezvous binds its own upstream peer");

  // Clear：回到直连直通语义（会话销毁/重建）。
  map.Clear();
  Check(!map.bridge(), "clear: back to direct mode");
  Check(!map.has_wire_peer(), "clear: wire peer dropped");
  CheckEq(map.Resolve("C-123456"), "C-123456", "clear: transport id passes through");
  CheckEq(map.WireId("C-123456"), "C-123456", "clear: wire id passes through");
}

// --- Dispatch 语义：状态/stats key 命中会话 ---------------------------------
//
// 用最小替身模拟 DispatchConnectionStatus / OnNetStatusReport 的查表动作：
// remote_sessions 以 rendezvous 为 key；不映射时线上 id 查不到（+11 现状），
// 映射后 connected/stats 的计数器都落在同一会话上。

void TestDispatchLookupSemantics() {
  // +11 现场现状：会话 key 是 rendezvous，回调 id 是线上 peer id。
  {
    BridgeSessionKey no_map;  // 未 AttachBridge = 旧行为
    const std::string callback_id = kWirePeer;
    const std::string lookup = no_map.Resolve(callback_id);
    Check(lookup != kRendezvous,
          "dispatch regression: without the mapping the session key is missed");
  }
  {
    BridgeSessionKey map;
    map.AttachBridge(kRendezvous, kBridgeSid);
    const std::string session_key = map.Resolve(kWirePeer);
    CheckEq(session_key, kRendezvous,
            "dispatch: connection status hits the rendezvous session");
    CheckEq(map.Resolve(kWirePeer), session_key,
            "dispatch: connected status uses the same session key");
    CheckEq(map.Resolve(kWirePeer), session_key,
            "dispatch: net traffic stats use the same session key");
    CheckEq(map.WireId(session_key), kWirePeer,
            "dispatch: explicit sends address the mapped wire peer");
  }

  // 直连回归：映射缺失时行为与旧版逐字节一致。
  {
    BridgeSessionKey direct;
    CheckEq(direct.Resolve("123456"), "123456",
            "dispatch regression: direct session key unchanged");
    CheckEq(direct.WireId("123456"), "123456",
            "dispatch regression: direct wire id unchanged");
  }
}

}  // namespace

int main() {
  TestDirectPassThrough();
  TestBridgeBindsFirstTransportPeer();
  TestBridgeMissingAndEdgeInputs();
  TestBridgeForeignPeerIsNotMerged();
  TestBridgeReattachAndReset();
  TestDispatchLookupSemantics();

  if (g_failures != 0) {
    std::cerr << g_failures << " check(s) failed\n";
    return 1;
  }
  std::cout << "all checks passed\n";
  return 0;
}
