// crossdesk-viewer: 票据 PoP 的会话密钥与签名原文
// 直连票：contracts/ticket.md §2/§4（v1 canonical）
// bridge C1 票：contracts/bridge-ticket.md §3.6/§10.1（v2 canonical）
#ifndef CROSSDESK_VIEWER_POP_KEY_H_
#define CROSSDESK_VIEWER_POP_KEY_H_

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace crossdesk::viewer {

// 签名原文的协议前缀（bridge-ticket.md §10.1）。UTF-8、单个 \n 分隔、末尾
// 不加换行；验证方按票据的 aud 选择 canonical。
//   aud=crossdesk-host（v1）：
//     "lattice-pop-v1\n<jti>\n<machine>\n<cnf_ts>"
//   aud=crossdesk-bridge（v2，C1）：
//     "lattice-pop-bridge-v1\n<jti>\n<machine>\n<bridge_sid>\n"
//     "<target_machine>\n<cnf_ts>"
inline constexpr char kPopProtocolDomain[] = "lattice-pop-v1";
inline constexpr char kPopBridgeProtocolDomain[] = "lattice-pop-bridge-v1";

// 票据 aud（bridge-ticket.md §3.1、§10.1）。bridge 模式的 C1 票使用
// aud=crossdesk-bridge + v2 canonical；直连票保持 aud=crossdesk-host + v1。
inline constexpr char kTicketAudienceDirect[] = "crossdesk-host";
inline constexpr char kTicketAudienceBridge[] = "crossdesk-bridge";

// 票据路径：直连（v1 PoP）或 bridge hop B（C1 / v2 PoP）。
enum class TicketMode { kDirect = 0, kBridge = 1 };

// 会话级 Ed25519 密钥。viewer 进程启动时生成，只存在于内存：不落盘、
// 不导出私钥、不跨进程复用。每次启动一把钥，退出即随进程清除。
class PopSessionKey {
 public:
  static PopSessionKey& Instance();

  // 32 字节公钥的 base64url（RFC 4648 §5，无填充），供控制 socket
  // hello 返回给壳去取票据（cnf.x）。
  const std::string& PublicKeyBase64Url() const;

  // 对 canonical 原文做 Ed25519 签名；返回 64 字节签名的 base64url（无填充）。
  // 失败返回空字符串并写 error。
  std::string SignText(const std::string& text, std::string* error) const;

 private:
  PopSessionKey();
  ~PopSessionKey();
  PopSessionKey(const PopSessionKey&) = delete;
  PopSessionKey& operator=(const PopSessionKey&) = delete;

  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// 在 viewer 启动时显式生成会话密钥（失败写 error）。控制 socket 起来之前调用。
bool InitializePopSessionKey(std::string* error);

// 当前 Unix 秒，用作 cnf_ts。
int64_t PopNowUnixSeconds();

// v1 canonical 签名原文（UTF-8，\n 分隔，末尾无换行）。直连票/C3 兼容路径，
// 字节序列与既有实现完全一致。
std::string BuildPopCanonicalString(const std::string& jti,
                                    const std::string& machine,
                                    int64_t cnf_ts);

// v2 canonical 签名原文（bridge-ticket.md §3.6）：把 bridge_sid 与
// target_machine 一起签进原文，使票被投到别的 bridge 会话/容器时验签失败。
std::string BuildPopCanonicalStringV2(const std::string& jti,
                                      const std::string& machine,
                                      const std::string& bridge_sid,
                                      const std::string& target_machine,
                                      int64_t cnf_ts);

// 冻结 ID 形状（bridge-ticket.md §1.2）。viewer 只用它们做本地 fail fast，
// 不作为信任判据；服务端/bridge 才是校验方。
bool IsRendezvousId(const std::string& value);    // `brg-` + 22 base64url
bool IsBridgeHostId(const std::string& value);    // `bh-` + 16 lowercase hex
bool IsBridgeSid(const std::string& value);       // `bs-` + UUIDv4（小写）
bool IsWorkerId(const std::string& value);        // `w-` + 8 lowercase hex
bool IsTargetMachineId(const std::string& value); // CrossDesk device id（数字）

// JWT payload 中与 PoP 相关的声明。只解码、不验签：票据的签发者、授权与
// 时效由控制面/信令服务端校验，viewer 只用它们构造签名原文、决定 canonical
// 与做本地一致性检查。
struct PopTicketClaims {
  TicketMode mode = TicketMode::kDirect;
  // 票据 aud；旧票可能没有该声明（按直连 v1 处理，保持旧行为）。
  std::string aud;
  std::string jti;
  // 直连票 = CrossDesk device id；bridge C1 票 = rendezvous id（join 目标）。
  std::string machine;
  int64_t exp = 0;  // 0 表示票据未携带 exp

  // 以下仅 aud=crossdesk-bridge（C1）时填充；v2 canonical 使用。
  std::string bridge_sid;
  std::string bridge_host;
  std::string worker_id;
  std::string target_machine;  // 容器 CrossDesk device id
  std::string transport;       // 辅助声明（"bridge"），仅诊断/展示

  bool IsBridge() const { return mode == TicketMode::kBridge; }
};

// 解析票据 claims 并按 aud 校验 bridge 冻结声明（§3.1）。直连票行为与旧版
// 一致（忽略未知声明，v1 canonical）；bridge 票缺少/形状错误的
// bridge_sid/bridge_host/worker_id/target_machine 一律失败（消费方不猜测）。
bool ParsePopTicketClaims(const std::string& jwt, PopTicketClaims* claims,
                          std::string* error);

// 控制面 bridge-ticket 响应里的 additive 字段（bridge-ticket.md §3.2/§12 #8：
// machine/target_machine/bridge_sid/bridge_host/worker_id/transport）。壳取票
// 后可经控制 socket 的 connect 原样透传；viewer 只用它们做本地一致性校验与
// 诊断，不据此做信任决策。旧壳不传时全空，行为与旧版一致。
struct BridgeTicketResponseFields {
  std::string machine;
  std::string target_machine;
  std::string bridge_sid;
  std::string bridge_host;
  std::string worker_id;
  std::string transport;

  bool empty() const {
    return machine.empty() && target_machine.empty() && bridge_sid.empty() &&
           bridge_host.empty() && worker_id.empty() && transport.empty();
  }
};

// bridge-ticket 响应字段与票据 claims 的一致性（只校验非空字段）：
//   * 直连票带 bridge 响应字段 -> false（模式不匹配）；
//   * 字段与 claims 不一致 / 形状非法 / machine 与 join 目标不一致 -> false。
// 成功返回 true；失败写 error（只含字段名，不含票据/密钥）。
bool ValidateBridgeTicketResponse(const PopTicketClaims& claims,
                                  const std::string& join_target,
                                  const BridgeTicketResponseFields& response,
                                  std::string* error);

// 生成一次 join 所需的 PoP 材料：解析 claims -> 按 aud 选 v1/v2 canonical ->
// cnf_ts（由调用方给出）-> Ed25519 签名（base64url，无填充）。
// cnf_ts <= 0 时失败。
bool BuildPopJoinAuth(const std::string& ticket, int64_t cnf_ts,
                      PopTicketClaims* claims, std::string* cnf_sig,
                      std::string* error);

// RFC 4648 §5 base64url，无填充编码；解码同时接受带/不带填充的输入。
std::string Base64UrlEncode(const unsigned char* data, size_t size);
bool Base64UrlDecode(const std::string& text, std::string* out);

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_POP_KEY_H_
