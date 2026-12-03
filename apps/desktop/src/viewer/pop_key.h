// crossdesk-viewer: 票据 PoP 的会话密钥与签名原文（契约 contracts/ticket.md §2/§4）
#ifndef CROSSDESK_VIEWER_POP_KEY_H_
#define CROSSDESK_VIEWER_POP_KEY_H_

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace crossdesk::viewer {

// 签名原文的协议前缀。原文 = "lattice-pop-v1\n<jti>\n<machine>\n<cnf_ts>"，
// UTF-8、单个 \n 分隔、末尾不加换行。
inline constexpr char kPopProtocolDomain[] = "lattice-pop-v1";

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

// canonical 签名原文（UTF-8，\n 分隔，末尾无换行）。
std::string BuildPopCanonicalString(const std::string& jti,
                                    const std::string& machine,
                                    int64_t cnf_ts);

// JWT payload 中与 PoP 相关的声明。只解码、不验签：票据的签发者、授权与
// 时效由控制面/信令服务端校验，viewer 仅用 jti/machine 构造签名原文。
struct PopTicketClaims {
  std::string jti;
  std::string machine;
  int64_t exp = 0;  // 0 表示票据未携带 exp
};

bool ParsePopTicketClaims(const std::string& jwt, PopTicketClaims* claims,
                          std::string* error);

// 生成一次 join 所需的 PoP 材料：解析 jti/machine -> cnf_ts（由调用方给出）
// -> Ed25519 签名（base64url，无填充）。cnf_ts <= 0 时失败。
bool BuildPopJoinAuth(const std::string& ticket, int64_t cnf_ts,
                      PopTicketClaims* claims, std::string* cnf_sig,
                      std::string* error);

// RFC 4648 §5 base64url，无填充编码；解码同时接受带/不带填充的输入。
std::string Base64UrlEncode(const unsigned char* data, size_t size);
bool Base64UrlDecode(const std::string& text, std::string* out);

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_POP_KEY_H_
