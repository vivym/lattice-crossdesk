#include "pop_key.h"

#include <openssl/evp.h>

#include <array>
#include <chrono>
#include <utility>

#include <nlohmann/json.hpp>

namespace crossdesk::viewer {

namespace {

constexpr char kBase64UrlAlphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
constexpr size_t kEd25519PublicKeySize = 32;
constexpr size_t kEd25519SignatureSize = 64;

// 与 crossdesk-server ticket_verifier 的字段上限一致（契约 §1.3 票据最大
// 8 KB；单个声明/ID 只是防御上限）。
constexpr size_t kMaxAudienceBytes = 256;
constexpr size_t kMaxJtiBytes = 256;
constexpr size_t kMaxMachineBytes = 128;

int Base64UrlValue(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '-') return 62;
  if (c == '_') return 63;
  return -1;
}

bool ContainsLineBreak(const std::string& value) {
  // jti/machine 等字段会原样进入 canonical 原文，换行会改变字段边界。
  return value.find('\n') != std::string::npos ||
         value.find('\r') != std::string::npos;
}

bool Fail(std::string* error, const char* message) {
  if (error) *error = message;
  return false;
}

bool HasPrefix(const std::string& value, const char* prefix) {
  const std::string p(prefix);
  return value.size() >= p.size() && value.compare(0, p.size(), p) == 0;
}

bool IsLowerHex(const std::string& value) {
  if (value.empty()) return false;
  for (const char c : value) {
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  }
  return true;
}

bool IsBase64UrlChar(char c) {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
         (c >= '0' && c <= '9') || c == '-' || c == '_';
}

bool IsLowerUuidV4(const std::string& value) {
  if (value.size() != 36) return false;
  for (size_t i = 0; i < value.size(); ++i) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (value[i] != '-') return false;
    } else if (!((value[i] >= '0' && value[i] <= '9') ||
                 (value[i] >= 'a' && value[i] <= 'f'))) {
      return false;
    }
  }
  // UUIDv4：版本位 4，variant 位 8/9/a/b（契约 §1.2）。
  return value[14] == '4' && (value[19] == '8' || value[19] == '9' ||
                              value[19] == 'a' || value[19] == 'b');
}

// 读取一个可选字符串声明。缺失 -> true/留空；存在但类型/长度/换行非法 ->
// false。required 为 true 时缺失也算失败。
bool ReadOptionalClaimString(const nlohmann::json& document, const char* key,
                             size_t max_bytes, bool required, std::string* out,
                             std::string* error) {
  out->clear();
  const auto field = document.find(key);
  if (field == document.end()) {
    if (!required) return true;
    if (error) *error = std::string("ticket payload has no string ") + key;
    return false;
  }
  if (!field->is_string()) {
    if (error) *error = std::string("ticket ") + key + " is not a string";
    return false;
  }
  const std::string value = field->get<std::string>();
  if (value.empty() || value.size() > max_bytes) {
    if (error) *error = std::string("ticket ") + key + " is empty or too long";
    return false;
  }
  if (ContainsLineBreak(value)) {
    if (error) *error = std::string("ticket ") + key + " contains a line break";
    return false;
  }
  *out = value;
  return true;
}

}  // namespace

std::string Base64UrlEncode(const unsigned char* data, size_t size) {
  if (data == nullptr && size != 0) return {};
  std::string out;
  out.reserve((size + 2) / 3 * 4);
  size_t i = 0;
  for (; i + 3 <= size; i += 3) {
    const uint32_t block = (static_cast<uint32_t>(data[i]) << 16) |
                           (static_cast<uint32_t>(data[i + 1]) << 8) |
                           static_cast<uint32_t>(data[i + 2]);
    out.push_back(kBase64UrlAlphabet[(block >> 18) & 0x3f]);
    out.push_back(kBase64UrlAlphabet[(block >> 12) & 0x3f]);
    out.push_back(kBase64UrlAlphabet[(block >> 6) & 0x3f]);
    out.push_back(kBase64UrlAlphabet[block & 0x3f]);
  }
  const size_t rest = size - i;
  if (rest == 1) {
    const uint32_t block = static_cast<uint32_t>(data[i]) << 16;
    out.push_back(kBase64UrlAlphabet[(block >> 18) & 0x3f]);
    out.push_back(kBase64UrlAlphabet[(block >> 12) & 0x3f]);
  } else if (rest == 2) {
    const uint32_t block = (static_cast<uint32_t>(data[i]) << 16) |
                           (static_cast<uint32_t>(data[i + 1]) << 8);
    out.push_back(kBase64UrlAlphabet[(block >> 18) & 0x3f]);
    out.push_back(kBase64UrlAlphabet[(block >> 12) & 0x3f]);
    out.push_back(kBase64UrlAlphabet[(block >> 6) & 0x3f]);
  }
  return out;
}

bool Base64UrlDecode(const std::string& text, std::string* out) {
  if (out == nullptr) return false;
  out->clear();
  size_t end = text.size();
  while (end > 0 && text[end - 1] == '=') --end;
  uint32_t accumulator = 0;
  int bits = 0;
  for (size_t i = 0; i < end; ++i) {
    char c = text[i];
    // 解码端同时接受标准 base64 的 '+'/'/'，便于测试与外部工具互操作。
    if (c == '+') c = '-';
    if (c == '/') c = '_';
    const int value = Base64UrlValue(c);
    if (value < 0) return false;
    accumulator = (accumulator << 6) | static_cast<uint32_t>(value);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out->push_back(static_cast<char>((accumulator >> bits) & 0xff));
    }
  }
  // 剩余 bit 必须少于一个字节且全为 0（base64 的尾部位）。
  if (bits >= 6) return false;
  if (bits > 0 && (accumulator & ((1u << bits) - 1)) != 0) return false;
  return true;
}

bool IsRendezvousId(const std::string& value) {
  // 契约 §1.2：`brg-` + 22 字符 base64url（无填充，128 bit CSPRNG）。
  if (value.size() != 26 || !HasPrefix(value, "brg-")) return false;
  for (size_t i = 4; i < value.size(); ++i) {
    if (!IsBase64UrlChar(value[i])) return false;
  }
  return true;
}

bool IsBridgeHostId(const std::string& value) {
  // 契约 §1.2：`bh-` + 16 位小写 hex。
  return value.size() == 19 && HasPrefix(value, "bh-") &&
         IsLowerHex(value.substr(3));
}

bool IsBridgeSid(const std::string& value) {
  // 契约 §1.2：`bs-` + UUIDv4（小写）。
  return value.size() == 39 && HasPrefix(value, "bs-") &&
         IsLowerUuidV4(value.substr(3));
}

bool IsWorkerId(const std::string& value) {
  // 契约 §1.2：`w-` + 8 位小写 hex。
  return value.size() == 10 && HasPrefix(value, "w-") &&
         IsLowerHex(value.substr(2));
}

bool IsTargetMachineId(const std::string& value) {
  // 契约 §1.2：容器 CrossDesk device id，十进制数字串。
  if (value.empty() || value.size() > 32) return false;
  for (const char c : value) {
    if (c < '0' || c > '9') return false;
  }
  return true;
}

std::string BuildPopCanonicalString(const std::string& jti,
                                    const std::string& machine,
                                    int64_t cnf_ts) {
  std::string text;
  text.reserve(sizeof(kPopProtocolDomain) + jti.size() + machine.size() + 32);
  text.append(kPopProtocolDomain);
  text.push_back('\n');
  text.append(jti);
  text.push_back('\n');
  text.append(machine);
  text.push_back('\n');
  text.append(std::to_string(cnf_ts));
  return text;
}

std::string BuildPopCanonicalStringV2(const std::string& jti,
                                      const std::string& machine,
                                      const std::string& bridge_sid,
                                      const std::string& target_machine,
                                      int64_t cnf_ts) {
  // bridge-ticket.md §3.6：字段顺序固定，末尾不加换行；bridge_sid 与
  // target_machine 进入签名原文实现端到端绑定。
  std::string text;
  text.reserve(sizeof(kPopBridgeProtocolDomain) + jti.size() + machine.size() +
               bridge_sid.size() + target_machine.size() + 48);
  text.append(kPopBridgeProtocolDomain);
  text.push_back('\n');
  text.append(jti);
  text.push_back('\n');
  text.append(machine);
  text.push_back('\n');
  text.append(bridge_sid);
  text.push_back('\n');
  text.append(target_machine);
  text.push_back('\n');
  text.append(std::to_string(cnf_ts));
  return text;
}

bool ParsePopTicketClaims(const std::string& jwt, PopTicketClaims* claims,
                          std::string* error) {
  if (claims == nullptr) return Fail(error, "null claims output");
  const size_t first = jwt.find('.');
  const size_t second =
      first == std::string::npos ? std::string::npos : jwt.find('.', first + 1);
  if (first == std::string::npos || second == std::string::npos ||
      jwt.find('.', second + 1) != std::string::npos) {
    return Fail(error, "ticket is not a three-part JWT");
  }
  std::string payload;
  if (!Base64UrlDecode(jwt.substr(first + 1, second - first - 1), &payload)) {
    return Fail(error, "ticket payload is not valid base64url");
  }
  const auto document =
      nlohmann::json::parse(payload.begin(), payload.end(), nullptr, false);
  if (document.is_discarded() || !document.is_object()) {
    return Fail(error, "ticket payload is not a JSON object");
  }

  PopTicketClaims parsed;

  // bridge-ticket.md §3.6/§10.1：按 aud 选择 canonical。旧票可能没有 aud 声明
  // （历史实现不解析 aud），按直连 v1 处理，保持既有行为；显式出现未知 aud
  // 是终态错误（服务端会拒绝，viewer 不必等一次失败的 join）。
  {
    const auto aud = document.find("aud");
    if (aud != document.end()) {
      if (!aud->is_string()) return Fail(error, "ticket aud is not a string");
      parsed.aud = aud->get<std::string>();
      if (parsed.aud.size() > kMaxAudienceBytes || ContainsLineBreak(parsed.aud)) {
        return Fail(error, "ticket aud is invalid");
      }
      if (parsed.aud == kTicketAudienceBridge) {
        parsed.mode = TicketMode::kBridge;
      } else if (parsed.aud == kTicketAudienceDirect) {
        parsed.mode = TicketMode::kDirect;
      } else {
        return Fail(error, "ticket aud is not a supported audience");
      }
    }
  }

  if (!ReadOptionalClaimString(document, "jti", kMaxJtiBytes,
                               /*required=*/true, &parsed.jti, error)) {
    return false;
  }
  if (!ReadOptionalClaimString(document, "machine", kMaxMachineBytes,
                               /*required=*/true, &parsed.machine, error)) {
    return false;
  }
  if (document.contains("exp")) {
    if (!document["exp"].is_number_integer()) {
      return Fail(error, "ticket exp is not an integer");
    }
    parsed.exp = document["exp"].get<int64_t>();
  }

  if (parsed.mode == TicketMode::kBridge) {
    // bridge-ticket.md §3.1：C1 的冻结声明。缺失/形状错误一律失败（消费方
    // 不猜测）；machine 必须是 rendezvous id（= join 的 transmission_id）。
    if (!IsRendezvousId(parsed.machine)) {
      return Fail(error, "bridge ticket machine is not a rendezvous id");
    }
    if (!ReadOptionalClaimString(document, "bridge_sid", kMaxJtiBytes,
                                 /*required=*/true, &parsed.bridge_sid,
                                 error) ||
        !IsBridgeSid(parsed.bridge_sid)) {
      return Fail(error, "missing/invalid bridge_sid claim");
    }
    if (!ReadOptionalClaimString(document, "bridge_host", kMaxJtiBytes,
                                 /*required=*/true, &parsed.bridge_host,
                                 error) ||
        !IsBridgeHostId(parsed.bridge_host)) {
      return Fail(error, "missing/invalid bridge_host claim");
    }
    if (!ReadOptionalClaimString(document, "worker_id", kMaxJtiBytes,
                                 /*required=*/true, &parsed.worker_id,
                                 error) ||
        !IsWorkerId(parsed.worker_id)) {
      return Fail(error, "missing/invalid worker_id claim");
    }
    if (!ReadOptionalClaimString(document, "target_machine", kMaxJtiBytes,
                                 /*required=*/true, &parsed.target_machine,
                                 error) ||
        !IsTargetMachineId(parsed.target_machine)) {
      return Fail(error, "missing/invalid target_machine claim");
    }
    // transport 是辅助声明（非安全判据），只校验形状；缺失时留空。
    if (!ReadOptionalClaimString(document, "transport", kMaxAudienceBytes,
                                 /*required=*/false, &parsed.transport,
                                 error)) {
      return false;
    }
    // 契约 §3.1：C1 的 sub 是用户，永不是 `bridge:` 特权主体。viewer 侧只做
    // fail fast（信任决策仍在服务端/bridge）。
    const auto sub = document.find("sub");
    if (sub != document.end() && sub->is_string() &&
        sub->get_ref<const std::string&>().rfind("bridge:", 0) == 0) {
      return Fail(error, "bridge ticket has a bridge subject");
    }
  }
  // 直连票：未知/附加声明一律忽略（additive），与旧实现逐字节一致。

  *claims = std::move(parsed);
  return true;
}

int64_t PopNowUnixSeconds() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

struct PopSessionKey::Impl {
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{nullptr, EVP_PKEY_free};
  std::string public_key_base64url;
};

PopSessionKey::PopSessionKey() : impl_(std::make_unique<Impl>()) {
  // EVP_PKEY_Q_keygen 生成的内存 EVP_PKEY 由 Impl 独占，不导出私钥材料。
  impl_->key.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"));
  if (!impl_->key) return;
  std::array<unsigned char, kEd25519PublicKeySize> public_key{};
  size_t size = public_key.size();
  if (EVP_PKEY_get_raw_public_key(impl_->key.get(), public_key.data(), &size) !=
          1 ||
      size != public_key.size()) {
    impl_->key.reset();
    return;
  }
  impl_->public_key_base64url =
      Base64UrlEncode(public_key.data(), public_key.size());
}

PopSessionKey::~PopSessionKey() = default;

PopSessionKey& PopSessionKey::Instance() {
  static PopSessionKey key;
  return key;
}

const std::string& PopSessionKey::PublicKeyBase64Url() const {
  return impl_->public_key_base64url;
}

std::string PopSessionKey::SignText(const std::string& text,
                                    std::string* error) const {
  if (!impl_->key) {
    Fail(error, "pop session key unavailable");
    return {};
  }
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(
      EVP_MD_CTX_new(), EVP_MD_CTX_free);
  if (!context) {
    Fail(error, "cannot allocate Ed25519 signing context");
    return {};
  }
  std::array<unsigned char, kEd25519SignatureSize> signature{};
  size_t size = signature.size();
  const auto* data = reinterpret_cast<const unsigned char*>(text.data());
  if (EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr,
                         impl_->key.get()) != 1 ||
      EVP_DigestSign(context.get(), signature.data(), &size, data,
                     text.size()) != 1 ||
      size != signature.size()) {
    Fail(error, "Ed25519 signing failed");
    return {};
  }
  return Base64UrlEncode(signature.data(), signature.size());
}

bool InitializePopSessionKey(std::string* error) {
  const auto& key = PopSessionKey::Instance().PublicKeyBase64Url();
  if (key.empty()) return Fail(error, "cannot generate PoP session key");
  return true;
}

bool ValidateBridgeTicketResponse(const PopTicketClaims& claims,
                                  const std::string& join_target,
                                  const BridgeTicketResponseFields& response,
                                  std::string* error) {
  if (response.empty()) return true;
  if (!claims.IsBridge()) {
    return Fail(error,
                "bridge-ticket response fields provided for a direct ticket");
  }
  const auto check = [error](const char* name, const std::string& provided,
                             const std::string& claimed) {
    if (provided.empty()) return true;
    if (provided == claimed) return true;
    if (error) {
      *error = std::string("bridge response ") + name +
               " does not match the ticket";
    }
    return false;
  };
  if (!check("machine", response.machine, claims.machine)) return false;
  if (!response.machine.empty() && response.machine != join_target) {
    return Fail(error, "bridge response machine is not the join target");
  }
  if (!check("target_machine", response.target_machine,
             claims.target_machine) ||
      !check("bridge_sid", response.bridge_sid, claims.bridge_sid) ||
      !check("bridge_host", response.bridge_host, claims.bridge_host) ||
      !check("worker_id", response.worker_id, claims.worker_id) ||
      !check("transport", response.transport, claims.transport)) {
    return false;
  }
  // 提供的字段本身也必须是冻结形状（防止壳把别的机器/会话 ID 透传进来）。
  if (!response.target_machine.empty() &&
      !IsTargetMachineId(response.target_machine)) {
    return Fail(error, "bridge response target_machine is invalid");
  }
  if (!response.bridge_sid.empty() && !IsBridgeSid(response.bridge_sid)) {
    return Fail(error, "bridge response bridge_sid is invalid");
  }
  if (!response.bridge_host.empty() &&
      !IsBridgeHostId(response.bridge_host)) {
    return Fail(error, "bridge response bridge_host is invalid");
  }
  if (!response.worker_id.empty() && !IsWorkerId(response.worker_id)) {
    return Fail(error, "bridge response worker_id is invalid");
  }
  return true;
}

bool BuildPopJoinAuth(const std::string& ticket, int64_t cnf_ts,
                      PopTicketClaims* claims, std::string* cnf_sig,
                      std::string* error) {
  if (cnf_sig == nullptr) return Fail(error, "null cnf_sig output");
  cnf_sig->clear();
  if (ticket.empty()) return Fail(error, "ticket required");
  if (cnf_ts <= 0) return Fail(error, "invalid cnf_ts");
  PopTicketClaims parsed;
  if (!ParsePopTicketClaims(ticket, &parsed, error)) return false;
  std::string text;
  if (parsed.mode == TicketMode::kBridge) {
    // ParsePopTicketClaims 已校验形状；这里再断言一次，避免调用方传入手工
    // 构造的 claims 时签出语义不完整的 v2 原文（fail closed）。
    if (!IsRendezvousId(parsed.machine) || !IsBridgeSid(parsed.bridge_sid) ||
        !IsTargetMachineId(parsed.target_machine)) {
      return Fail(error, "bridge ticket claims are incomplete");
    }
    text = BuildPopCanonicalStringV2(parsed.jti, parsed.machine,
                                     parsed.bridge_sid, parsed.target_machine,
                                     cnf_ts);
  } else {
    text = BuildPopCanonicalString(parsed.jti, parsed.machine, cnf_ts);
  }
  auto signature = PopSessionKey::Instance().SignText(text, error);
  if (signature.empty()) return false;
  *cnf_sig = std::move(signature);
  if (claims) *claims = std::move(parsed);
  return true;
}

}  // namespace crossdesk::viewer
