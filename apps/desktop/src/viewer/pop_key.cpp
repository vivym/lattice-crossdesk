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

int Base64UrlValue(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '-') return 62;
  if (c == '_') return 63;
  return -1;
}

bool ContainsLineBreak(const std::string& value) {
  // jti/machine 会原样进入 canonical 原文，换行会改变字段边界。
  return value.find('\n') != std::string::npos ||
         value.find('\r') != std::string::npos;
}

bool Fail(std::string* error, const char* message) {
  if (error) *error = message;
  return false;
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
  if (!document.contains("jti") || !document["jti"].is_string()) {
    return Fail(error, "ticket payload has no string jti");
  }
  parsed.jti = document["jti"].get<std::string>();
  if (parsed.jti.empty() || ContainsLineBreak(parsed.jti)) {
    return Fail(error, "ticket jti is empty or contains a line break");
  }
  if (!document.contains("machine") || !document["machine"].is_string()) {
    return Fail(error, "ticket payload has no string machine");
  }
  parsed.machine = document["machine"].get<std::string>();
  if (parsed.machine.empty() || ContainsLineBreak(parsed.machine)) {
    return Fail(error, "ticket machine is empty or contains a line break");
  }
  if (document.contains("exp")) {
    if (!document["exp"].is_number_integer()) {
      return Fail(error, "ticket exp is not an integer");
    }
    parsed.exp = document["exp"].get<int64_t>();
  }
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

bool BuildPopJoinAuth(const std::string& ticket, int64_t cnf_ts,
                      PopTicketClaims* claims, std::string* cnf_sig,
                      std::string* error) {
  if (cnf_sig == nullptr) return Fail(error, "null cnf_sig output");
  cnf_sig->clear();
  if (ticket.empty()) return Fail(error, "ticket required");
  if (cnf_ts <= 0) return Fail(error, "invalid cnf_ts");
  PopTicketClaims parsed;
  if (!ParsePopTicketClaims(ticket, &parsed, error)) return false;
  const std::string text =
      BuildPopCanonicalString(parsed.jti, parsed.machine, cnf_ts);
  auto signature = PopSessionKey::Instance().SignText(text, error);
  if (signature.empty()) return false;
  *cnf_sig = std::move(signature);
  if (claims) *claims = std::move(parsed);
  return true;
}

}  // namespace crossdesk::viewer
