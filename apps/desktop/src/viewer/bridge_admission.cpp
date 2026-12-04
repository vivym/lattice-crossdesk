#include "viewer/bridge_admission.h"

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <mutex>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace crossdesk::viewer {

namespace {

constexpr size_t kMaxTokenBytes = 8192;          // §1.3 ticket max length
constexpr size_t kMaxKeyFileBytes = 64 * 1024;
// A legitimate hop A join is < 8 KiB (MiniRtcSetJoinExtraFields caps the extra
// row); anything larger that still looks like a bridge join fails closed.
constexpr size_t kMaxJoinSignalBytes = 64 * 1024;
constexpr size_t kMaxHeaderBytes = 4096;
constexpr size_t kMaxPayloadBytes = 8192;
constexpr size_t kMaxSignatureBytes = 1024;        // decoded (RSA <= 8192-bit)
constexpr size_t kMaxSignatureEncodedBytes = 2048;  // base64url text
constexpr size_t kMaxClaimStringLength = 256;
constexpr int kMaxJsonDepth = 32;
constexpr size_t kMinRsaModulusBytes = 128;      // reject < 1024-bit keys
constexpr size_t kMaxRsaModulusBytes = 1024;     // reject > 8192-bit keys

bool Fail(std::string* error, const char* message) {
  if (error) *error = message;
  return false;
}

// ---------------------------------------------------------------------------
// base64url (RFC 4648 §5, unpadded). Strict: rejects the standard-alphabet
// '+', '/', whitespace and non-canonical trailing bits so a token cannot have
// two text encodings.
// ---------------------------------------------------------------------------

int Base64UrlValue(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '-') return 62;
  if (c == '_') return 63;
  return -1;
}

bool DecodeBase64Url(const std::string& text, std::string* out, std::string* error) {
  if (out == nullptr) return Fail(error, "base64url output is null");
  out->clear();
  size_t end = text.size();
  while (end > 0 && text[end - 1] == '=') --end;
  if (text.size() - end > 2) return Fail(error, "base64url has too much padding");
  if (end % 4 == 1) return Fail(error, "base64url length is invalid");
  out->reserve(end / 4 * 3 + 2);
  uint32_t accumulator = 0;
  int bits = 0;
  for (size_t i = 0; i < end; ++i) {
    const int value = Base64UrlValue(text[i]);
    if (value < 0) return Fail(error, "base64url has an invalid character");
    accumulator = (accumulator << 6) | static_cast<uint32_t>(value);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out->push_back(static_cast<char>((accumulator >> bits) & 0xffu));
    }
  }
  // Leftover bits must be zero for a canonical encoding.
  if (bits > 0 && (accumulator & ((1u << bits) - 1u)) != 0) {
    return Fail(error, "base64url has non-canonical trailing bits");
  }
  return true;
}

// ---------------------------------------------------------------------------
// JSON parsing with duplicate-key rejection: a JWT that repeats `aud`, `exp` or
// `sub` must not be interpreted differently by the container and the control
// plane. The same scanner bounds the nesting depth.
// ---------------------------------------------------------------------------

class DuplicateKeySax final : public nlohmann::json_sax<nlohmann::json> {
 public:
  bool null() override { return true; }
  bool boolean(bool) override { return true; }
  bool number_integer(std::int64_t) override { return true; }
  bool number_unsigned(std::uint64_t) override { return true; }
  bool number_float(double, const std::string&) override { return true; }
  bool string(std::string&) override { return true; }
  bool binary(nlohmann::json::binary_t&) override { return true; }

  bool start_object(std::size_t) override {
    if (depth_ >= kMaxJsonDepth) return false;
    ++depth_;
    stack_.emplace_back(Frame{true, {}});
    return true;
  }

  bool key(std::string& value) override {
    if (stack_.empty() || !stack_.back().is_object) return false;
    return stack_.back().keys.insert(value).second;
  }

  bool end_object() override {
    if (stack_.empty() || !stack_.back().is_object) return false;
    stack_.pop_back();
    --depth_;
    return true;
  }

  bool start_array(std::size_t) override {
    if (depth_ >= kMaxJsonDepth) return false;
    ++depth_;
    stack_.emplace_back(Frame{false, {}});
    return true;
  }

  bool end_array() override {
    if (stack_.empty() || stack_.back().is_object) return false;
    stack_.pop_back();
    --depth_;
    return true;
  }

  bool parse_error(std::size_t, const std::string&,
                   const nlohmann::detail::exception&) override {
    return false;
  }

 private:
  struct Frame {
    bool is_object = false;
    std::unordered_set<std::string> keys;
  };
  std::vector<Frame> stack_;
  int depth_ = 0;
};

bool ParseJsonNoDuplicateKeys(const std::string& text, nlohmann::json* out,
                              std::string* error) {
  if (out == nullptr) return Fail(error, "json output is null");
  DuplicateKeySax sax;
  if (!nlohmann::json::sax_parse(text, &sax)) {
    return Fail(error, "json is malformed or has duplicate keys");
  }
  *out = nlohmann::json::parse(text, nullptr, false);
  if (out->is_discarded()) return Fail(error, "json is malformed");
  return true;
}

// ---------------------------------------------------------------------------
// Claim shapes from contracts/bridge-ticket.md §1.2. The container checks the
// same frozen shapes the control plane issues so a token cannot smuggle an
// ambiguous principal/identifier into the binding checks.
// ---------------------------------------------------------------------------

bool HasPrefix(const std::string& value, const char* prefix) {
  const std::string_view viewed(value);
  const std::string_view wanted(prefix);
  return viewed.size() >= wanted.size() && viewed.compare(0, wanted.size(), wanted) == 0;
}

bool IsLowerHex(const std::string& value, size_t offset, size_t length) {
  if (value.size() != offset + length) return false;
  for (size_t i = offset; i < value.size(); ++i) {
    const char c = value[i];
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  }
  return true;
}

bool IsUuidLower(const std::string& value) {
  if (value.size() != 36) return false;
  for (size_t i = 0; i < value.size(); ++i) {
    const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
    if (dash) {
      if (value[i] != '-') return false;
    } else if (!((value[i] >= '0' && value[i] <= '9') || (value[i] >= 'a' && value[i] <= 'f'))) {
      return false;
    }
  }
  return true;
}

// UUIDv4 lowercase, as frozen in §1.2 for every jti. The replay cache key is
// validated before use so two textual spellings can never open two cache slots.
bool IsUuid4Lower(const std::string& value) {
  return IsUuidLower(value) && value[14] == '4' &&
         (value[19] == '8' || value[19] == '9' || value[19] == 'a' ||
          value[19] == 'b');
}

bool IsPrintableId(const std::string& value, size_t max_length) {
  if (value.empty() || value.size() > max_length) return false;
  for (const char c : value) {
    const unsigned char u = static_cast<unsigned char>(c);
    if (u <= 0x20 || u >= 0x7f) return false;
  }
  return true;
}

bool IsBridgeHost(const std::string& value) {
  return HasPrefix(value, "bh-") && IsLowerHex(value, 3, 16);
}

bool IsWorkerId(const std::string& value) {
  return HasPrefix(value, "w-") && IsLowerHex(value, 2, 8);
}

bool IsBridgeSid(const std::string& value) {
  if (!HasPrefix(value, "bs-")) return false;
  return IsUuidLower(value.substr(3));
}

// ---------------------------------------------------------------------------
// Public keys: local JWKS / JWK / PEM files. No network access by design.
// ---------------------------------------------------------------------------

using EvpPkeyPtr = std::shared_ptr<EVP_PKEY>;

struct PublicKey {
  std::string kid;
  EvpPkeyPtr key;
};

EvpPkeyPtr WrapKey(EVP_PKEY* raw) {
  if (raw == nullptr) return nullptr;
  return EvpPkeyPtr(raw, [](EVP_PKEY* key) { EVP_PKEY_free(key); });
}

EvpPkeyPtr RsaKeyFromJwk(const std::string& modulus, const std::string& exponent,
                         std::string* error) {
  std::string n_bytes;
  std::string e_bytes;
  if (!DecodeBase64Url(modulus, &n_bytes, error)) {
    if (error) *error = "jwk n is not base64url: " + *error;
    return nullptr;
  }
  if (!DecodeBase64Url(exponent, &e_bytes, error)) {
    if (error) *error = "jwk e is not base64url: " + *error;
    return nullptr;
  }
  if (n_bytes.size() < kMinRsaModulusBytes || n_bytes.size() > kMaxRsaModulusBytes) {
    Fail(error, "jwk modulus size is outside the accepted range");
    return nullptr;
  }
  if (e_bytes.empty() || e_bytes.size() > 8) {
    Fail(error, "jwk exponent size is outside the accepted range");
    return nullptr;
  }
  // Refuse absurd exponents early; real RSA uses 65537.
  if (e_bytes.size() > 4) {
    Fail(error, "jwk exponent is too large");
    return nullptr;
  }
  uint64_t exponent_value = 0;
  for (const char c : e_bytes) {
    exponent_value = (exponent_value << 8) | static_cast<unsigned char>(c);
  }
  if (exponent_value < 3 || (exponent_value % 2) == 0) {
    Fail(error, "jwk exponent is invalid");
    return nullptr;
  }

  // OSSL_PARAM_construct_BN takes the integer in little-endian order on the
  // wire, so build the public key from BIGNUMs instead of the JWK byte strings.
  std::unique_ptr<BIGNUM, decltype(&BN_free)> modulus_bn(
      BN_bin2bn(reinterpret_cast<const unsigned char*>(n_bytes.data()),
                static_cast<int>(n_bytes.size()), nullptr),
      &BN_free);
  std::unique_ptr<BIGNUM, decltype(&BN_free)> exponent_bn(
      BN_bin2bn(reinterpret_cast<const unsigned char*>(e_bytes.data()),
                static_cast<int>(e_bytes.size()), nullptr),
      &BN_free);
  if (!modulus_bn || !exponent_bn) {
    Fail(error, "cannot decode the RSA public key integers");
    return nullptr;
  }
  std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)> builder(
      OSSL_PARAM_BLD_new(), &OSSL_PARAM_BLD_free);
  if (!builder) {
    Fail(error, "cannot create an RSA parameter builder");
    return nullptr;
  }
  if (OSSL_PARAM_BLD_push_BN(builder.get(), OSSL_PKEY_PARAM_RSA_N, modulus_bn.get()) <= 0 ||
      OSSL_PARAM_BLD_push_BN(builder.get(), OSSL_PKEY_PARAM_RSA_E, exponent_bn.get()) <= 0) {
    Fail(error, "cannot collect the RSA public key parameters");
    return nullptr;
  }
  std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)> params(
      OSSL_PARAM_BLD_to_param(builder.get()), &OSSL_PARAM_free);
  if (!params) {
    Fail(error, "cannot finalize the RSA public key parameters");
    return nullptr;
  }
  std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(
      EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr), &EVP_PKEY_CTX_free);
  if (!context) {
    Fail(error, "cannot create an RSA public-key context");
    return nullptr;
  }
  if (EVP_PKEY_fromdata_init(context.get()) <= 0) {
    Fail(error, "cannot initialize RSA public-key decoding");
    return nullptr;
  }
  EVP_PKEY* raw = nullptr;
  if (EVP_PKEY_fromdata(context.get(), &raw, EVP_PKEY_PUBLIC_KEY, params.get()) <= 0) {
    Fail(error, "cannot decode the RSA public key");
    return nullptr;
  }
  EvpPkeyPtr key = WrapKey(raw);
  if (!key || !EVP_PKEY_is_a(key.get(), "RSA")) {
    Fail(error, "decoded key is not an RSA public key");
    return nullptr;
  }
  if (EVP_PKEY_get_bits(key.get()) < static_cast<int>(kMinRsaModulusBytes * 8)) {
    Fail(error, "decoded RSA key is too small");
    return nullptr;
  }
  return key;
}

bool ReadOptionalString(const nlohmann::json& object, const char* name,
                        std::string* out, std::string* error) {
  const auto it = object.find(name);
  if (it == object.end()) return true;
  if (!it->is_string()) {
    Fail(error, "jwk field has a non-string value");
    return false;
  }
  *out = it->get<std::string>();
  return true;
}

bool ParseJwk(const nlohmann::json& jwk, PublicKey* out, std::string* error) {
  if (out == nullptr) return Fail(error, "public key output is null");
  if (!jwk.is_object()) return Fail(error, "jwk is not an object");
  const auto kty = jwk.find("kty");
  if (kty == jwk.end() || !kty->is_string() || kty->get<std::string>() != "RSA") {
    return Fail(error, "jwk kty is not RSA");
  }
  std::string alg;
  if (!ReadOptionalString(jwk, "alg", &alg, error)) return false;
  if (!alg.empty() && alg != "RS256") return Fail(error, "jwk alg is not RS256");
  std::string use;
  if (!ReadOptionalString(jwk, "use", &use, error)) return false;
  if (!use.empty() && use != "sig") return Fail(error, "jwk use is not sig");
  std::string kid;
  if (!ReadOptionalString(jwk, "kid", &kid, error)) return false;
  if (!kid.empty() && (!IsPrintableId(kid, 128))) {
    return Fail(error, "jwk kid is invalid");
  }
  const auto n = jwk.find("n");
  const auto e = jwk.find("e");
  if (n == jwk.end() || !n->is_string() || e == jwk.end() || !e->is_string()) {
    return Fail(error, "jwk is missing n/e");
  }
  out->kid = std::move(kid);
  out->key = RsaKeyFromJwk(n->get<std::string>(), e->get<std::string>(), error);
  return out->key != nullptr;
}

bool ParsePemPublicKey(const std::string& text, PublicKey* out, std::string* error) {
  BIO* bio = BIO_new_mem_buf(text.data(), static_cast<int>(text.size()));
  if (bio == nullptr) return Fail(error, "cannot allocate a PEM reader");
  EVP_PKEY* raw = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (raw == nullptr) return Fail(error, "pem file has no public key");
  out->key = WrapKey(raw);
  out->kid.clear();
  if (!out->key || !EVP_PKEY_is_a(out->key.get(), "RSA")) {
    return Fail(error, "pem public key is not RSA");
  }
  if (EVP_PKEY_get_bits(out->key.get()) < static_cast<int>(kMinRsaModulusBytes * 8)) {
    return Fail(error, "pem RSA key is too small");
  }
  return true;
}

bool ParseKeyMaterial(const std::string& text, std::vector<PublicKey>* keys,
                      std::string* error) {
  if (keys == nullptr) return Fail(error, "key list output is null");
  keys->clear();
  if (text.empty()) return Fail(error, "key file is empty");
  if (text.size() > kMaxKeyFileBytes) return Fail(error, "key file is too large");
  const bool pem = text.find("-----BEGIN ") != std::string::npos;
  if (pem) {
    PublicKey key;
    if (!ParsePemPublicKey(text, &key, error)) return false;
    keys->push_back(std::move(key));
    return true;
  }
  nlohmann::json document;
  if (!ParseJsonNoDuplicateKeys(text, &document, error)) {
    if (error) *error = "key file is neither PEM nor JSON: " + *error;
    return false;
  }
  std::vector<const nlohmann::json*> raw_keys;
  if (document.is_object() && document.contains("keys")) {
    const auto& list = document.at("keys");
    if (!list.is_array() || list.empty()) return Fail(error, "jwks keys is not a non-empty array");
    for (const auto& entry : list) raw_keys.push_back(&entry);
  } else if (document.is_object() && document.contains("kty")) {
    raw_keys.push_back(&document);
  } else {
    return Fail(error, "json key file is neither a jwks nor a jwk");
  }
  std::unordered_set<std::string> kids;
  for (const auto* raw : raw_keys) {
    PublicKey key;
    if (!ParseJwk(*raw, &key, error)) return false;
    if (raw_keys.size() > 1 && key.kid.empty()) {
      return Fail(error, "jwks key without kid is ambiguous in a multi-key set");
    }
    if (!key.kid.empty() && !kids.insert(key.kid).second) {
      return Fail(error, "jwks contains a duplicate kid");
    }
    keys->push_back(std::move(key));
  }
  return !keys->empty();
}

bool ReadFileLimited(const std::string& path, size_t limit, std::string* out,
                     std::string* error) {
  if (out == nullptr) return Fail(error, "file output is null");
  out->clear();
  // Portable regular-file/size checks: the admission key is a small local file,
  // and a FIFO/device path must never block or stream an unbounded key.
  std::error_code status_error;
  const auto status = std::filesystem::status(path, status_error);
  if (status_error || !std::filesystem::is_regular_file(status)) {
    return Fail(error, "key file is not a readable regular file");
  }
  const auto file_size = std::filesystem::file_size(path, status_error);
  if (status_error || file_size > static_cast<std::uintmax_t>(limit)) {
    return Fail(error, "key file is too large or unreadable");
  }
  std::ifstream input(path, std::ios::binary);
  if (!input) return Fail(error, "key file cannot be opened");
  out->assign(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
  if (input.bad()) return Fail(error, "key file cannot be read");
  if (out->size() > limit) return Fail(error, "key file is too large");
  return true;
}

// ---------------------------------------------------------------------------
// Token decoding.
// ---------------------------------------------------------------------------

struct JwtParts {
  std::string header_json;
  std::string payload_json;
  std::string signing_input;
  std::string signature;
};

bool SplitJwt(const std::string& token, std::string* header_b64,
              std::string* payload_b64, std::string* signature_b64,
              std::string* error) {
  const auto first = token.find('.');
  if (first == std::string::npos) return Fail(error, "jwt has no segments");
  const auto second = token.find('.', first + 1);
  if (second == std::string::npos) return Fail(error, "jwt has fewer than three segments");
  if (token.find('.', second + 1) != std::string::npos) {
    return Fail(error, "jwt has more than three segments");
  }
  *header_b64 = token.substr(0, first);
  *payload_b64 = token.substr(first + 1, second - first - 1);
  *signature_b64 = token.substr(second + 1);
  if (header_b64->empty() || payload_b64->empty() || signature_b64->empty()) {
    return Fail(error, "jwt segment is empty");
  }
  return true;
}

bool DecodeJwt(const std::string& token, JwtParts* parts, std::string* error) {
  if (parts == nullptr) return Fail(error, "jwt output is null");
  std::string header_b64;
  std::string payload_b64;
  std::string signature_b64;
  if (!SplitJwt(token, &header_b64, &payload_b64, &signature_b64, error)) return false;
  if (header_b64.size() > kMaxHeaderBytes || payload_b64.size() > kMaxPayloadBytes ||
      signature_b64.size() > kMaxSignatureEncodedBytes) {
    return Fail(error, "jwt segment exceeds the size limit");
  }
  if (!DecodeBase64Url(header_b64, &parts->header_json, error) ||
      !DecodeBase64Url(payload_b64, &parts->payload_json, error) ||
      !DecodeBase64Url(signature_b64, &parts->signature, error)) {
    return false;
  }
  parts->signing_input = header_b64 + "." + payload_b64;
  return true;
}

bool VerifyRs256(EVP_PKEY& key, const JwtParts& parts) {
  if (parts.signature.size() < 64 || parts.signature.size() > kMaxSignatureBytes) {
    return false;
  }
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(),
                                                                  &EVP_MD_CTX_free);
  if (!context) return false;
  if (EVP_DigestVerifyInit(context.get(), nullptr, EVP_sha256(), nullptr, &key) != 1) {
    return false;
  }
  return EVP_DigestVerify(
             context.get(),
             reinterpret_cast<const unsigned char*>(parts.signature.data()),
             parts.signature.size(),
             reinterpret_cast<const unsigned char*>(parts.signing_input.data()),
             parts.signing_input.size()) == 1;
}

// ---------------------------------------------------------------------------
// Claims parsing (§6.2).
// ---------------------------------------------------------------------------

bool ReadStringClaim(const nlohmann::json& claims, const char* name, bool required,
                     size_t max_length, std::string* out, std::string* error) {
  const auto it = claims.find(name);
  if (it == claims.end()) {
    if (required) return Fail(error, "required claim is missing");
    return true;
  }
  if (!it->is_string() || !IsPrintableId(it->get<std::string>(), max_length)) {
    return Fail(error, "claim has an invalid string value");
  }
  *out = it->get<std::string>();
  return true;
}

bool ReadIntClaim(const nlohmann::json& claims, const char* name, bool required,
                  int64_t* out, std::string* error) {
  const auto it = claims.find(name);
  if (it == claims.end()) {
    if (required) return Fail(error, "required claim is missing");
    return true;
  }
  if (!it->is_number_integer()) return Fail(error, "claim is not an integer");
  *out = it->get<int64_t>();
  return true;
}

bool ReadClaims(const nlohmann::json& payload, AdmissionClaims* claims,
                std::string* error) {
  if (!payload.is_object()) return Fail(error, "jwt payload is not an object");
  if (!ReadStringClaim(payload, "iss", true, kMaxClaimStringLength, &claims->iss, error)) {
    return Fail(error, "iss is missing or invalid");
  }
  const auto aud = payload.find("aud");
  if (aud == payload.end()) return Fail(error, "aud is missing");
  if (aud->is_string()) {
    if (!IsPrintableId(aud->get<std::string>(), kMaxClaimStringLength)) {
      return Fail(error, "aud is invalid");
    }
    claims->aud = aud->get<std::string>();
  } else if (aud->is_array()) {
    if (aud->empty()) return Fail(error, "aud is empty");
    bool found = false;
    for (const auto& entry : *aud) {
      if (!entry.is_string() || !IsPrintableId(entry.get<std::string>(), kMaxClaimStringLength)) {
        return Fail(error, "aud entry is invalid");
      }
      if (entry.get<std::string>() == "lattice-bridge-admission") found = true;
    }
    // Keep the requested audience in `aud` for the exact comparison below.
    claims->aud = found ? "lattice-bridge-admission" : aud->front().get<std::string>();
  } else {
    return Fail(error, "aud is neither a string nor an array");
  }
  if (!ReadStringClaim(payload, "sub", true, kMaxClaimStringLength, &claims->sub, error)) {
    return Fail(error, "sub is missing or invalid");
  }
  if (!ReadStringClaim(payload, "sid", false, kMaxClaimStringLength, &claims->sid, error)) {
    return Fail(error, "sid is invalid");
  }
  if (!ReadStringClaim(payload, "bridge_sid", true, kMaxClaimStringLength,
                       &claims->bridge_sid, error)) {
    return Fail(error, "bridge_sid is missing or invalid");
  }
  if (!ReadStringClaim(payload, "bridge_host", true, kMaxClaimStringLength,
                       &claims->bridge_host, error)) {
    return Fail(error, "bridge_host is missing or invalid");
  }
  if (!ReadStringClaim(payload, "worker_id", true, kMaxClaimStringLength,
                       &claims->worker_id, error)) {
    return Fail(error, "worker_id is missing or invalid");
  }
  if (!ReadStringClaim(payload, "target_machine", true, kMaxClaimStringLength,
                       &claims->target_machine, error)) {
    return Fail(error, "target_machine is missing or invalid");
  }
  if (!ReadStringClaim(payload, "machine", true, kMaxClaimStringLength, &claims->machine,
                       error)) {
    return Fail(error, "machine is missing or invalid");
  }
  if (!ReadStringClaim(payload, "jti", true, kMaxClaimStringLength, &claims->jti, error)) {
    return Fail(error, "jti is missing or invalid");
  }
  if (!ReadStringClaim(payload, "nonce", false, kMaxClaimStringLength, &claims->nonce, error)) {
    return Fail(error, "nonce is invalid");
  }
  if (!ReadIntClaim(payload, "iat", false, &claims->iat, error)) {
    return Fail(error, "iat is not an integer");
  }
  if (!ReadIntClaim(payload, "nbf", true, &claims->nbf, error)) {
    return Fail(error, "nbf is missing or not an integer");
  }
  if (!ReadIntClaim(payload, "exp", true, &claims->exp, error)) {
    return Fail(error, "exp is missing or not an integer");
  }
  return true;
}

// §1.2 shapes. Claims that are used as principals or replay keys must be the
// frozen format so a token cannot have two spellings of the same session.
bool ValidateClaimShapes(const AdmissionClaims& claims, std::string* error) {
  if (!IsBridgeHost(claims.bridge_host)) return Fail(error, "bridge_host is not bh-<16 hex>");
  if (!IsWorkerId(claims.worker_id)) return Fail(error, "worker_id is not w-<8 hex>");
  if (!IsBridgeSid(claims.bridge_sid)) return Fail(error, "bridge_sid is not bs-<uuid>");
  if (!IsPrintableId(claims.target_machine, 64)) {
    return Fail(error, "target_machine is invalid");
  }
  if (!IsUuid4Lower(claims.jti)) return Fail(error, "jti is not a lowercase uuidv4");
  if (!HasPrefix(claims.sub, "bridge:")) {
    return Fail(error, "sub is not a bridge principal");
  }
  if (claims.sub != "bridge:" + claims.bridge_host) {
    return Fail(error, "sub is not bridge:<bridge_host>");
  }
  return true;
}

// ---------------------------------------------------------------------------
// §6.3 steps 3-5.
// ---------------------------------------------------------------------------

AdmissionCode CheckValidityWindow(const AdmissionClaims& claims,
                                  const AdmissionConfig& config, int64_t now,
                                  std::string* reason) {
  if (claims.exp <= 0) {
    if (reason) *reason = "exp is not positive";
    return AdmissionCode::kExpired;
  }
  if (claims.nbf > now + config.clock_skew_seconds) {
    if (reason) *reason = "nbf is outside the allowed clock skew";
    return AdmissionCode::kExpired;
  }
  if (claims.exp < now - config.clock_skew_seconds) {
    if (reason) *reason = "token expired";
    return AdmissionCode::kExpired;
  }
  if (claims.exp > now + config.max_token_lifetime_seconds) {
    if (reason) *reason = "exp exceeds the maximum C4 lifetime";
    return AdmissionCode::kExpired;
  }
  if (claims.exp <= claims.nbf) {
    if (reason) *reason = "token validity window is empty";
    return AdmissionCode::kExpired;
  }
  return AdmissionCode::kAccepted;
}

AdmissionCode CheckBinding(const AdmissionClaims& claims,
                           const AdmissionBinding& binding, std::string* reason) {
  if (binding.target_machine.empty()) {
    if (reason) *reason = "container device id is unavailable";
    return AdmissionCode::kInvalid;
  }
  if (claims.target_machine != binding.target_machine) {
    if (reason) *reason = "target_machine mismatch";
    return AdmissionCode::kInvalid;
  }
  if (!binding.ticket_sub.empty() && claims.sub != binding.ticket_sub) {
    if (reason) *reason = "sub does not match the C3 ticket subject";
    return AdmissionCode::kInvalid;
  }
  if (claims.bridge_host != binding.bridge_host) {
    if (reason) *reason = "bridge_host mismatch";
    return AdmissionCode::kInvalid;
  }
  if (claims.bridge_sid != binding.bridge_sid) {
    if (reason) *reason = "bridge_sid mismatch";
    return AdmissionCode::kInvalid;
  }
  if (claims.worker_id != binding.worker_id) {
    if (reason) *reason = "worker_id mismatch";
    return AdmissionCode::kInvalid;
  }
  return AdmissionCode::kAccepted;
}

std::string JtiPrefix(const std::string& jti) {
  if (!IsUuid4Lower(jti)) return {};
  return jti.substr(0, 8);
}

}  // namespace

// ===========================================================================
// AdmissionVerifier
// ===========================================================================

struct AdmissionVerifier::Impl {
  std::string key_file_path;
  std::string key_text;

  mutable std::mutex keys_mutex;
  std::vector<PublicKey> keys;

  mutable std::mutex replay_mutex;
  std::unordered_map<std::string, int64_t> replay_expiry;

  bool LoadKeysLocked(const std::string& text, std::string* error) {
    std::vector<PublicKey> parsed;
    if (!ParseKeyMaterial(text, &parsed, error)) return false;
    keys = std::move(parsed);
    key_text = text;
    return true;
  }

  std::shared_ptr<EVP_PKEY> FindKeyLocked(const std::string& kid) {
    for (const auto& entry : keys) {
      if (!entry.kid.empty() && entry.kid == kid) return entry.key;
    }
    // A PEM file (or a bare JWK without kid) carries exactly one key and has no
    // kid to match against: accept any well-formed kid from the token.
    if (keys.size() == 1 && keys.front().kid.empty()) return keys.front().key;
    return nullptr;
  }

  // Unknown kid triggers at most one on-disk refresh (§3.1 semantics adapted to
  // a local file: the deployment replaces the JWKS, the process never fetches).
  std::shared_ptr<EVP_PKEY> LookupKey(const std::string& kid, std::string* error) {
    {
      std::lock_guard lock(keys_mutex);
      if (auto key = FindKeyLocked(kid)) return key;
    }
    if (key_file_path.empty()) return nullptr;
    {
      std::lock_guard lock(keys_mutex);
      std::string text;
      std::string read_error;
      if (!ReadFileLimited(key_file_path, kMaxKeyFileBytes, &text, &read_error)) {
        if (error) *error = "cannot refresh the key file: " + read_error;
        return nullptr;
      }
      if (text != key_text) {
        std::string load_error;
        if (!LoadKeysLocked(text, &load_error)) {
          if (error) *error = "refreshed key file is invalid: " + load_error;
          return nullptr;
        }
      }
      return FindKeyLocked(kid);
    }
  }
};

AdmissionVerifier::AdmissionVerifier(AdmissionConfig config)
    : config_(std::move(config)), impl_(std::make_unique<Impl>()) {}

AdmissionVerifier::~AdmissionVerifier() = default;

bool AdmissionVerifier::LoadKeysFromFile(std::string* error) {
  if (config_.pubkey_file.empty()) {
    return Fail(error, "CROSSDESK_BRIDGE_ADMISSION_PUBKEY_FILE is not set");
  }
  std::string text;
  std::string read_error;
  if (!ReadFileLimited(config_.pubkey_file, kMaxKeyFileBytes, &text, &read_error)) {
    if (error) *error = read_error;
    return false;
  }
  std::lock_guard lock(impl_->keys_mutex);
  if (!impl_->LoadKeysLocked(text, error)) return false;
  impl_->key_file_path = config_.pubkey_file;
  return true;
}

bool AdmissionVerifier::LoadKeysFromText(const std::string& text, std::string* error) {
  std::lock_guard lock(impl_->keys_mutex);
  impl_->key_file_path.clear();
  return impl_->LoadKeysLocked(text, error);
}

bool AdmissionVerifier::keys_loaded() const {
  std::lock_guard lock(impl_->keys_mutex);
  return !impl_->keys.empty();
}

size_t AdmissionVerifier::replay_entries() const {
  std::lock_guard lock(impl_->replay_mutex);
  return impl_->replay_expiry.size();
}

void AdmissionVerifier::ClearReplayCache() {
  std::lock_guard lock(impl_->replay_mutex);
  impl_->replay_expiry.clear();
}

AdmissionDecision AdmissionVerifier::Verify(const std::string& token,
                                            const AdmissionBinding& binding,
                                            int64_t now_unix_seconds) {
  AdmissionDecision decision;
  decision.code = AdmissionCode::kInvalid;
  auto reject = [&decision](AdmissionCode code, const char* reason) {
    decision.code = code;
    decision.reason = reason;
    return decision;
  };

  if (token.empty()) return reject(AdmissionCode::kMissing, "admission token is empty");
  if (token.size() > kMaxTokenBytes) {
    return reject(AdmissionCode::kInvalid, "admission token exceeds the size limit");
  }

  JwtParts parts;
  std::string error;
  if (!DecodeJwt(token, &parts, &error)) {
    decision.reason = "malformed admission token: " + error;
    return decision;
  }
  nlohmann::json header;
  if (!ParseJsonNoDuplicateKeys(parts.header_json, &header, &error) || !header.is_object()) {
    return reject(AdmissionCode::kInvalid, "jwt header is not a valid object");
  }
  const auto alg = header.find("alg");
  if (alg == header.end() || !alg->is_string() || alg->get<std::string>() != "RS256") {
    return reject(AdmissionCode::kInvalid, "jwt alg is not RS256");
  }
  const auto kid = header.find("kid");
  if (kid == header.end() || !kid->is_string() ||
      !IsPrintableId(kid->get<std::string>(), 128)) {
    return reject(AdmissionCode::kInvalid, "jwt kid is missing or invalid");
  }

  nlohmann::json payload;
  if (!ParseJsonNoDuplicateKeys(parts.payload_json, &payload, &error) || !payload.is_object()) {
    return reject(AdmissionCode::kInvalid, "jwt payload is not a valid object");
  }
  if (!ReadClaims(payload, &decision.claims, &error)) {
    decision.reason = "admission claims are invalid: " + error;
    return decision;
  }
  if (!ValidateClaimShapes(decision.claims, &error)) {
    decision.reason = "admission claims are invalid: " + error;
    return decision;
  }

  // Cryptographic verification (§6.3 step 2). Claims are only consumed after
  // this point in the decision logic.
  auto key = impl_->LookupKey(kid->get<std::string>(), &error);
  if (!key) {
    decision.reason = error.empty() ? "admission signing key is unknown" : error;
    return decision;
  }
  if (!VerifyRs256(*key, parts)) {
    return reject(AdmissionCode::kInvalid, "admission signature verification failed");
  }

  // §6.3 step 2: aud and iss are exact matches.
  if (decision.claims.aud != config_.audience) {
    return reject(AdmissionCode::kInvalid, "aud mismatch");
  }
  if (decision.claims.iss != config_.issuer) {
    return reject(AdmissionCode::kInvalid, "iss mismatch");
  }

  // §6.3 step 3: time window.
  std::string reason;
  AdmissionCode code =
      CheckValidityWindow(decision.claims, config_, now_unix_seconds, &reason);
  if (code != AdmissionCode::kAccepted) {
    decision.code = code;
    decision.reason = reason;
    return decision;
  }

  // §6.3 steps 4-5: binding to this container and to the bridge worker session.
  std::string binding_reason;
  code = CheckBinding(decision.claims, binding, &binding_reason);
  if (code != AdmissionCode::kAccepted) {
    decision.code = code;
    decision.reason = binding_reason;
    return decision;
  }

  // §6.3 step 6: consume the jti exactly once. Entries live until exp; anything
  // older than exp + clock skew is already rejected by the time window above.
  {
    std::lock_guard lock(impl_->replay_mutex);
    const int64_t cutoff = now_unix_seconds - config_.clock_skew_seconds;
    for (auto it = impl_->replay_expiry.begin(); it != impl_->replay_expiry.end();) {
      if (it->second < cutoff) {
        it = impl_->replay_expiry.erase(it);
      } else {
        ++it;
      }
    }
    if (impl_->replay_expiry.find(decision.claims.jti) != impl_->replay_expiry.end()) {
      return reject(AdmissionCode::kReplay, "admission token was already consumed");
    }
    if (config_.replay_capacity > 0 &&
        impl_->replay_expiry.size() >= config_.replay_capacity) {
      return reject(AdmissionCode::kInvalid, "admission replay cache is exhausted");
    }
    impl_->replay_expiry.emplace(decision.claims.jti, decision.claims.exp);
  }

  decision.code = AdmissionCode::kAccepted;
  decision.reason = "admission token accepted";
  return decision;
}

// ===========================================================================
// Join signal hook (contract §5.2 / §6.3)
// ===========================================================================

const char* AdmissionErrorCode(AdmissionCode code) {
  switch (code) {
    case AdmissionCode::kAccepted:
      return "BRIDGE_ADMISSION_OK";
    case AdmissionCode::kMissing:
      return "BRIDGE_ADMISSION_MISSING";
    case AdmissionCode::kReplay:
      return "BRIDGE_ADMISSION_REPLAY";
    case AdmissionCode::kExpired:
      return "BRIDGE_ADMISSION_EXPIRED";
    case AdmissionCode::kInvalid:
    default:
      return "BRIDGE_ADMISSION_INVALID";
  }
}

const char* AdmissionAuditName(AdmissionCode code) {
  switch (code) {
    case AdmissionCode::kAccepted:
      return "admission_accept";
    case AdmissionCode::kMissing:
      return "admission_missing";
    case AdmissionCode::kReplay:
      return "admission_replay";
    case AdmissionCode::kExpired:
      return "admission_expired";
    case AdmissionCode::kInvalid:
    default:
      return "admission_invalid";
  }
}

namespace {

// Optional string at `name`; returns false only when present with a wrong type.
bool OptionalString(const nlohmann::json& object, const char* name, std::string* out) {
  const auto it = object.find(name);
  if (it == object.end()) return true;
  if (!it->is_string()) return false;
  *out = it->get<std::string>();
  return true;
}

std::string BuildRejectionResponse(const std::string& transmission_id,
                                   const std::string& user_id, AdmissionCode code,
                                   const std::string& reason, const std::string& jti_prefix) {
  nlohmann::json response = {
      {"type", "bridge_admission_rejected"},
      {"error_code", AdmissionErrorCode(code)},
      {"reason", reason},
  };
  if (!transmission_id.empty()) response["transmission_id"] = transmission_id;
  if (!user_id.empty()) response["user_id"] = user_id;
  if (!jti_prefix.empty()) response["jti_prefix"] = jti_prefix;
  return response.dump();
}

}  // namespace

JoinSignalAdmission EvaluateJoinSignal(const nlohmann::json& signal,
                                       const std::string& local_device_id,
                                       AdmissionVerifier& verifier,
                                       int64_t now_unix_seconds) {
  JoinSignalAdmission result;
  if (!signal.is_object()) return result;
  const auto type = signal.find("type");
  if (type == signal.end() || !type->is_string()) return result;
  const std::string& message_type = type->get_ref<const std::string&>();
  if (message_type != "user_join_transmission" &&
      message_type != "join_transmission") {
    return result;
  }
  // No `bridge` row: a direct-mode join. The contract keeps direct mode
  // unchanged, so the container passes it through exactly as before.
  if (!signal.contains("bridge")) return result;
  // `status=failed` is the signaling layer reporting a join *rejection* to the
  // guest, not an incoming bridge join; it must reach the normal error path.
  const auto status = signal.find("status");
  if (status != signal.end() && status->is_string() &&
      status->get_ref<const std::string&>() == "failed") {
    return result;
  }

  OptionalString(signal, "user_id", &result.user_id);
  OptionalString(signal, "transmission_id", &result.transmission_id);

  if (!verifier.config().enforce) {
    // Lab-only switch (§6.3): record degraded and treat as "no C4". The caller
    // logs a WARN; no admission material is consumed.
    result.degraded = true;
    return result;
  }

  auto reject = [&result](AdmissionCode code, const std::string& reason,
                          const std::string& jti_prefix = {}) {
    result.action = JoinSignalAdmission::Action::kConsumeJoin;
    result.code = code;
    result.error_code = AdmissionErrorCode(code);
    result.audit_name = AdmissionAuditName(code);
    result.reason = reason;
    result.jti_prefix = jti_prefix;
    result.response_json = BuildRejectionResponse(
        result.transmission_id, result.user_id, code, reason, jti_prefix);
    return result;
  };

  const auto bridge = signal.find("bridge");
  if (!bridge->is_object()) {
    return reject(AdmissionCode::kMissing, "join bridge row is not an object");
  }
  const auto version = bridge->find("v");
  if (version == bridge->end() || !version->is_number_integer() ||
      version->get<int64_t>() != 1) {
    return reject(AdmissionCode::kMissing, "join bridge row version is not 1");
  }
  const auto admission = bridge->find("admission");
  if (admission == bridge->end() || !admission->is_string() ||
      admission->get_ref<const std::string&>().empty()) {
    return reject(AdmissionCode::kMissing, "join bridge row has no admission token");
  }

  AdmissionBinding binding;
  binding.target_machine = local_device_id;
  if (!OptionalString(*bridge, "bridge_sid", &binding.bridge_sid) ||
      !OptionalString(*bridge, "bridge_host", &binding.bridge_host) ||
      !OptionalString(*bridge, "worker_id", &binding.worker_id)) {
    return reject(AdmissionCode::kInvalid, "join bridge row has a non-string binding field");
  }
  if (binding.bridge_sid.empty() || binding.bridge_host.empty() ||
      binding.worker_id.empty()) {
    return reject(AdmissionCode::kInvalid, "join bridge row is missing a binding field");
  }
  // The row's own target_machine is optional but must agree with this container
  // when present (the authoritative check is C4.target_machine below).
  std::string row_target_machine;
  if (!OptionalString(*bridge, "target_machine", &row_target_machine)) {
    return reject(AdmissionCode::kInvalid, "join bridge target_machine is not a string");
  }
  if (!row_target_machine.empty() && row_target_machine != local_device_id) {
    return reject(AdmissionCode::kInvalid, "join bridge target_machine is not this container");
  }

  // §6.3 step 5 compares C4.sub with the C3 ticket subject. The ticket body is
  // only decoded here (the server has already verified it); a malformed ticket
  // row means the join cannot be bound, so fail closed.
  const auto ticket = signal.find("ticket");
  if (ticket != signal.end()) {
    if (!ticket->is_string()) {
      return reject(AdmissionCode::kInvalid, "join ticket is not a string");
    }
    const std::string& ticket_text = ticket->get_ref<const std::string&>();
    JwtParts ticket_parts;
    std::string ticket_error;
    if (DecodeJwt(ticket_text, &ticket_parts, &ticket_error)) {
      nlohmann::json ticket_payload;
      if (ParseJsonNoDuplicateKeys(ticket_parts.payload_json, &ticket_payload, &ticket_error) &&
          ticket_payload.is_object()) {
        const auto sub = ticket_payload.find("sub");
        if (sub == ticket_payload.end() || !sub->is_string() || sub->empty()) {
          return reject(AdmissionCode::kInvalid, "join ticket has no subject");
        }
        binding.ticket_sub = sub->get<std::string>();
      } else {
        return reject(AdmissionCode::kInvalid, "join ticket payload is invalid");
      }
    } else {
      return reject(AdmissionCode::kInvalid, "join ticket is not a well-formed jwt");
    }
  }

  const AdmissionDecision decision = verifier.Verify(
      admission->get_ref<const std::string&>(), binding, now_unix_seconds);
  if (!decision.accepted()) {
    return reject(decision.code, decision.reason, JtiPrefix(decision.claims.jti));
  }
  result.code = AdmissionCode::kAccepted;
  result.audit_name = AdmissionAuditName(AdmissionCode::kAccepted);
  result.reason = decision.reason;
  result.jti_prefix = JtiPrefix(decision.claims.jti);
  return result;
}

JoinSignalFilterResult FilterIncomingJoinSignal(const char* message, size_t size,
                                               const std::string& local_device_id,
                                               AdmissionVerifier& verifier,
                                               int64_t now_unix_seconds,
                                               char* response, size_t capacity) {
  JoinSignalFilterResult result;
  if (message == nullptr || size == 0) return result;
  // Cheap pre-filter: only a join carrying the §5.2 bridge row can require C4,
  // so ordinary signaling payloads never pay for a JSON parse here.
  const std::string_view payload(message, size);
  const bool bridge_row_mentioned = payload.find("\"bridge\"") != std::string_view::npos;
  const bool join_mentioned = payload.find("join_transmission") != std::string_view::npos;
  if (!bridge_row_mentioned || !join_mentioned) return result;
  if (size > kMaxJoinSignalBytes) {
    // An oversized join that still looks like a bridge join cannot be parsed
    // safely; fail closed instead of handing it to MiniRTC unchecked.
    result.bridge_join = true;
    result.admission.action = JoinSignalAdmission::Action::kConsumeJoin;
    result.admission.code = AdmissionCode::kInvalid;
    result.admission.error_code = AdmissionErrorCode(AdmissionCode::kInvalid);
    result.admission.audit_name = AdmissionAuditName(AdmissionCode::kInvalid);
    result.admission.reason = "join signal exceeds the size limit";
    result.admission.response_json = BuildRejectionResponse(
        {}, {}, AdmissionCode::kInvalid, result.admission.reason, {});
    if (response == nullptr || result.admission.response_json.size() > capacity) {
      result.handle_result = -1;
      return result;
    }
    std::memcpy(response, result.admission.response_json.data(),
                result.admission.response_json.size());
    result.handle_result = static_cast<int>(result.admission.response_json.size());
    return result;
  }
  const auto signal = nlohmann::json::parse(message, message + size, nullptr, false);
  if (signal.is_discarded() || !signal.is_object() || !signal.contains("bridge")) {
    return result;
  }
  // A `status=failed` row is the signaling layer reporting a join rejection to
  // the guest, not an incoming bridge join; it must reach the normal error path
  // and is not an admission decision.
  const auto status = signal.find("status");
  if (status != signal.end() && status->is_string() &&
      status->get_ref<const std::string&>() == "failed") {
    return result;
  }
  result.bridge_join = true;
  result.admission = EvaluateJoinSignal(signal, local_device_id, verifier, now_unix_seconds);
  if (result.admission.action == JoinSignalAdmission::Action::kPassThrough) {
    return result;
  }
  if (response == nullptr || result.admission.response_json.size() > capacity) {
    // The join must be consumed but the reply cannot be delivered: fail closed
    // rather than letting MiniRTC negotiate it.
    result.handle_result = -1;
    return result;
  }
  std::memcpy(response, result.admission.response_json.data(),
              result.admission.response_json.size());
  result.handle_result = static_cast<int>(result.admission.response_json.size());
  return result;
}

// ===========================================================================
// Process-wide bootstrap
// ===========================================================================

namespace {

std::once_flag g_bootstrap_once;
AdmissionBootstrap g_bootstrap;
std::unique_ptr<AdmissionVerifier> g_verifier;

bool EnvFlag(const char* name, bool default_value) {
  const char* raw = std::getenv(name);
  if (raw == nullptr || raw[0] == '\0') return default_value;
  std::string value(raw);
  std::transform(value.begin(), value.end(), value.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  if (value == "1" || value == "true" || value == "yes" || value == "on") return true;
  if (value == "0" || value == "false" || value == "no" || value == "off") return false;
  // An unparsable switch keeps the secure default instead of silently disabling
  // the admission hook.
  return default_value;
}

const char* EnvString(const char* name) {
  const char* raw = std::getenv(name);
  if (raw == nullptr || raw[0] == '\0') return nullptr;
  return raw;
}

}  // namespace

AdmissionConfig AdmissionConfigFromEnvironment() {
  AdmissionConfig config;
  config.enforce = EnvFlag("CROSSDESK_BRIDGE_ADMISSION_ENFORCE", true);
  if (const char* pubkey_file = EnvString("CROSSDESK_BRIDGE_ADMISSION_PUBKEY_FILE")) {
    config.pubkey_file = pubkey_file;
  }
  if (const char* issuer = EnvString("CROSSDESK_BRIDGE_ADMISSION_ISSUER")) {
    config.issuer = issuer;
  }
  return config;
}

AdmissionBootstrap EnsureAdmissionBootstrap() {
  std::call_once(g_bootstrap_once, [] {
    AdmissionConfig config = AdmissionConfigFromEnvironment();
    auto verifier = std::make_unique<AdmissionVerifier>(config);
    AdmissionBootstrap bootstrap;
    bootstrap.enforce = config.enforce;
    bootstrap.pubkey_file = config.pubkey_file;
    if (config.pubkey_file.empty()) {
      if (config.enforce) {
        bootstrap.error = "CROSSDESK_BRIDGE_ADMISSION_PUBKEY_FILE is not set";
      }
    } else {
      std::string error;
      bootstrap.keys_loaded = verifier->LoadKeysFromFile(&error);
      if (!bootstrap.keys_loaded) bootstrap.error = error;
    }
    g_verifier = std::move(verifier);
    g_bootstrap = bootstrap;
  });
  return g_bootstrap;
}

AdmissionVerifier* DefaultAdmissionVerifier() {
  EnsureAdmissionBootstrap();
  return g_verifier.get();
}

}  // namespace crossdesk::viewer
