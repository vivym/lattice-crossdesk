// C4 container admission checks (contracts/bridge-ticket.md §6 in the main
// Lattice repository).
//
// Pure logic only (viewer/bridge_admission.cpp): no Slint, no MiniRTC, no
// sockets and no network. The control-plane admission key is generated in this
// process with OpenSSL and never written to the repository, so no secret or
// private key fixture is committed. The JWT/join shapes below follow §6.2/§5.2.
//
// xmake b bridge_admission_test && xmake r bridge_admission_test
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "viewer/bridge_admission.h"

namespace {

using nlohmann::json;
using crossdesk::viewer::AdmissionBinding;
using crossdesk::viewer::AdmissionClaims;
using crossdesk::viewer::AdmissionCode;
using crossdesk::viewer::AdmissionConfig;
using crossdesk::viewer::AdmissionDecision;
using crossdesk::viewer::AdmissionVerifier;
using crossdesk::viewer::JoinSignalAdmission;
using crossdesk::viewer::JoinSignalFilterResult;

int g_failures = 0;

void Check(bool condition, const std::string& message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << "\n";
    ++g_failures;
  } else {
    std::cout << "ok: " << message << "\n";
  }
}

void CheckEq(long long actual, long long expected, const std::string& message) {
  if (actual != expected) {
    std::cerr << "FAIL: " << message << " (got " << actual << ", want " << expected
              << ")\n";
    ++g_failures;
  } else {
    std::cout << "ok: " << message << "\n";
  }
}

void CheckStr(const std::string& actual, const std::string& expected,
              const std::string& message) {
  if (actual != expected) {
    std::cerr << "FAIL: " << message << " (got \"" << actual << "\", want \""
              << expected << "\")\n";
    ++g_failures;
  } else {
    std::cout << "ok: " << message << "\n";
  }
}

void CheckContains(const std::string& haystack, const std::string& needle,
                   const std::string& message) {
  if (haystack.find(needle) == std::string::npos) {
    std::cerr << "FAIL: " << message << " (missing \"" << needle << "\" in \""
              << haystack << "\")\n";
    ++g_failures;
  } else {
    std::cout << "ok: " << message << "\n";
  }
}

// ---------------------------------------------------------------------------
// Frozen constants from contracts/bridge-ticket.md §1.2/§6.2.
// ---------------------------------------------------------------------------

constexpr char kIssuer[] = "https://control.lattice.internal";
constexpr char kAudience[] = "lattice-bridge-admission";
constexpr char kBridgeHost[] = "bh-3e9c1a72b4f08d51";
constexpr char kBridgeHostOther[] = "bh-0123456789abcdef";
constexpr char kBridgeSid[] = "bs-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f";
constexpr char kBridgeSidOther[] = "bs-11111111-2222-4333-8444-555555555555";
constexpr char kWorkerId[] = "w-1a2b3c4d";
constexpr char kWorkerIdOther[] = "w-deadbeef";
constexpr char kTargetMachine[] = "456064246";
constexpr char kTargetMachineOther[] = "123456789";
constexpr char kRendezvous[] = "brg-Q6FU0K7znAnQlKfrZZR2ag";
constexpr char kKid[] = "admission-1";

int64_t Now() { return 1796369950; }

std::string FreshJti() {
  static unsigned counter = 0;
  char buffer[40];
  const unsigned n = ++counter;
  std::snprintf(buffer, sizeof(buffer), "0a0b0c0d-%04x-4%03x-8%03x-%012x",
                n & 0xffffu, n & 0xfffu, n & 0xfffu, n);
  return buffer;
}

// ---------------------------------------------------------------------------
// base64url / RSA / JWT helpers. The signing keys live only in process memory.
// ---------------------------------------------------------------------------

const char kBase64Url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

std::string Base64UrlEncode(const std::string& data) {
  std::string out;
  out.reserve((data.size() + 2) / 3 * 4);
  size_t i = 0;
  for (; i + 3 <= data.size(); i += 3) {
    const unsigned block = (static_cast<unsigned char>(data[i]) << 16) |
                           (static_cast<unsigned char>(data[i + 1]) << 8) |
                           static_cast<unsigned char>(data[i + 2]);
    out.push_back(kBase64Url[(block >> 18) & 0x3f]);
    out.push_back(kBase64Url[(block >> 12) & 0x3f]);
    out.push_back(kBase64Url[(block >> 6) & 0x3f]);
    out.push_back(kBase64Url[block & 0x3f]);
  }
  const size_t rest = data.size() - i;
  if (rest == 1) {
    const unsigned block = static_cast<unsigned char>(data[i]) << 16;
    out.push_back(kBase64Url[(block >> 18) & 0x3f]);
    out.push_back(kBase64Url[(block >> 12) & 0x3f]);
  } else if (rest == 2) {
    const unsigned block = (static_cast<unsigned char>(data[i]) << 16) |
                           (static_cast<unsigned char>(data[i + 1]) << 8);
    out.push_back(kBase64Url[(block >> 18) & 0x3f]);
    out.push_back(kBase64Url[(block >> 12) & 0x3f]);
    out.push_back(kBase64Url[(block >> 6) & 0x3f]);
  }
  return out;
}

struct RsaKey {
  EVP_PKEY* key = nullptr;
  std::string modulus;   // base64url JWK n
  std::string exponent;  // base64url JWK e

  ~RsaKey() {
    if (key) EVP_PKEY_free(key);
  }
};

// Signing keys are generated in main(); all helpers below sign/verify with them.
RsaKey g_key1;
RsaKey g_key2;

bool GenerateRsaKey(RsaKey* out) {
  out->key = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(2048));
  if (!out->key) return false;
  BIGNUM* modulus = nullptr;
  BIGNUM* exponent = nullptr;
  if (EVP_PKEY_get_bn_param(out->key, OSSL_PKEY_PARAM_RSA_N, &modulus) != 1 ||
      EVP_PKEY_get_bn_param(out->key, OSSL_PKEY_PARAM_RSA_E, &exponent) != 1) {
    BN_free(modulus);
    BN_free(exponent);
    return false;
  }
  std::string n(BN_num_bytes(modulus), '\0');
  BN_bn2bin(modulus, reinterpret_cast<unsigned char*>(n.data()));
  std::string e(BN_num_bytes(exponent), '\0');
  BN_bn2bin(exponent, reinterpret_cast<unsigned char*>(e.data()));
  BN_free(modulus);
  BN_free(exponent);
  out->modulus = Base64UrlEncode(n);
  out->exponent = Base64UrlEncode(e);
  return true;
}

std::string Jwk(const RsaKey& key, const std::string& kid) {
  json jwk = {{"kty", "RSA"}, {"alg", "RS256"}, {"use", "sig"}, {"kid", kid},
              {"n", key.modulus}, {"e", key.exponent}};
  return jwk.dump();
}

std::string Jwks(const std::vector<std::pair<const RsaKey*, std::string>>& keys) {
  json list = json::array();
  for (const auto& [key, kid] : keys) {
    list.push_back(json::parse(Jwk(*key, kid)));
  }
  json document = {{"keys", list}};
  return document.dump();
}

// Multi-key JWKS where one entry has no kid: the kid would be ambiguous, so the
// whole file must be refused.
std::string MultiKeyJwksWithMissingKid() {
  json first = json::parse(Jwk(g_key1, kKid));
  json second = {{"kty", "RSA"}, {"alg", "RS256"}, {"n", g_key2.modulus},
                 {"e", g_key2.exponent}};
  return json{{"keys", json::array({first, second})}}.dump();
}

std::string PublicPem(const RsaKey& key) {
  BIO* bio = BIO_new(BIO_s_mem());
  if (!bio) return {};
  std::string pem;
  if (PEM_write_bio_PUBKEY(bio, key.key) == 1) {
    char* data = nullptr;
    const long size = BIO_get_mem_data(bio, &data);
    if (size > 0) pem.assign(data, static_cast<size_t>(size));
  }
  BIO_free(bio);
  return pem;
}

std::string SignRs256(const RsaKey& key, const std::string& input) {
  EVP_MD_CTX* context = EVP_MD_CTX_new();
  if (!context) return {};
  std::string signature;
  size_t size = 0;
  if (EVP_DigestSignInit(context, nullptr, EVP_sha256(), nullptr, key.key) == 1 &&
      EVP_DigestSign(context, nullptr, &size,
                     reinterpret_cast<const unsigned char*>(input.data()),
                     input.size()) == 1) {
    signature.assign(size, '\0');
    if (EVP_DigestSign(context, reinterpret_cast<unsigned char*>(signature.data()),
                       &size, reinterpret_cast<const unsigned char*>(input.data()),
                       input.size()) == 1) {
      signature.resize(size);
    } else {
      signature.clear();
    }
  }
  EVP_MD_CTX_free(context);
  return signature;
}

std::string MakeToken(const RsaKey& signer, const json& claims,
                      const std::string& kid = kKid,
                      const std::string& alg = "RS256", bool include_kid = true) {
  json header = {{"typ", "JWT"}, {"alg", alg}};
  if (include_kid) header["kid"] = kid;
  const std::string signing_input =
      Base64UrlEncode(header.dump()) + "." + Base64UrlEncode(claims.dump());
  return signing_input + "." + Base64UrlEncode(SignRs256(signer, signing_input));
}

// Builds a token whose payload JSON text is supplied verbatim (duplicate-key and
// tampering cases) and signs over it like a real RS256 issuer would.
std::string MakeTokenWithPayloadText(const RsaKey& signer, const std::string& payload_text,
                                     const std::string& kid = kKid) {
  json header = {{"typ", "JWT"}, {"alg", "RS256"}, {"kid", kid}};
  const std::string signing_input =
      Base64UrlEncode(header.dump()) + "." + Base64UrlEncode(payload_text);
  return signing_input + "." + Base64UrlEncode(SignRs256(signer, signing_input));
}

json DefaultClaims(const std::string& jti = FreshJti(), int64_t now = Now()) {
  return json{{"iss", kIssuer},
              {"aud", kAudience},
              {"sub", std::string("bridge:") + kBridgeHost},
              {"sid", "6a0f2b4c-3d5e-4f60-8a1b-2c3d4e5f6a7b"},
              {"bridge_sid", kBridgeSid},
              {"bridge_host", kBridgeHost},
              {"worker_id", kWorkerId},
              {"target_machine", kTargetMachine},
              {"machine", kRendezvous},
              {"jti", jti},
              {"nonce", "AAAAAAAAAAAAAAAAAAAAAA"},
              {"iat", now},
              {"nbf", now},
              {"exp", now + 60}};
}

AdmissionBinding DefaultBinding() {
  AdmissionBinding binding;
  binding.target_machine = kTargetMachine;
  binding.bridge_sid = kBridgeSid;
  binding.bridge_host = kBridgeHost;
  binding.worker_id = kWorkerId;
  binding.ticket_sub = std::string("bridge:") + kBridgeHost;
  return binding;
}

std::unique_ptr<AdmissionVerifier> MakeVerifier(const std::string& keys, bool enforce = true,
                                                std::string* error = nullptr) {
  AdmissionConfig config;
  config.enforce = enforce;
  auto verifier = std::make_unique<AdmissionVerifier>(config);
  std::string load_error;
  if (!verifier->LoadKeysFromText(keys, &load_error)) {
    if (error) *error = load_error;
    return nullptr;
  }
  return verifier;
}

std::string WriteTempFile(const std::string& content) {
  char path[] = "/tmp/c4-admission-XXXXXX";
  const int fd = mkstemp(path);
  if (fd < 0) return {};
  const ssize_t written = ::write(fd, content.data(), content.size());
  ::close(fd);
  if (written != static_cast<ssize_t>(content.size())) {
    ::unlink(path);
    return {};
  }
  return path;
}

bool OverwriteFile(const std::string& path, const std::string& content) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  if (!output) return false;
  output << content;
  return output.good();
}

void SetEnv(const char* name, const char* value) {
  if (value == nullptr) {
    unsetenv(name);
  } else {
    setenv(name, value, 1);
  }
}

// ---------------------------------------------------------------------------
// §5.2 join extra row / §6.3 checks.
// ---------------------------------------------------------------------------

json BridgeRow(const std::string& token) {
  return json{{"v", 1},
              {"admission", token},
              {"bridge_sid", kBridgeSid},
              {"bridge_host", kBridgeHost},
              {"worker_id", kWorkerId},
              {"target_machine", kTargetMachine}};
}

json JoinSignal(const std::string& type, json row, const std::string& ticket = {}) {
  json signal = {{"type", type},
                 {"transmission_id", kTargetMachine},
                 {"user_id", "C-12345"},
                 {"status", "success"},
                 {"bridge", std::move(row)}};
  if (!ticket.empty()) signal["ticket"] = ticket;
  return signal;
}

JoinSignalFilterResult Filter(const json& signal, AdmissionVerifier& verifier,
                              std::string* response = nullptr, size_t capacity = 8192,
                              const std::string& device = kTargetMachine) {
  const std::string payload = signal.dump();
  std::string buffer(capacity, '\0');
  auto result = crossdesk::viewer::FilterIncomingJoinSignal(
      payload.data(), payload.size(), device, verifier, Now(),
      capacity == 0 ? nullptr : buffer.data(), capacity);
  if (response) {
    response->assign(buffer.data(),
                     result.handle_result > 0 ? static_cast<size_t>(result.handle_result) : 0);
  }
  return result;
}

// §6.2 shape used by the C3 ticket the join carries (decoded, not verified).
json TicketClaims(const std::string& sub = std::string("bridge:") + kBridgeHost) {
  return json{{"iss", kIssuer},
              {"aud", "crossdesk-host"},
              {"sub", sub},
              {"machine", kTargetMachine},
              {"jti", FreshJti()},
              {"exp", Now() + 60}};
}

// ---------------------------------------------------------------------------
// Tests: local key material.
// ---------------------------------------------------------------------------

void TestKeyLoading() {
  std::cout << "\n-- key material --\n";
  const std::string jwks = Jwks({{&g_key1, kKid}});

  std::string error;
  auto verifier = MakeVerifier(jwks, true, &error);
  Check(verifier != nullptr, "loads a JWKS admission key");
  if (!verifier) return;
  Check(verifier->keys_loaded(), "JWKS reports keys loaded");

  auto pem_verifier = MakeVerifier(PublicPem(g_key1), true, &error);
  Check(pem_verifier != nullptr, "loads a PEM admission public key");
  if (pem_verifier) {
    const std::string token = MakeToken(g_key1, DefaultClaims());
    const auto decision = pem_verifier->Verify(token, DefaultBinding(), Now());
    Check(decision.accepted(), "PEM key verifies a token with any well-formed kid");
  }

  auto multi = MakeVerifier(Jwks({{&g_key1, kKid}, {&g_key2, "admission-2"}}), true, &error);
  Check(multi != nullptr, "loads a JWKS with two rotation keys");
  if (multi) {
    const auto decision =
        multi->Verify(MakeToken(g_key2, DefaultClaims(), "admission-2"), DefaultBinding(), Now());
    Check(decision.accepted(), "JWKS selects the signing key by kid");
  }

  for (const auto& [name, text] :
       std::vector<std::pair<std::string, std::string>>{
           {"garbage", "this is not a key"},
           {"empty", ""},
           {"non-rsa kty", R"({"kty":"OKP","crv":"Ed25519","x":"AAAA"})"},
           {"missing n/e", R"({"kty":"RSA","kid":"admission-1"})"},
           {"duplicate kid",
            Jwks({{&g_key1, kKid}, {&g_key2, kKid}})},
           {"bad base64url", R"({"kty":"RSA","kid":"admission-1","n":"!!!!","e":"AQAB"})"},
           {"multi-key without kid", MultiKeyJwksWithMissingKid()}}) {
    std::string load_error;
    auto rejected = MakeVerifier(text, true, &load_error);
    Check(rejected == nullptr, "rejects unusable key material: " + name);
    Check(!load_error.empty(), "unusable key material carries a reason: " + name);
  }

  AdmissionConfig config;
  config.pubkey_file = "/tmp/c4-admission-does-not-exist";
  AdmissionVerifier missing_file(config);
  std::string file_error;
  Check(!missing_file.LoadKeysFromFile(&file_error), "missing key file fails to load");
  Check(!file_error.empty(), "missing key file reports a reason");

  AdmissionConfig unset;
  AdmissionVerifier unset_verifier(unset);
  std::string unset_error;
  Check(!unset_verifier.LoadKeysFromFile(&unset_error),
        "unset CROSSDESK_BRIDGE_ADMISSION_PUBKEY_FILE fails to load");
  const auto fail_closed = unset_verifier.Verify(MakeToken(g_key1, DefaultClaims()),
                                                 DefaultBinding(), Now());
  Check(!fail_closed.accepted(), "verifier without a key rejects a well-formed token (fail closed)");
  Check(fail_closed.code == AdmissionCode::kInvalid, "unconfigured verifier rejects as invalid");
}

// ---------------------------------------------------------------------------
// Tests: token signature / claims / time (contract §6.3 steps 2-3).
// ---------------------------------------------------------------------------

void TestTokenChecks() {
  std::cout << "\n-- token checks --\n";
  auto verifier = MakeVerifier(Jwks({{&g_key1, kKid}}));
  Check(verifier != nullptr, "admission verifier for token checks");
  if (!verifier) return;

  const std::string jti = FreshJti();
  const std::string token = MakeToken(g_key1, DefaultClaims(jti));
  const auto accepted = verifier->Verify(token, DefaultBinding(), Now());
  Check(accepted.accepted(), "accepts a valid C4 token");
  Check(accepted.code == AdmissionCode::kAccepted, "accepted decision code");
  CheckStr(accepted.claims.jti, jti, "accepted decision exposes the jti for audit");
  CheckStr(accepted.claims.bridge_sid, kBridgeSid, "accepted decision exposes bridge_sid");
  Check(accepted.claims.exp == Now() + 60, "accepted decision exposes exp");
  CheckEq(static_cast<long long>(verifier->replay_entries()), 1, "accepted token consumes its jti");

  Check(verifier->Verify(token, DefaultBinding(), Now()).code == AdmissionCode::kReplay,
        "second use of the same token is a replay");
  Check(verifier->Verify(MakeToken(g_key1, DefaultClaims()), DefaultBinding(), Now()).accepted(),
        "a fresh jti is accepted after a consumed one");

  // Expired / clock window.
  Check(verifier->Verify(MakeToken(g_key1, DefaultClaims(FreshJti(), Now() - 180)),
                         DefaultBinding(), Now())
                .code == AdmissionCode::kExpired,
        "expired token is rejected as expired");
  Check(verifier->Verify(MakeToken(g_key1, DefaultClaims(FreshJti(), Now() - 30)),
                         DefaultBinding(), Now())
            .accepted(),
        "token inside the ±60 s clock skew is accepted");
  {
    json claims = DefaultClaims();
    claims["nbf"] = Now() + 120;
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kExpired,
          "nbf beyond the clock skew is rejected as expired");
  }
  {
    json claims = DefaultClaims();
    claims["exp"] = Now() + 360;
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kExpired,
          "exp beyond the 300 s defensive lifetime is rejected as expired");
  }
  {
    json claims = DefaultClaims();
    claims["exp"] = Now() + 30;
    claims["nbf"] = Now() + 40;
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kExpired,
          "empty validity window is rejected as expired");
  }
  {
    json claims = DefaultClaims();
    claims["exp"] = std::to_string(Now() + 60);
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kInvalid,
          "non-integer exp is rejected as invalid");
  }
  {
    json claims = DefaultClaims();
    claims.erase("nbf");
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kInvalid,
          "missing nbf is rejected as invalid");
  }

  // aud / iss.
  {
    json claims = DefaultClaims();
    claims["aud"] = "crossdesk-bridge";
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kInvalid,
          "wrong aud is rejected");
  }
  {
    json claims = DefaultClaims();
    claims["aud"] = json::array({kAudience});
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).accepted(),
          "aud array containing the admission audience is accepted");
  }
  {
    json claims = DefaultClaims();
    claims["aud"] = json::array({"crossdesk-bridge"});
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kInvalid,
          "aud array without the admission audience is rejected");
  }
  {
    json claims = DefaultClaims();
    claims["iss"] = "https://control.evil.internal";
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kInvalid,
          "wrong iss is rejected");
  }

  // Frozen §1.2 shapes.
  {
    json claims = DefaultClaims();
    claims["jti"] = "not-a-uuid";
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kInvalid,
          "non-uuid jti is rejected");
  }
  {
    json claims = DefaultClaims();
    claims["jti"] = "6A0F2B4C-3D5E-4F60-8A1B-2C3D4E5F6A7B";
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kInvalid,
          "uppercase jti is rejected");
  }
  {
    json claims = DefaultClaims();
    claims["bridge_host"] = "bh-XYZ";
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kInvalid,
          "malformed bridge_host is rejected");
  }
  {
    json claims = DefaultClaims();
    claims["worker_id"] = "w-1234567890";
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kInvalid,
          "malformed worker_id is rejected");
  }
  {
    json claims = DefaultClaims();
    claims["bridge_sid"] = "bs-not-a-uuid";
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kInvalid,
          "malformed bridge_sid is rejected");
  }

  // Signature / header / parsing.
  {
    json claims = DefaultClaims();
    Check(verifier->Verify(MakeToken(g_key2, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kInvalid,
          "token signed by the wrong key is rejected");
  }
  {
    const std::string hs_token = MakeToken(g_key1, DefaultClaims(), kKid, "HS256");
    Check(verifier->Verify(hs_token, DefaultBinding(), Now()).code == AdmissionCode::kInvalid,
          "HS256 token is rejected");
  }
  {
    json claims = DefaultClaims();
    const std::string token_without_alg = [&] {
      json header = {{"typ", "JWT"}, {"kid", kKid}};
      const std::string signing_input =
          Base64UrlEncode(header.dump()) + "." + Base64UrlEncode(claims.dump());
      return signing_input + "." + Base64UrlEncode(SignRs256(g_key1, signing_input));
    }();
    Check(verifier->Verify(token_without_alg, DefaultBinding(), Now()).code ==
              AdmissionCode::kInvalid,
          "token without alg is rejected");
  }
  {
    const std::string no_kid = MakeToken(g_key1, DefaultClaims(), kKid, "RS256", false);
    Check(verifier->Verify(no_kid, DefaultBinding(), Now()).code == AdmissionCode::kInvalid,
          "token without kid is rejected");
  }
  {
    const std::string unknown_kid =
        MakeToken(g_key1, DefaultClaims(), "admission-9");
    const auto decision = verifier->Verify(unknown_kid, DefaultBinding(), Now());
    Check(decision.code == AdmissionCode::kInvalid, "unknown kid is rejected");
    CheckContains(decision.reason, "unknown", "unknown kid reason is recorded");
  }
  {
    // Tamper with the payload after signing.
    const std::string token = MakeToken(g_key1, DefaultClaims());
    std::string tampered = token;
    const size_t payload_start = tampered.find('.') + 1;
    tampered[payload_start + 2] =
        tampered[payload_start + 2] == 'A' ? 'B' : 'A';
    Check(verifier->Verify(tampered, DefaultBinding(), Now()).code == AdmissionCode::kInvalid,
          "tampered payload is rejected");
  }
  {
    Check(verifier->Verify("only.two", DefaultBinding(), Now()).code == AdmissionCode::kInvalid,
          "two-segment token is rejected");
    Check(verifier->Verify("", DefaultBinding(), Now()).code == AdmissionCode::kMissing,
          "empty token is missing");
    const std::string huge(9000, 'a');
    Check(verifier->Verify(huge, DefaultBinding(), Now()).code == AdmissionCode::kInvalid,
          "oversized token is rejected");
  }
  {
    // Duplicate `exp` claims must not be interpreted ambiguously.
    const std::string payload = DefaultClaims().dump();
    std::string duplicated = payload.substr(0, payload.size() - 1) +
                             ",\"exp\":" + std::to_string(Now() + 60) + "}";
    Check(verifier->Verify(MakeTokenWithPayloadText(g_key1, duplicated), DefaultBinding(),
                           Now())
                  .code == AdmissionCode::kInvalid,
          "duplicate exp claim is rejected");
  }
}

// ---------------------------------------------------------------------------
// Tests: §6.3 steps 4-6 binding.
// ---------------------------------------------------------------------------

void TestBindingChecks() {
  std::cout << "\n-- binding checks --\n";
  auto verifier = MakeVerifier(Jwks({{&g_key1, kKid}}));
  if (!verifier) {
    Check(false, "admission verifier for binding checks");
    return;
  }
  auto rejects = [&verifier](const AdmissionBinding& binding) {
    return verifier->Verify(MakeToken(g_key1, DefaultClaims()), binding, Now()).code ==
           AdmissionCode::kInvalid;
  };

  {
    AdmissionBinding binding = DefaultBinding();
    binding.target_machine = kTargetMachineOther;
    Check(rejects(binding), "target_machine mismatch is rejected");
  }
  {
    AdmissionBinding binding = DefaultBinding();
    binding.target_machine.clear();
    Check(rejects(binding), "missing container device id is rejected");
  }
  {
    AdmissionBinding binding = DefaultBinding();
    binding.bridge_sid = kBridgeSidOther;
    Check(rejects(binding), "bridge_sid mismatch is rejected");
  }
  {
    AdmissionBinding binding = DefaultBinding();
    binding.bridge_host = kBridgeHostOther;
    Check(rejects(binding), "bridge_host mismatch is rejected");
  }
  {
    AdmissionBinding binding = DefaultBinding();
    binding.worker_id = kWorkerIdOther;
    Check(rejects(binding), "worker_id mismatch is rejected");
  }
  {
    AdmissionBinding binding = DefaultBinding();
    binding.ticket_sub = std::string("bridge:") + kBridgeHostOther;
    Check(rejects(binding), "C4.sub != C3 ticket sub is rejected");
  }
  {
    json claims = DefaultClaims();
    claims["sub"] = "user:alice";
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kInvalid,
          "non-bridge sub is rejected");
  }
  {
    json claims = DefaultClaims();
    claims["sub"] = std::string("bridge:") + kBridgeHostOther;
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).code ==
              AdmissionCode::kInvalid,
          "sub that does not match the token bridge_host is rejected");
  }
  {
    // C4.machine is the rendezvous and is audit-only (§6.3 step 5), so a
    // different rendezvous value must not block the binding checks.
    json claims = DefaultClaims();
    claims["machine"] = "brg-AAAAAAAAAAAAAAAAAAAAAA";
    Check(verifier->Verify(MakeToken(g_key1, claims), DefaultBinding(), Now()).accepted(),
          "C4.machine stays audit-only and does not gate admission");
  }
}

// ---------------------------------------------------------------------------
// Tests: one-time jti behaviour around the replay cache.
// ---------------------------------------------------------------------------

void TestReplayCache() {
  std::cout << "\n-- replay cache --\n";
  AdmissionConfig config;
  config.replay_capacity = 2;
  auto verifier = std::make_unique<AdmissionVerifier>(config);
  std::string error;
  Check(verifier->LoadKeysFromText(Jwks({{&g_key1, kKid}}), &error),
        "verifier for replay cache policy");
  Check(verifier->Verify(MakeToken(g_key1, DefaultClaims()), DefaultBinding(), Now()).accepted(),
        "first token fits the replay cache");
  Check(verifier->Verify(MakeToken(g_key1, DefaultClaims()), DefaultBinding(), Now()).accepted(),
        "second token fits the replay cache");
  const auto full =
      verifier->Verify(MakeToken(g_key1, DefaultClaims()), DefaultBinding(), Now());
  Check(!full.accepted(), "replay cache exhaustion fails closed");
  Check(full.code == AdmissionCode::kInvalid, "replay cache exhaustion is an invalid token");
  CheckContains(full.reason, "cache", "replay cache exhaustion reason is recorded");
  verifier->ClearReplayCache();
  CheckEq(static_cast<long long>(verifier->replay_entries()), 0, "ClearReplayCache empties the cache");
  Check(verifier->Verify(MakeToken(g_key1, DefaultClaims()), DefaultBinding(), Now()).accepted(),
        "cleared replay cache accepts a token again");
}

// ---------------------------------------------------------------------------
// Tests: join signal hook (§5.2 / §6.3 step 1-7) and the adapter reply.
// ---------------------------------------------------------------------------

void TestJoinSignalHook() {
  std::cout << "\n-- join signal hook --\n";
  auto verifier = MakeVerifier(Jwks({{&g_key1, kKid}}));
  if (!verifier) {
    Check(false, "admission verifier for join hook");
    return;
  }

  {
    // Direct-mode join: no bridge row, nothing to verify, nothing consumed.
    json direct = {{"type", "user_join_transmission"},
                   {"transmission_id", kTargetMachine},
                   {"user_id", "C-12345"},
                   {"status", "success"}};
    std::string response;
    const auto result = Filter(direct, *verifier, &response);
    CheckEq(result.handle_result, 0, "direct-mode join passes through");
    Check(!result.bridge_join, "direct-mode join is not marked as a bridge join");
    CheckEq(static_cast<long long>(verifier->replay_entries()), 0,
            "direct-mode join consumes no C4");
  }
  {
    const std::string token = MakeToken(g_key1, DefaultClaims());
    std::string response;
    const auto result = Filter(JoinSignal("user_join_transmission", BridgeRow(token)),
                               *verifier, &response);
    CheckEq(result.handle_result, 0, "valid bridge join passes through");
    Check(result.bridge_join, "valid bridge join is marked as a bridge join");
    CheckEq(static_cast<long long>(verifier->replay_entries()), 1,
            "valid bridge join consumes the C4 jti");
  }
  {
    // A replayed join is consumed and reported as BRIDGE_ADMISSION_REPLAY.
    const std::string token = MakeToken(g_key1, DefaultClaims());
    Filter(JoinSignal("user_join_transmission", BridgeRow(token)), *verifier);
    std::string response;
    const auto replay = Filter(JoinSignal("user_join_transmission", BridgeRow(token)),
                               *verifier, &response);
    Check(replay.handle_result > 0, "replayed bridge join is consumed");
    Check(replay.admission.code == AdmissionCode::kReplay,
          "replayed bridge join reports a replay");
    CheckStr(replay.admission.error_code, "BRIDGE_ADMISSION_REPLAY",
             "replayed bridge join exposes the contract error code");
    CheckContains(response, "bridge_admission_rejected", "replay reply has the reject envelope");
    Check(response.find(token) == std::string::npos,
          "rejection reply never contains the C4 token");
  }
  {
    json row = BridgeRow(MakeToken(g_key1, DefaultClaims()));
    row.erase("admission");
    std::string response;
    const auto result = Filter(JoinSignal("user_join_transmission", row), *verifier, &response);
    Check(result.handle_result > 0, "join without admission token is consumed");
    Check(result.admission.code == AdmissionCode::kMissing,
          "join without admission token reports missing");
    CheckStr(result.admission.error_code, "BRIDGE_ADMISSION_MISSING",
             "missing admission exposes BRIDGE_ADMISSION_MISSING");
  }
  {
    json row = BridgeRow(MakeToken(g_key1, DefaultClaims()));
    row["v"] = 2;
    const auto result = Filter(JoinSignal("user_join_transmission", row), *verifier);
    Check(result.handle_result > 0, "unsupported bridge row version is consumed");
    Check(result.admission.code == AdmissionCode::kMissing,
          "unsupported bridge row version reports missing");
  }
  {
    const auto result =
        Filter(JoinSignal("user_join_transmission", json(true)), *verifier);
    Check(result.handle_result > 0, "non-object bridge row is consumed");
    Check(result.admission.code == AdmissionCode::kMissing,
          "non-object bridge row reports missing");
  }
  {
    json row = BridgeRow(MakeToken(g_key1, DefaultClaims()));
    row.erase("bridge_sid");
    const auto result = Filter(JoinSignal("user_join_transmission", row), *verifier);
    Check(result.handle_result > 0, "missing binding field is consumed");
    Check(result.admission.code == AdmissionCode::kInvalid,
          "missing binding field reports invalid");
  }
  {
    json row = BridgeRow(MakeToken(g_key1, DefaultClaims()));
    row["target_machine"] = kTargetMachineOther;
    const auto result = Filter(JoinSignal("user_join_transmission", row), *verifier);
    Check(result.handle_result > 0, "bridge row for another container is consumed");
    Check(result.admission.code == AdmissionCode::kInvalid,
          "bridge row for another container reports invalid");
  }
  {
    const std::string expired_token =
        MakeToken(g_key1, DefaultClaims(FreshJti(), Now() - 180));
    std::string response;
    const auto result = Filter(
        JoinSignal("user_join_transmission", BridgeRow(expired_token)), *verifier,
        &response);
    Check(result.handle_result > 0, "expired bridge join is consumed");
    Check(result.admission.code == AdmissionCode::kExpired,
          "expired bridge join reports expired");
    CheckStr(result.admission.error_code, "BRIDGE_ADMISSION_EXPIRED",
             "expired bridge join exposes BRIDGE_ADMISSION_EXPIRED");
    Check(response.find(expired_token) == std::string::npos,
          "expired rejection reply never contains the C4 token");
  }
  {
    // The C3 ticket subject is part of the §6.3 step 5 binding.
    const std::string c4 = MakeToken(g_key1, DefaultClaims());
    const std::string good_ticket = MakeToken(
        g_key2, TicketClaims(), "ticket-kid");
    const auto accepted =
        Filter(JoinSignal("user_join_transmission", BridgeRow(c4), good_ticket), *verifier);
    CheckEq(accepted.handle_result, 0, "join with a matching C3 ticket subject is accepted");

    const std::string other_ticket =
        MakeToken(g_key2, TicketClaims(std::string("bridge:") + kBridgeHostOther), "ticket-kid");
    const auto rejected = Filter(
        JoinSignal("user_join_transmission",
                   BridgeRow(MakeToken(g_key1, DefaultClaims())), other_ticket),
        *verifier);
    Check(rejected.handle_result > 0, "join whose C3 ticket subject differs is consumed");
    Check(rejected.admission.code == AdmissionCode::kInvalid,
          "join whose C3 ticket subject differs reports invalid");
  }
  {
    const auto result = Filter(
        JoinSignal("user_join_transmission",
                   BridgeRow(MakeToken(g_key1, DefaultClaims())), "not-a-jwt"),
        *verifier);
    Check(result.handle_result > 0, "join with a malformed C3 ticket is consumed");
  }
  {
    // The adapter reply must fit its signaling buffer; otherwise fail closed.
    std::string response;
    const auto result = Filter(
        JoinSignal("user_join_transmission", BridgeRow("not-a-token")), *verifier,
        &response, 8);
    CheckEq(result.handle_result, -1, "rejection that cannot be delivered fails closed");
    Check(result.admission.code == AdmissionCode::kInvalid, "fail-closed rejection keeps the code");
  }
  {
    // Other signaling types carrying the word "bridge" must pass untouched.
    json offer = {{"type", "offer"}, {"bridge", "not-a-row"}};
    const auto result = Filter(offer, *verifier);
    CheckEq(result.handle_result, 0, "non-join signal passes through even with bridge text");
    Check(!result.bridge_join, "non-join signal is never treated as a bridge join");
  }
  {
    // A failed join notification (the guest-side rejection mirror) is not an
    // incoming bridge join and must reach the normal error path untouched.
    const size_t before = verifier->replay_entries();
    json failed = JoinSignal("user_join_transmission",
                             BridgeRow(MakeToken(g_key1, DefaultClaims())));
    failed["status"] = "failed";
    std::string response;
    const auto result = Filter(failed, *verifier, &response);
    CheckEq(result.handle_result, 0, "failed join notification passes through");
    Check(!result.bridge_join, "failed join notification is not treated as a bridge join");
    Check(verifier->replay_entries() == before,
          "failed join notification consumes no C4");
  }
  {
    // A bridge join larger than the parser budget fails closed instead of
    // reaching MiniRTC unchecked.
    std::string oversized = R"({"type":"user_join_transmission","bridge":")";
    oversized.append(70 * 1024, 'a');
    oversized += R"("})";
    std::string response;
    std::string buffer(8192, '\0');
    const auto result = crossdesk::viewer::FilterIncomingJoinSignal(
        oversized.data(), oversized.size(), kTargetMachine, *verifier, Now(),
        buffer.data(), buffer.size());
    Check(result.handle_result > 0, "oversized bridge join is consumed");
    Check(result.admission.code == AdmissionCode::kInvalid,
          "oversized bridge join reports invalid");
    CheckContains(result.admission.reason, "size limit",
                  "oversized bridge join reason is recorded");
  }
}

// ---------------------------------------------------------------------------
// Tests: policy (enforcement switch) and process bootstrap.
// ---------------------------------------------------------------------------

void TestEnforcementPolicy() {
  std::cout << "\n-- enforcement policy --\n";
  {
    // The lab-only switch is the only way a bridge join may skip C4.
    auto verifier = MakeVerifier(Jwks({{&g_key1, kKid}}), false);
    Check(verifier != nullptr, "verifier with enforcement disabled");
    std::string response;
    const auto result = Filter(
        JoinSignal("user_join_transmission", BridgeRow("not-a-token")), *verifier,
        &response);
    CheckEq(result.handle_result, 0, "enforcement disabled passes an invalid bridge join");
    Check(result.admission.degraded, "enforcement disabled marks the join degraded");
    CheckEq(static_cast<long long>(verifier->replay_entries()), 0,
            "enforcement disabled consumes no C4");
  }
  {
    AdmissionConfig config;
    config.enforce = false;
    AdmissionVerifier no_keys(config);
    const auto result = Filter(
        JoinSignal("user_join_transmission", BridgeRow("not-a-token")), no_keys);
    CheckEq(result.handle_result, 0, "enforcement disabled without a key still passes (degraded)");
    Check(result.admission.degraded, "enforcement disabled without a key is degraded");
  }

  // Environment parsing.
  const char* names[] = {"CROSSDESK_BRIDGE_ADMISSION_ENFORCE",
                         "CROSSDESK_BRIDGE_ADMISSION_PUBKEY_FILE",
                         "CROSSDESK_BRIDGE_ADMISSION_ISSUER"};
  for (const char* name : names) SetEnv(name, nullptr);
  {
    const auto config = crossdesk::viewer::AdmissionConfigFromEnvironment();
    Check(config.enforce, "enforcement defaults to on");
    Check(config.pubkey_file.empty(), "no admission key file by default");
    CheckStr(config.issuer, kIssuer, "default issuer matches the frozen contract");
    CheckStr(config.audience, kAudience, "audience is the frozen C4 audience");
    Check(config.clock_skew_seconds == 60, "default clock skew is 60 s");
    Check(config.max_token_lifetime_seconds == 300,
          "default defensive C4 lifetime is 300 s");
  }
  SetEnv("CROSSDESK_BRIDGE_ADMISSION_ENFORCE", "false");
  SetEnv("CROSSDESK_BRIDGE_ADMISSION_ISSUER", "https://control.lab.internal");
  SetEnv("CROSSDESK_BRIDGE_ADMISSION_PUBKEY_FILE", "/run/crossdesk/admission.jwks");
  {
    const auto config = crossdesk::viewer::AdmissionConfigFromEnvironment();
    Check(!config.enforce, "CROSSDESK_BRIDGE_ADMISSION_ENFORCE=false disables enforcement");
    CheckStr(config.issuer, "https://control.lab.internal", "issuer environment override");
    CheckStr(config.pubkey_file, "/run/crossdesk/admission.jwks",
             "admission key file environment override");
  }
  SetEnv("CROSSDESK_BRIDGE_ADMISSION_ENFORCE", "maybe");
  Check(crossdesk::viewer::AdmissionConfigFromEnvironment().enforce,
        "unparsable enforcement value keeps the secure default");
  for (const char* name : names) SetEnv(name, nullptr);

  CheckStr(crossdesk::viewer::AdmissionErrorCode(AdmissionCode::kMissing),
           "BRIDGE_ADMISSION_MISSING", "missing error code");
  CheckStr(crossdesk::viewer::AdmissionErrorCode(AdmissionCode::kInvalid),
           "BRIDGE_ADMISSION_INVALID", "invalid error code");
  CheckStr(crossdesk::viewer::AdmissionErrorCode(AdmissionCode::kReplay),
           "BRIDGE_ADMISSION_REPLAY", "replay error code");
  CheckStr(crossdesk::viewer::AdmissionErrorCode(AdmissionCode::kExpired),
           "BRIDGE_ADMISSION_EXPIRED", "expired error code");
  CheckStr(crossdesk::viewer::AdmissionAuditName(AdmissionCode::kReplay), "admission_replay",
           "replay audit name");
}

void TestKeyRotationFromFile() {
  std::cout << "\n-- key file refresh --\n";
  const std::string path = WriteTempFile(Jwks({{&g_key1, kKid}}));
  Check(!path.empty(), "wrote a temporary admission JWKS");
  if (path.empty()) return;

  AdmissionConfig config;
  config.pubkey_file = path;
  AdmissionVerifier verifier(config);
  std::string error;
  Check(verifier.LoadKeysFromFile(&error), "loads the admission JWKS from a file");

  const std::string rotated = MakeToken(g_key2, DefaultClaims(), "admission-2");
  Check(verifier.Verify(rotated, DefaultBinding(), Now()).code == AdmissionCode::kInvalid,
        "a kid outside the loaded JWKS is rejected");

  // The deployment replaces the local JWKS with the rotated key. The next
  // unknown kid triggers exactly one on-disk refresh; no network is involved.
  Check(OverwriteFile(path, Jwks({{&g_key2, "admission-2"}})),
        "rotated the admission JWKS on disk");
  const auto after_rotation = verifier.Verify(
      MakeToken(g_key2, DefaultClaims(), "admission-2"), DefaultBinding(), Now());
  Check(after_rotation.accepted(), "unknown kid refreshes the local JWKS once and accepts");
  ::unlink(path.c_str());
}

void TestBootstrap() {
  std::cout << "\n-- process bootstrap --\n";
  for (const char* name : {"CROSSDESK_BRIDGE_ADMISSION_ENFORCE",
                           "CROSSDESK_BRIDGE_ADMISSION_PUBKEY_FILE",
                           "CROSSDESK_BRIDGE_ADMISSION_ISSUER"}) {
    SetEnv(name, nullptr);
  }
  const auto bootstrap = crossdesk::viewer::EnsureAdmissionBootstrap();
  Check(bootstrap.enforce, "bootstrap keeps enforcement on by default");
  Check(!bootstrap.keys_loaded,
        "bootstrap reports that no admission key file is configured");
  CheckContains(bootstrap.error, "CROSSDESK_BRIDGE_ADMISSION_PUBKEY_FILE",
                "bootstrap explains the missing key configuration");

  auto* verifier = crossdesk::viewer::DefaultAdmissionVerifier();
  Check(verifier != nullptr, "default verifier exists after bootstrap");
  if (!verifier) return;
  const auto result = Filter(JoinSignal("user_join_transmission",
                                        BridgeRow("header.payload.signature")),
                             *verifier);
  Check(result.handle_result > 0, "unconfigured container rejects a bridge join");
  Check(result.admission.code == AdmissionCode::kInvalid,
        "unconfigured container reports the bridge join as invalid");
}

}  // namespace

int main() {
  if (!GenerateRsaKey(&g_key1) || !GenerateRsaKey(&g_key2)) {
    std::cerr << "FAIL: cannot generate the test RSA keys\n";
    return 1;
  }
  std::cout << "bridge admission test (C4 container hook)\n";
  TestKeyLoading();
  TestTokenChecks();
  TestBindingChecks();
  TestReplayCache();
  TestJoinSignalHook();
  TestEnforcementPolicy();
  TestKeyRotationFromFile();
  TestBootstrap();
  std::cout << "\n" << (g_failures == 0 ? "PASS" : "FAIL") << ": " << g_failures
            << " failure(s)\n";
  return g_failures == 0 ? 0 : 1;
}
