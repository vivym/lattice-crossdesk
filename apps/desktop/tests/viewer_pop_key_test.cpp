// crossdesk-viewer C1/v2 PoP 单测（bridge-ticket.md §3.6/§10.1、§12 #8）。
//
// 覆盖：
//   * v1/v2 canonical 的字节级固定向量（contracts/bridge-vectors.json）；
//   * 用 RFC 8032 §7.1 公开测试种子复现向量签名（验证 canonical 选择、字段
//     顺序、分隔符、末尾无换行与 base64url 无填充编码）；
//   * 按 aud 选择 canonical：aud=crossdesk-bridge -> v2、aud=crossdesk-host ->
//     v1、未知/错误 aud -> TICKET_INVALID（本地 fail fast）；
//   * 错 bridge_sid/target_machine/cnf_ts 的签名在正确 claims 下验签失败
//     （端到端绑定 + v1-canonical-confusion 域分离）；
//   * 旧票回归：无 aud/直连票仍走 v1 canonical 且逐字节一致；
//   * bridge-ticket 响应字段的一致性校验、hop B bridge 信令行的容错消费。
//
// 依赖：OpenSSL（Ed25519）、nlohmann/json；纯逻辑，无 Slint/MiniRTC/网络。
// xmake b viewer_pop_key_test && xmake r viewer_pop_key_test
// 独立编译：
//   g++ -std=c++17 apps/desktop/tests/viewer_pop_key_test.cpp
//       apps/desktop/src/viewer/pop_key.cpp -Iapps/desktop/src
//       -I<path-to-nlohmann-json-include> -lcrypto -lpthread
//       -o /tmp/viewer_pop_key_test
#include <openssl/evp.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>

#include <nlohmann/json.hpp>

#include "viewer/bridge_row.h"
#include "viewer/pop_key.h"

namespace {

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

void CheckInt(int64_t actual, int64_t expected, const std::string& message) {
  if (actual != expected) {
    std::cerr << "FAIL: " << message << " (expected " << expected << ", got "
              << actual << ")\n";
    ++g_failures;
  } else {
    std::cout << "ok: " << message << "\n";
  }
}

// contracts/bridge-vectors.json：RFC 8032 §7.1 公开测试种子/公钥。
// 这些是公开测试向量，禁止用于任何真实票据/会话密钥/身份（契约明确警告）。
constexpr char kRfc8032Seed1Hex[] =
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
constexpr char kRfc8032Public1Hex[] =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
constexpr char kRfc8032Seed2Hex[] =
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
constexpr char kRfc8032Public2Hex[] =
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

unsigned char HexNibble(char c) {
  if (c >= '0' && c <= '9') return static_cast<unsigned char>(c - '0');
  if (c >= 'a' && c <= 'f') return static_cast<unsigned char>(c - 'a' + 10);
  if (c >= 'A' && c <= 'F') return static_cast<unsigned char>(c - 'A' + 10);
  return 0xff;
}

std::string HexDecode(const std::string& text) {
  std::string out;
  if (text.size() % 2 != 0) return out;
  out.reserve(text.size() / 2);
  for (size_t i = 0; i < text.size(); i += 2) {
    const unsigned char high = HexNibble(text[i]);
    const unsigned char low = HexNibble(text[i + 1]);
    if (high == 0xff || low == 0xff) return {};
    out.push_back(static_cast<char>((high << 4) | low));
  }
  return out;
}

// 用给定 seed 对原文做 Ed25519 签名，返回 base64url（无填充）。
std::string SignWithSeed(const std::string& seed_hex, const std::string& text) {
  const std::string seed = HexDecode(seed_hex);
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
      EVP_PKEY_new_raw_private_key(
          EVP_PKEY_ED25519, nullptr,
          reinterpret_cast<const unsigned char*>(seed.data()), seed.size()),
      EVP_PKEY_free);
  if (!key) return {};
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(
      EVP_MD_CTX_new(), EVP_MD_CTX_free);
  if (!context) return {};
  std::array<unsigned char, 64> signature{};
  size_t size = signature.size();
  if (EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) !=
          1 ||
      EVP_DigestSign(context.get(), signature.data(), &size,
                     reinterpret_cast<const unsigned char*>(text.data()),
                     text.size()) != 1 ||
      size != signature.size()) {
    return {};
  }
  return crossdesk::viewer::Base64UrlEncode(signature.data(), signature.size());
}

bool VerifyWithPublicKeyHex(const std::string& public_hex,
                            const std::string& text,
                            const std::string& signature_b64) {
  const std::string public_key = HexDecode(public_hex);
  std::string signature;
  if (!crossdesk::viewer::Base64UrlDecode(signature_b64, &signature)) {
    return false;
  }
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
      EVP_PKEY_new_raw_public_key(
          EVP_PKEY_ED25519, nullptr,
          reinterpret_cast<const unsigned char*>(public_key.data()),
          public_key.size()),
      EVP_PKEY_free);
  if (!key) return false;
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(
      EVP_MD_CTX_new(), EVP_MD_CTX_free);
  if (!context) return false;
  return EVP_DigestVerifyInit(context.get(), nullptr, nullptr, nullptr,
                              key.get()) == 1 &&
         EVP_DigestVerify(
             context.get(),
             reinterpret_cast<const unsigned char*>(signature.data()),
             signature.size(),
             reinterpret_cast<const unsigned char*>(text.data()),
             text.size()) == 1;
}

// 验证 viewer 会话密钥对 text 的签名。
bool VerifyWithSessionKey(const std::string& text,
                          const std::string& signature_b64) {
  const std::string& public_key =
      crossdesk::viewer::PopSessionKey::Instance().PublicKeyBase64Url();
  std::string raw_public_key;
  if (!crossdesk::viewer::Base64UrlDecode(public_key, &raw_public_key) ||
      raw_public_key.size() != 32) {
    return false;
  }
  std::string signature;
  if (!crossdesk::viewer::Base64UrlDecode(signature_b64, &signature)) {
    return false;
  }
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
      EVP_PKEY_new_raw_public_key(
          EVP_PKEY_ED25519, nullptr,
          reinterpret_cast<const unsigned char*>(raw_public_key.data()),
          raw_public_key.size()),
      EVP_PKEY_free);
  if (!key) return false;
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(
      EVP_MD_CTX_new(), EVP_MD_CTX_free);
  if (!context) return false;
  return EVP_DigestVerifyInit(context.get(), nullptr, nullptr, nullptr,
                              key.get()) == 1 &&
         EVP_DigestVerify(
             context.get(),
             reinterpret_cast<const unsigned char*>(signature.data()),
             signature.size(),
             reinterpret_cast<const unsigned char*>(text.data()),
             text.size()) == 1;
}

// 构造三段 JWT（签名段是占位符：viewer 只解码 payload、不验签）。
std::string MakeTicket(const nlohmann::json& payload) {
  const nlohmann::json header = {
      {"alg", "RS256"}, {"kid", "test-kid"}, {"typ", "JWT"}};
  const std::string header_text = header.dump();
  const std::string payload_text = payload.dump();
  const std::string placeholder(64, '\0');
  return crossdesk::viewer::Base64UrlEncode(
             reinterpret_cast<const unsigned char*>(header_text.data()),
             header_text.size()) +
         "." +
         crossdesk::viewer::Base64UrlEncode(
             reinterpret_cast<const unsigned char*>(payload_text.data()),
             payload_text.size()) +
         "." +
         crossdesk::viewer::Base64UrlEncode(
             reinterpret_cast<const unsigned char*>(placeholder.data()),
             placeholder.size());
}

nlohmann::json DirectClaimsFixture() {
  return nlohmann::json{
      {"iss", "https://control.lattice.internal"},
      {"aud", "crossdesk-host"},
      {"sub", "u-8c1d2e"},
      {"machine", "456064246"},
      {"jti", "5d7e9f1a-3b5c-4d7e-8f0a-1b3c5d7e9f2a"},
      {"perms", nlohmann::json::array({"view", "input"})},
      {"exp", 1796370000},
  };
}

nlohmann::json BridgeClaimsFixture() {
  return nlohmann::json{
      {"iss", "https://control.lattice.internal"},
      {"aud", "crossdesk-bridge"},
      {"sub", "u-8c1d2e"},
      {"sid", "6a0f2b4c-3d5e-4f60-8a1b-2c3d4e5f6a7b"},
      {"bridge_sid", "bs-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f"},
      {"bridge_host", "bh-3e9c1a72b4f08d51"},
      {"worker_id", "w-1a2b3c4d"},
      {"machine", "brg-Q6FU0K7znAnQlKfrZZR2ag"},
      {"target_machine", "456064246"},
      {"jti", "0b8f4c7e-1e0f-4c1a-9c41-5b2c9f4c9a11"},
      {"perms", nlohmann::json::array({"view", "input"})},
      {"transport", "bridge"},
      {"cnf", {{"kty", "OKP"},
               {"crv", "Ed25519"},
               {"x", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}}},
      {"iat", 1796369950},
      {"nbf", 1796369950},
      {"exp", 1796370250},
  };
}

// ---- contracts/bridge-vectors.json 固定向量 ----
constexpr char kC1PopBasicSigning[] =
    "lattice-pop-bridge-v1\n"
    "0b8f4c7e-1e0f-4c1a-9c41-5b2c9f4c9a11\n"
    "brg-Q6FU0K7znAnQlKfrZZR2ag\n"
    "bs-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f\n"
    "456064246\n"
    "1796370000";
constexpr char kC1PopBasicSignature[] =
    "ba7wGo7e73hq0ZHvMjbBWMYB-Ga8y4HuFXk4apFyX2T7tVGtT5BiCZQHVSrqiCwWYP7"
    "e1HuX5IljHqS0KiYQBw";
constexpr char kC1PopSecondarySigning[] =
    "lattice-pop-bridge-v1\n"
    "3f8e2c1a-7b64-4d2e-9a51-0c6d8e4f2a77\n"
    "brg-X-K5MYv9cC6k1oeojqApeg\n"
    "bs-2c9d4e6f-8a1b-4c3d-9e5f-6a7b8c9d0e1f\n"
    "901337295\n"
    "1796370060";
constexpr char kC1PopSecondarySignature[] =
    "F_VmhF166mNm9YG76WdPoZ8ii4UFsHTIWFQOqYkRnXyOWJfYMvHT0LMxW9VAn5CJgkB"
    "nbKXozCigVODHmFdRDw";
constexpr char kC3PopV1CompatSigning[] =
    "lattice-pop-v1\n"
    "5d7e9f1a-3b5c-4d7e-8f0a-1b3c5d7e9f2a\n"
    "456064246\n"
    "1796370180";
constexpr char kC3PopV1CompatSignature[] =
    "vV0a3qZE0wwnLvp0L80kFgermk05511wNnJb-Rl55crXrjciTAMmbLrcvA3tPXmzZBh"
    "Yax8DXqqpIZNk4mxdAw";
// negative_vectors.v1-canonical-confusion：v1 canonical 上的 C1 字段签名，
// v2 验证方必须拒绝。
constexpr char kV1CanonicalConfusionSigning[] =
    "lattice-pop-v1\n"
    "0b8f4c7e-1e0f-4c1a-9c41-5b2c9f4c9a11\n"
    "brg-Q6FU0K7znAnQlKfrZZR2ag\n"
    "1796370000";
constexpr char kV1CanonicalConfusionSignature[] =
    "TQvDKQfMGkgR_zYvyHHKRZFcyqfZmZt7tBIJi8Xfu7xiaGMIt_gCNOE6BObyl67stRI0Q"
    "bj5Sd1xIuI5ZumxAw";

void TestCanonicalVectors() {
  using namespace crossdesk::viewer;
  CheckEq(BuildPopCanonicalString(
              "5d7e9f1a-3b5c-4d7e-8f0a-1b3c5d7e9f2a", "456064246", 1796370180),
          kC3PopV1CompatSigning, "v1 canonical byte-exact (c3-pop-v1-compat)");
  CheckEq(BuildPopCanonicalStringV2("0b8f4c7e-1e0f-4c1a-9c41-5b2c9f4c9a11",
                                    "brg-Q6FU0K7znAnQlKfrZZR2ag",
                                    "bs-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f",
                                    "456064246", 1796370000),
          kC1PopBasicSigning, "v2 canonical byte-exact (c1-pop-basic)");
  CheckEq(BuildPopCanonicalStringV2("3f8e2c1a-7b64-4d2e-9a51-0c6d8e4f2a77",
                                    "brg-X-K5MYv9cC6k1oeojqApeg",
                                    "bs-2c9d4e6f-8a1b-4c3d-9e5f-6a7b8c9d0e1f",
                                    "901337295", 1796370060),
          kC1PopSecondarySigning, "v2 canonical byte-exact (c1-pop-secondary)");
  CheckEq(BuildPopCanonicalStringV2("jti", "brg-M", "bs-S", "1", 0),
          std::string("lattice-pop-bridge-v1\njti\nbrg-M\nbs-S\n1\n0"),
          "v2 canonical field order/separators/trailing newline");
  CheckEq(BuildPopCanonicalString("jti", "machine", 0),
          std::string("lattice-pop-v1\njti\nmachine\n0"),
          "v1 canonical field order/separators/trailing newline");
}

void TestGoldenSignatures() {
  // 公开测试种子重放固定签名：canonical、Ed25519、base64url 三者一起被钉住。
  CheckEq(SignWithSeed(kRfc8032Seed1Hex, kC1PopBasicSigning),
          kC1PopBasicSignature, "golden v2 signature (seed 1, c1-pop-basic)");
  CheckEq(SignWithSeed(kRfc8032Seed2Hex, kC1PopSecondarySigning),
          kC1PopSecondarySignature,
          "golden v2 signature (seed 2, c1-pop-secondary)");
  CheckEq(SignWithSeed(kRfc8032Seed2Hex, kC3PopV1CompatSigning),
          kC3PopV1CompatSignature, "golden v1 signature (seed 2, C3 compat)");
  Check(VerifyWithPublicKeyHex(kRfc8032Public1Hex, kC1PopBasicSigning,
                               kC1PopBasicSignature),
        "golden v2 signature verifies with vector public key");
  Check(!VerifyWithPublicKeyHex(kRfc8032Public2Hex, kC1PopBasicSigning,
                                kC1PopBasicSignature),
        "wrong key rejects golden v2 signature");
}

void TestParseBridgeTicket() {
  using namespace crossdesk::viewer;
  PopTicketClaims claims;
  std::string error;
  Check(ParsePopTicketClaims(MakeTicket(BridgeClaimsFixture()), &claims, &error),
        "parse C1 bridge ticket claims");
  Check(claims.IsBridge(), "C1 ticket mode is bridge");
  CheckEq(claims.aud, "crossdesk-bridge", "C1 ticket aud");
  CheckEq(claims.jti, "0b8f4c7e-1e0f-4c1a-9c41-5b2c9f4c9a11", "C1 ticket jti");
  CheckEq(claims.machine, "brg-Q6FU0K7znAnQlKfrZZR2ag",
          "C1 ticket machine = rendezvous");
  CheckEq(claims.bridge_sid, "bs-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f",
          "C1 ticket bridge_sid");
  CheckEq(claims.bridge_host, "bh-3e9c1a72b4f08d51", "C1 ticket bridge_host");
  CheckEq(claims.worker_id, "w-1a2b3c4d", "C1 ticket worker_id");
  CheckEq(claims.target_machine, "456064246", "C1 ticket target_machine");
  CheckEq(claims.transport, "bridge", "C1 ticket transport");
  CheckInt(claims.exp, 1796370250, "C1 ticket exp parsed");

  // PoP：v2 canonical（用固定 cnf_ts 复现向量），签名用 viewer 会话密钥。
  std::string cnf_sig;
  PopTicketClaims signed_claims;
  Check(BuildPopJoinAuth(MakeTicket(BridgeClaimsFixture()), 1796370000,
                         &signed_claims, &cnf_sig, &error),
        "build C1 v2 PoP");
  Check(signed_claims.IsBridge(), "signed C1 claims keep bridge mode");
  const std::string canonical =
      BuildPopCanonicalStringV2(signed_claims.jti, signed_claims.machine,
                                signed_claims.bridge_sid,
                                signed_claims.target_machine, 1796370000);
  CheckEq(canonical, kC1PopBasicSigning,
          "C1 PoP signs the frozen v2 canonical");
  Check(VerifyWithSessionKey(canonical, cnf_sig),
        "C1 v2 PoP verifies with the viewer session key");
  Check(!cnf_sig.empty(), "C1 v2 PoP signature is not empty");
}

void TestParseDirectTicketRegression() {
  using namespace crossdesk::viewer;
  PopTicketClaims claims;
  std::string error;
  Check(ParsePopTicketClaims(MakeTicket(DirectClaimsFixture()), &claims, &error),
        "parse legacy direct ticket (aud=crossdesk-host)");
  Check(!claims.IsBridge(), "direct ticket mode is direct");
  CheckEq(claims.machine, "456064246", "direct ticket machine (device id)");
  CheckInt(claims.exp, 1796370000, "direct ticket exp parsed");

  std::string cnf_sig;
  Check(BuildPopJoinAuth(MakeTicket(DirectClaimsFixture()), 1796370180, &claims,
                         &cnf_sig, &error),
        "build direct v1 PoP");
  const std::string canonical = BuildPopCanonicalString(
      claims.jti, claims.machine, 1796370180);
  CheckEq(canonical, kC3PopV1CompatSigning,
          "direct PoP signs the unchanged v1 canonical");
  Check(VerifyWithSessionKey(canonical, cnf_sig),
        "direct v1 PoP verifies with the viewer session key");

  // 旧票回归：没有 aud 声明（历史实现不解析 aud）仍按直连 v1 处理。
  nlohmann::json legacy = DirectClaimsFixture();
  legacy.erase("aud");
  PopTicketClaims legacy_claims;
  Check(ParsePopTicketClaims(MakeTicket(legacy), &legacy_claims, &error),
        "legacy ticket without aud still parses (v1 path unchanged)");
  Check(!legacy_claims.IsBridge(), "legacy ticket without aud is direct/v1");

  // 直连票携带 bridge_* 声明：旧实现忽略未知声明，行为保持不变。
  nlohmann::json additive = DirectClaimsFixture();
  additive["bridge_sid"] = "bs-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f";
  additive["target_machine"] = "456064246";
  PopTicketClaims additive_claims;
  Check(ParsePopTicketClaims(MakeTicket(additive), &additive_claims, &error),
        "direct ticket ignores additive bridge_* claims (old behaviour)");
  Check(!additive_claims.IsBridge(),
        "direct ticket with bridge_* claims stays direct/v1");
  CheckEq(BuildPopCanonicalString(additive_claims.jti, additive_claims.machine,
                                  1796370180),
          kC3PopV1CompatSigning, "direct ticket still signed with v1 canonical");
}

void TestWrongAudience() {
  using namespace crossdesk::viewer;
  const char* bad_audiences[] = {
      "crossdesk-bridge-host",  // C2 注册票，不是客户端 join 票
      "lattice-bridge-admission",  // C4，无 PoP
      "crossdesk",              // 未知
      "",                       // 空 aud
  };
  for (const char* audience : bad_audiences) {
    nlohmann::json claims_json = BridgeClaimsFixture();
    claims_json["aud"] = audience;
    PopTicketClaims claims;
    std::string error;
    const bool parsed =
        ParsePopTicketClaims(MakeTicket(claims_json), &claims, &error);
    Check(!parsed, std::string("reject wrong aud [") + audience + "]");
    Check(!error.empty(), std::string("wrong aud [") + audience +
                              "] reports an error");
    std::string cnf_sig;
    Check(!BuildPopJoinAuth(MakeTicket(claims_json), 1796370000, &claims,
                            &cnf_sig, &error) &&
              cnf_sig.empty(),
          std::string("wrong aud [") + audience + "] produces no PoP");
  }

  // aud 类型错误（数字）也必须失败，不能静默按直连处理。
  nlohmann::json numeric = DirectClaimsFixture();
  numeric["aud"] = 7;
  PopTicketClaims claims;
  std::string error;
  Check(!ParsePopTicketClaims(MakeTicket(numeric), &claims, &error),
        "reject non-string aud");
}

void TestWrongBridgeClaims() {
  using namespace crossdesk::viewer;
  struct Case {
    const char* name;
    const char* field;
    nlohmann::json value;
    bool remove = false;
  };
  const Case cases[] = {
      {"missing bridge_sid", "bridge_sid", nullptr, true},
      {"bridge_sid not bs-/UUIDv4", "bridge_sid",
       "bs-00000000-0000-0000-0000-000000000000", false},
      {"bridge_sid wrong prefix", "bridge_sid",
       "xx-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f", false},
      {"missing bridge_host", "bridge_host", nullptr, true},
      {"bridge_host not bh-/hex", "bridge_host", "bh-3E9C1A72B4F08D51", false},
      {"missing worker_id", "worker_id", nullptr, true},
      {"worker_id wrong shape", "worker_id", "w-1a2b3c4", false},
      {"missing target_machine", "target_machine", nullptr, true},
      {"target_machine not digits", "target_machine", "45606424x", false},
      {"machine not a rendezvous", "machine", "456064246", false},
      {"machine bad rendezvous", "machine", "brg-short", false},
      {"machine with line break", "machine", "brg-Q6FU0K7znAnQlKfrZZR2ag\n",
       false},
  };
  for (const Case& item : cases) {
    nlohmann::json claims_json = BridgeClaimsFixture();
    if (item.remove) {
      claims_json.erase(item.field);
    } else {
      claims_json[item.field] = item.value;
    }
    PopTicketClaims claims;
    std::string error;
    Check(!ParsePopTicketClaims(MakeTicket(claims_json), &claims, &error),
          std::string("reject C1 ticket with ") + item.name);
  }

  // 客户端永远不会拿到 sub=bridge:* 的 C1 票（契约 §3.1）；viewer fail fast。
  nlohmann::json bridge_subject = BridgeClaimsFixture();
  bridge_subject["sub"] = "bridge:bh-3e9c1a72b4f08d51";
  PopTicketClaims claims;
  std::string error;
  Check(!ParsePopTicketClaims(MakeTicket(bridge_subject), &claims, &error),
        "reject C1 ticket with bridge subject");
}

void TestBindingConfusion() {
  using namespace crossdesk::viewer;
  // negative_vectors.tampered-bridge-sid / tampered-target-machine /
  // tampered-cnf-ts：有效 C1 签名换字段后必须验签失败（端到端绑定）。
  Check(!VerifyWithPublicKeyHex(
            kRfc8032Public1Hex,
            BuildPopCanonicalStringV2(
                "0b8f4c7e-1e0f-4c1a-9c41-5b2c9f4c9a11",
                "brg-Q6FU0K7znAnQlKfrZZR2ag",
                "bs-00000000-0000-4000-8000-000000000000", "456064246",
                1796370000),
            kC1PopBasicSignature),
        "tampered bridge_sid fails v2 verification");
  Check(!VerifyWithPublicKeyHex(
            kRfc8032Public1Hex,
            BuildPopCanonicalStringV2(
                "0b8f4c7e-1e0f-4c1a-9c41-5b2c9f4c9a11",
                "brg-Q6FU0K7znAnQlKfrZZR2ag",
                "bs-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f", "456064247",
                1796370000),
            kC1PopBasicSignature),
        "tampered target_machine fails v2 verification");
  Check(!VerifyWithPublicKeyHex(
            kRfc8032Public1Hex,
            BuildPopCanonicalStringV2(
                "0b8f4c7e-1e0f-4c1a-9c41-5b2c9f4c9a11",
                "brg-Q6FU0K7znAnQlKfrZZR2ag",
                "bs-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f", "456064246",
                1796370001),
            kC1PopBasicSignature),
        "tampered cnf_ts fails v2 verification");
  // negative_vectors.v1-canonical-confusion：域分离，v1 签名不能用于 v2。
  CheckEq(SignWithSeed(kRfc8032Seed1Hex, kV1CanonicalConfusionSigning),
          kV1CanonicalConfusionSignature,
          "golden v1-canonical-confusion signature reproduced");
  Check(!VerifyWithPublicKeyHex(kRfc8032Public1Hex, kC1PopBasicSigning,
                                kV1CanonicalConfusionSignature),
        "v1 canonical signature is rejected by the v2 verifier");
}

void TestIdShapes() {
  using namespace crossdesk::viewer;
  Check(IsRendezvousId("brg-Q6FU0K7znAnQlKfrZZR2ag"), "rendezvous id valid");
  Check(!IsRendezvousId("brg-Q6FU0K7znAnQlKfrZZR2a"), "rendezvous id short");
  Check(!IsRendezvousId("bs-Q6FU0K7znAnQlKfrZZR2ag"), "rendezvous prefix");
  Check(IsBridgeSid("bs-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f"),
        "bridge_sid valid (UUIDv4)");
  Check(!IsBridgeSid("bs-7f3a1c2e-0d4b-1c6a-9e8f-2a5b7c9d1e3f"),
        "bridge_sid rejects non-v4 uuid");
  Check(!IsBridgeSid("bs-7f3a1c2e-0d4b-4c6a-0e8f-2a5b7c9d1e3f"),
        "bridge_sid rejects bad variant");
  Check(IsBridgeHostId("bh-3e9c1a72b4f08d51"), "bridge_host valid");
  Check(!IsBridgeHostId("bh-3E9C1A72B4F08D51"), "bridge_host lowercase hex");
  Check(IsWorkerId("w-1a2b3c4d"), "worker_id valid");
  Check(!IsWorkerId("w-1a2b3c4"), "worker_id length");
  Check(IsTargetMachineId("456064246"), "target_machine digits valid");
  Check(!IsTargetMachineId("45606424x"), "target_machine rejects non-digit");
  Check(!IsTargetMachineId(""), "target_machine rejects empty");
}

void TestBridgeTicketResponseFields() {
  using namespace crossdesk::viewer;
  PopTicketClaims claims;
  std::string error;
  const std::string ticket = MakeTicket(BridgeClaimsFixture());
  Check(ParsePopTicketClaims(ticket, &claims, &error), "parse bridge claims");

  BridgeTicketResponseFields full;
  full.machine = claims.machine;
  full.target_machine = claims.target_machine;
  full.bridge_sid = claims.bridge_sid;
  full.bridge_host = claims.bridge_host;
  full.worker_id = claims.worker_id;
  full.transport = claims.transport;
  Check(ValidateBridgeTicketResponse(claims, claims.machine, full, &error),
        "matching bridge-ticket response fields accepted");
  Check(ValidateBridgeTicketResponse(claims, claims.machine,
                                     BridgeTicketResponseFields{}, &error),
        "absent bridge-ticket response fields accepted (old shell)");

  BridgeTicketResponseFields partial;
  partial.target_machine = claims.target_machine;
  partial.transport = claims.transport;
  Check(ValidateBridgeTicketResponse(claims, claims.machine, partial, &error),
        "partial bridge-ticket response fields accepted");

  BridgeTicketResponseFields wrong_target;
  wrong_target.target_machine = "901337295";
  Check(!ValidateBridgeTicketResponse(claims, claims.machine, wrong_target,
                                      &error),
        "wrong target_machine in bridge-ticket response rejected");
  BridgeTicketResponseFields wrong_sid;
  wrong_sid.bridge_sid = "bs-00000000-0000-4000-8000-000000000000";
  Check(!ValidateBridgeTicketResponse(claims, claims.machine, wrong_sid,
                                      &error),
        "wrong bridge_sid in bridge-ticket response rejected");
  BridgeTicketResponseFields wrong_machine;
  wrong_machine.machine = "brg-X-K5MYv9cC6k1oeojqApeg";
  Check(!ValidateBridgeTicketResponse(claims, claims.machine, wrong_machine,
                                      &error),
        "wrong machine in bridge-ticket response rejected");
  BridgeTicketResponseFields wrong_join_target;
  wrong_join_target.machine = claims.machine;
  Check(!ValidateBridgeTicketResponse(claims, "brg-X-K5MYv9cC6k1oeojqApeg",
                                      wrong_join_target, &error),
        "bridge-ticket response machine != join target rejected");
  BridgeTicketResponseFields bad_shape;
  bad_shape.target_machine = "not-digits";
  Check(!ValidateBridgeTicketResponse(claims, claims.machine, bad_shape,
                                      &error),
        "non-numeric target_machine in bridge-ticket response rejected");

  PopTicketClaims direct_claims;
  Check(ParsePopTicketClaims(MakeTicket(DirectClaimsFixture()), &direct_claims,
                             &error),
        "parse direct claims");
  BridgeTicketResponseFields response_for_direct;
  response_for_direct.target_machine = "456064246";
  Check(!ValidateBridgeTicketResponse(direct_claims, direct_claims.machine,
                                      response_for_direct, &error),
        "bridge-ticket response fields on a direct ticket rejected");
}

void TestBridgeSignalRow() {
  using namespace crossdesk::viewer;
  BridgeSignalRow row;
  const nlohmann::json valid = {
      {"type", "user_join_transmission"},
      {"transmission_id", "brg-Q6FU0K7znAnQlKfrZZR2ag"},
      {"bridge",
       {{"v", 1},
        {"bridge_sid", "bs-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f"},
        {"bridge_host", "bh-3e9c1a72b4f08d51"},
        {"worker_id", "w-1a2b3c4d"},
        {"target_machine", "456064246"},
        // 不透明/敏感字段：viewer 必须忽略且不记录。
        {"admission", "opaque-token"},
        {"ticket", "opaque-ticket"}}}};
  Check(ReadBridgeSignalRow(valid, &row) == BridgeSignalRowState::kAccepted,
        "valid hop B bridge row accepted");
  CheckEq(row.bridge_sid, "bs-7f3a1c2e-0d4b-4c6a-9e8f-2a5b7c9d1e3f",
          "bridge row bridge_sid");
  CheckEq(row.target_machine, "456064246", "bridge row target_machine");
  Check(row.reason.empty(),
        "accepted bridge row records no opaque admission/ticket data");

  Check(ReadBridgeSignalRow({{"type", "presence"}}, &row) ==
            BridgeSignalRowState::kAbsent,
        "legacy row without bridge key is absent");
  Check(ReadBridgeSignalRow({{"bridge", true}}, &row) ==
            BridgeSignalRowState::kFlagOnly,
        "bridge:true join-context marker is a flag, not a row");
  Check(ReadBridgeSignalRow({{"bridge", false}}, &row) ==
            BridgeSignalRowState::kAbsent,
        "bridge:false marker is absent");
  Check(ReadBridgeSignalRow({{"bridge", "text"}}, &row) ==
            BridgeSignalRowState::kInvalid,
        "non-object bridge row is invalid");
  Check(ReadBridgeSignalRow({{"bridge", {{"v", 2}}}}, &row) ==
            BridgeSignalRowState::kInvalid,
        "unsupported bridge row version invalid");
  nlohmann::json missing_host = valid;
  missing_host["bridge"].erase("bridge_host");
  Check(ReadBridgeSignalRow(missing_host, &row) ==
            BridgeSignalRowState::kInvalid,
        "bridge row without bridge_host invalid");
  nlohmann::json wrong_target = valid;
  wrong_target["bridge"]["target_machine"] = "not-digits";
  Check(ReadBridgeSignalRow(wrong_target, &row) ==
            BridgeSignalRowState::kInvalid,
        "bridge row with invalid target_machine invalid");
  nlohmann::json oversized = valid;
  oversized["bridge"]["bridge_sid"] = std::string(200, 'x');
  Check(ReadBridgeSignalRow(oversized, &row) ==
            BridgeSignalRowState::kInvalid,
        "bridge row with oversized field invalid");
  Check(ReadBridgeSignalRow({{"bridge", nullptr}}, &row) ==
            BridgeSignalRowState::kAbsent,
        "null bridge row treated as absent");
  CheckEq(BridgeSignalRowStateName(BridgeSignalRowState::kAccepted), "accepted",
          "bridge row state name");
}

void TestJoinAuthInputs() {
  using namespace crossdesk::viewer;
  PopTicketClaims claims;
  std::string cnf_sig;
  std::string error;
  Check(!BuildPopJoinAuth("", 1796370000, &claims, &cnf_sig, &error) &&
            cnf_sig.empty(),
        "empty ticket produces no PoP");
  Check(!BuildPopJoinAuth(MakeTicket(BridgeClaimsFixture()), 0, &claims,
                          &cnf_sig, &error) &&
            cnf_sig.empty(),
        "cnf_ts=0 produces no PoP");
  Check(!BuildPopJoinAuth(MakeTicket(BridgeClaimsFixture()), -5, &claims,
                          &cnf_sig, &error) &&
            cnf_sig.empty(),
        "negative cnf_ts produces no PoP");
  // 非三段/坏 payload 的 JWT 仍按旧规则失败。
  Check(!ParsePopTicketClaims("not-a-jwt", &claims, &error),
        "two-part ticket rejected");
  Check(!ParsePopTicketClaims("a.b", &claims, &error),
        "two-segment ticket rejected");
  Check(!ParsePopTicketClaims("a.!!!!.c", &claims, &error),
        "bad base64url payload rejected");
  Check(!ParsePopTicketClaims("a." + Base64UrlEncode(
                                        reinterpret_cast<const unsigned char*>(
                                            "[1,2]"),
                                        5) +
                                  ".c",
                              &claims, &error),
        "non-object payload rejected");
  Check(PopNowUnixSeconds() > 0, "PopNowUnixSeconds returns wall time");
}

void TestBase64Url() {
  using namespace crossdesk::viewer;
  const std::string raw = std::string("\x00\x01\xfe\xff", 4);
  const std::string encoded = Base64UrlEncode(
      reinterpret_cast<const unsigned char*>(raw.data()), raw.size());
  CheckEq(encoded, "AAH-_w", "base64url encoding is unpadded RFC 4648 §5");
  std::string decoded;
  Check(Base64UrlDecode(encoded, &decoded) && decoded == raw,
        "base64url round-trip");
  Check(Base64UrlDecode("AAH-_w==", &decoded) && decoded == raw,
        "base64url decode accepts padded input");
  Check(!Base64UrlDecode("AA$H", &decoded), "base64url decode rejects bad chars");
}

}  // namespace

int main() {
  using namespace crossdesk::viewer;
  std::string error;
  if (!InitializePopSessionKey(&error)) {
    std::cerr << "FAIL: cannot create PoP session key: " << error << "\n";
    return 1;
  }
  Check(!PopSessionKey::Instance().PublicKeyBase64Url().empty(),
        "PoP session key public key available");

  TestCanonicalVectors();
  TestGoldenSignatures();
  TestParseBridgeTicket();
  TestParseDirectTicketRegression();
  TestWrongAudience();
  TestWrongBridgeClaims();
  TestBindingConfusion();
  TestIdShapes();
  TestBridgeTicketResponseFields();
  TestBridgeSignalRow();
  TestJoinAuthInputs();
  TestBase64Url();

  if (g_failures != 0) {
    std::cerr << g_failures << " check(s) failed\n";
    return 1;
  }
  std::cout << "viewer_pop_key_test: all checks passed\n";
  return 0;
}
