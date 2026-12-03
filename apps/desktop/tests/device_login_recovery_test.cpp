// Fake-signaling checks for the bounded stale-device-identity recovery in the
// real DeviceLogin exchange adapter.
//
// Server side (docs/field-e2e.md §8.2): after the device database is rebuilt,
// `LoginWithKey` answers the cached identity with
// `{"type":"login","status":"fail","error_code":"AUTHENTICATION_FAILED"}`.
// The adapter must
//   - mark the cached identity rejected (nothing else triggers the recovery),
//   - allow exactly one re-registration, which sends an empty device id so the
//     server assigns a new one,
//   - keep a manual re-registration possible after the automatic retry gave up.
//
// No sockets and no MiniRTC library: the JSON protocol is driven directly with
// a real Ed25519 device identity in a throw-away directory.
//
// xmake b device_login_recovery_test && xmake r device_login_recovery_test
#include <chrono>
#include <filesystem>
#include <iostream>
#include <nlohmann/json.hpp>
#include <string>

#include "runtime/device_login.h"
#include "runtime/trusted_devices.h"

namespace {

using crossdesk::DeviceLogin;
using crossdesk::TrustedDevices;
using Json = nlohmann::json;

int g_failures = 0;

void Check(bool condition, const std::string& message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << "\n";
    ++g_failures;
  } else {
    std::cout << "ok: " << message << "\n";
  }
}

class TempDirectory {
 public:
  explicit TempDirectory(const std::string& name) {
    std::error_code error;
    root_ = std::filesystem::temp_directory_path(error) /
            ("crossdesk-device-login-recovery-" + name + "-" +
             std::to_string(std::chrono::steady_clock::now()
                                .time_since_epoch()
                                .count()));
    if (error) return;
    created_ = std::filesystem::create_directories(root_ / "cache", error) &&
               !error &&
               std::filesystem::create_directories(root_ / "trusted", error) &&
               !error;
  }
  ~TempDirectory() {
    std::error_code error;
    std::filesystem::remove_all(root_, error);
  }
  TempDirectory(const TempDirectory&) = delete;
  TempDirectory& operator=(const TempDirectory&) = delete;

  bool ok() const { return created_; }
  const std::filesystem::path& root() const { return root_; }

 private:
  std::filesystem::path root_;
  bool created_ = false;
};

// Mirrors PeerEventHandler::OnSignalExchange: the adapter writes its reply into
// the caller-provided buffer and returns the byte count (or <= 0).
int Exchange(DeviceLogin& login, bool prepare, const Json& message,
             const TrustedDevices& identity, Json* reply) {
  char buffer[8192] {};
  const auto stage = prepare ? MiniRtcSignalExchangeStage::PrepareLogin
                             : MiniRtcSignalExchangeStage::IncomingMessage;
  const std::string text = message.dump();
  const int result =
      login.Exchange(stage, message, &identity, buffer, sizeof(buffer));
  if (reply != nullptr && result > 0)
    *reply = Json::parse(std::string(buffer, static_cast<size_t>(result)));
  return result;
}

constexpr char kChallengeNonce[] =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
constexpr char kRegisterNonce[] =
    "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

}  // namespace

int main() {
  TempDirectory temp("episode");
  if (!temp.ok()) {
    std::cerr << "FAIL: cannot create temporary directories\n";
    return 1;
  }
  TrustedDevices identity(temp.root() / "trusted", temp.root() / "cache",
                          false);

  const Json cached_login{{"type", "login"},
                          {"user_id", "123456789@oldpass"},
                          {"reconnect_token", "stale-token"},
                          {"reconnect_version", 1}};
  DeviceLogin login;
  Json reply;

  // 1. The cached identity is sent with the device key; the password half and
  // the stale reconnect credential never reach the request.
  Check(Exchange(login, true, cached_login, identity, &reply) > 0,
        "prepare login returns a request");
  Check(reply.value("user_id", "") == "123456789",
        "prepare login strips the password from user_id");
  Check(reply.contains("device_key") &&
            reply["device_key"].value("public_key", "") ==
                identity.PublicKey(),
        "prepare login attaches the device key");
  Check(!reply.contains("reconnect_token") &&
            !reply.contains("reconnect_version"),
        "prepare login drops the stale reconnect credential");

  const Json challenge{{"type", "login_challenge"},
                       {"device_key_version", 1},
                       {"user_id", "123456789"},
                       {"nonce", kChallengeNonce},
                       {"password_required", false}};
  Check(Exchange(login, false, challenge, identity, &reply) > 0,
        "challenge is answered");
  Check(reply["device_key"].value("signature", "").size() == 128,
        "challenge answer carries the Ed25519 signature");
  Check(login.Pending(), "login stays pending until the result");

  // 2. The rebuilt device database rejects the cached identity.
  const Json rejected{{"type", "login"},
                      {"user_id", ""},
                      {"status", "fail"},
                      {"reason", "Authentication failed"},
                      {"error_code", "AUTHENTICATION_FAILED"}};
  Check(Exchange(login, false, rejected, identity, nullptr) == 0,
        "rejection is consumed by the adapter");
  Check(login.IdentityRejected(),
        "rejection marks the cached device identity rejected");
  Check(login.RequestRegistration(), "automatic re-registration is allowed");
  Check(!login.RequestRegistration(),
        "a second automatic re-registration is refused (retry once)");

  // 3. The bounded retry reconnects with an empty id, so the server registers a
  // new device and assigns the new id in the success reply.
  Check(Exchange(login, true, cached_login, identity, &reply) > 0,
        "reconnect prepare login is answered");
  Check(reply.value("user_id", "x").empty(),
        "re-registration sends an empty device id");
  Check(!login.IdentityRejected(),
        "the registration request is consumed by the next login attempt");
  const Json register_challenge{{"type", "login_challenge"},
                                {"device_key_version", 1},
                                {"user_id", ""},
                                {"nonce", kRegisterNonce},
                                {"password_required", false}};
  Check(Exchange(login, false, register_challenge, identity, &reply) > 0,
        "re-registration challenge is answered with an empty id");
  const Json registered{{"type", "login"},
                        {"user_id", "987654321@newpass"},
                        {"status", "success"},
                        {"device_key_version", 1}};
  Check(Exchange(login, false, registered, identity, nullptr) == 0,
        "new identity login result is consumed");
  Check(!login.IdentityRejected(),
        "successful re-registration clears the rejected state");

  // 4. A cache that only holds the device id (no password) cannot answer a
  // server password challenge; that is also a terminal cached-identity
  // failure, so it must trigger the same bounded recovery.
  DeviceLogin no_password;
  const Json plain_login{{"type", "login"}, {"user_id", "123456789"}};
  Check(Exchange(no_password, true, plain_login, identity, &reply) > 0,
        "plain-id login request is prepared");
  const Json password_challenge{{"type", "login_challenge"},
                                {"device_key_version", 1},
                                {"user_id", "123456789"},
                                {"nonce", kChallengeNonce},
                                {"password_required", true}};
  Check(Exchange(no_password, false, password_challenge, identity, nullptr) < 0,
        "password challenge without a cached password fails the exchange");
  Check(no_password.IdentityRejected(),
        "unanswered password challenge marks the cached identity rejected");
  Check(no_password.RequestRegistration(),
        "the bounded recovery can start for the rejected plain identity");

  // 5. Failure path: after the single automatic retry gave up, the adapter is
  // idle again; a user-triggered registration must still send an empty id.
  DeviceLogin manual;
  Check(manual.RequestRegistration(),
        "manual registration from idle is allowed after the failed retry");
  Check(Exchange(manual, true, cached_login, identity, &reply) > 0 &&
            reply.value("user_id", "x").empty(),
        "manual registration also uses an empty device id");
  DeviceLogin cancelled;
  Check(cancelled.RequestRegistration(), "cancel test: request accepted");
  cancelled.CancelRegistration();
  Check(cancelled.IdentityRejected(),
        "cancel restores the rejected state for the manual prompt");

  if (g_failures != 0) {
    std::cerr << g_failures << " failure(s)\n";
    return 1;
  }
  std::cout << "all checks passed\n";
  return 0;
}
