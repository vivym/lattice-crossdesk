// Container-side C4 bridge admission token verification.
//
// Contract: contracts/bridge-ticket.md §6 (C4: container admission token) in the
// main Lattice repository. The control plane signs a short-lived RS256 JWT with
//
//   aud = "lattice-bridge-admission", one-time jti, TTL 60 s, kid "admission-1"
//
// and the bridge worker presents it in the hop A join extra row:
//
//   "bridge": { "v": 1, "admission": "<C4 JWT>", "bridge_sid": "bs-…",
//               "bridge_host": "bh-…", "worker_id": "w-…",
//               "target_machine": "<container CrossDesk device id>" }
//
// This module is the container side of that trust chain: it loads the control
// plane's admission public key from a *local* file (JWKS, single JWK or PEM; no
// network access, so a control-plane outage can never block or race a join),
// verifies the token offline and consumes its jti exactly once. Every failure is
// fail closed: the join signal is consumed before MiniRTC can build a session and
// no media is negotiated.
//
// The pure logic here has no Slint/MiniRTC/spdlog dependency so it can be unit
// tested in isolation (apps/desktop/tests/bridge_admission_test.cpp). Logging and
// the signal-server reply are left to the caller (gui/runtime/peer_event_handler).
#ifndef CROSSDESK_VIEWER_BRIDGE_ADMISSION_H_
#define CROSSDESK_VIEWER_BRIDGE_ADMISSION_H_

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include <nlohmann/json.hpp>

namespace crossdesk::viewer {

// Rejection classes from contracts/bridge-ticket.md §8 (BRIDGE_ADMISSION_*).
// kAccepted means the C4 token verified and its jti was consumed.
enum class AdmissionCode {
  kAccepted = 0,
  kMissing,   // BRIDGE_ADMISSION_MISSING: no bridge row / no token / wrong v
  kInvalid,   // BRIDGE_ADMISSION_INVALID: signature, claims, key or binding
  kReplay,    // BRIDGE_ADMISSION_REPLAY: jti was already consumed
  kExpired,   // BRIDGE_ADMISSION_EXPIRED: nbf/exp outside the §1.3 window
};

// "BRIDGE_ADMISSION_INVALID" — the stable wire/audit code for `code`.
const char* AdmissionErrorCode(AdmissionCode code);
// "admission_invalid" — lowercase audit reason used by bridge.admission.reject.
const char* AdmissionAuditName(AdmissionCode code);

// Runtime configuration. Defaults are the frozen contract values; only the key
// file (and the lab-only enforcement switch) come from the deployment.
struct AdmissionConfig {
  bool enforce = true;
  // CROSSDESK_BRIDGE_ADMISSION_PUBKEY_FILE: JWKS, single JWK or PEM public key
  // file written by the control-plane deployment. Never fetched over the wire.
  std::string pubkey_file;
  std::string issuer = "https://control.lattice.internal";
  std::string audience = "lattice-bridge-admission";
  // §1.3 clock skew tolerance (±60 s on nbf/exp).
  int64_t clock_skew_seconds = 60;
  // Defensive upper bound on token lifetime (§6.3 step 3: exp <= now + 300 s).
  int64_t max_token_lifetime_seconds = 300;
  // One-time jti cache; every live entry has at most max_token_lifetime
  // seconds to live, so this only bounds concurrent bridge sessions.
  size_t replay_capacity = 4096;
};

// Reads CROSSDESK_BRIDGE_ADMISSION_PUBKEY_FILE, _ENFORCE (default true) and
// _ISSUER. An unparsable _ENFORCE value keeps enforcement on (fail closed).
AdmissionConfig AdmissionConfigFromEnvironment();

// C4 claims (§6.2). Non-security claims (sid/nonce/iat) are recorded when
// present but do not gate admission.
struct AdmissionClaims {
  std::string iss;
  std::string aud;
  std::string sub;
  std::string sid;
  std::string bridge_sid;
  std::string bridge_host;
  std::string worker_id;
  std::string target_machine;
  std::string machine;
  std::string jti;
  std::string nonce;
  int64_t iat = 0;
  int64_t nbf = 0;
  int64_t exp = 0;
};

// Values the container binds the token to (§6.3 steps 4-5).
struct AdmissionBinding {
  std::string target_machine;  // this container's CrossDesk device id
  std::string bridge_sid;      // join.bridge.bridge_sid
  std::string bridge_host;     // join.bridge.bridge_host
  std::string worker_id;       // join.bridge.worker_id
  // C3 ticket `sub` when the join carries the ticket (unverified copy, used only
  // for the §6.3 step 5 "sub == ticket.sub" binding).
  std::string ticket_sub;
};

struct AdmissionDecision {
  AdmissionCode code = AdmissionCode::kInvalid;
  // Short, token-free reason for logs and the bridge.admission.reject audit.
  std::string reason;
  // Claims parsed from the token; populated on success and for rejections that
  // happened after the token could be decoded. Never contains the token itself.
  AdmissionClaims claims;

  bool accepted() const { return code == AdmissionCode::kAccepted; }
};

// Offline RS256 verifier + one-time jti cache. Thread-safe for a single
// verifier shared by the signaling callback and (future) other consumers.
class AdmissionVerifier {
 public:
  explicit AdmissionVerifier(AdmissionConfig config);
  ~AdmissionVerifier();
  AdmissionVerifier(const AdmissionVerifier&) = delete;
  AdmissionVerifier& operator=(const AdmissionVerifier&) = delete;

  // Loads the configured public-key file once. Returns false with a token-free
  // reason when the path is unset, unreadable, or the key material is invalid;
  // a verifier without a loaded key rejects every token (fail closed).
  bool LoadKeysFromFile(std::string* error);
  // Loads key material directly (JWKS, single JWK or PEM). Used by tests and
  // by deployments that embed the key instead of mounting a file.
  bool LoadKeysFromText(const std::string& text, std::string* error);

  bool keys_loaded() const;
  const AdmissionConfig& config() const { return config_; }

  // Verifies one C4 token and consumes its jti on success. `now_unix_seconds`
  // is the caller's wall clock (NTP-synced; ±clock_skew_seconds is tolerated).
  AdmissionDecision Verify(const std::string& token,
                           const AdmissionBinding& binding,
                           int64_t now_unix_seconds);

  // Observability / test helpers.
  size_t replay_entries() const;
  void ClearReplayCache();

 private:
  struct Impl;
  AdmissionConfig config_;
  std::unique_ptr<Impl> impl_;
};

// One incoming signaling join signal evaluated by the container admission hook.
struct JoinSignalAdmission {
  enum class Action {
    // Direct-mode join (no `bridge` row) or an accepted C4: pass the signal to
    // MiniRTC unchanged.
    kPassThrough = 0,
    // The join must be consumed (never handed to MiniRTC) and answered with
    // `response_json` so the signal server can drop the delivery.
    kConsumeJoin,
  };

  Action action = Action::kPassThrough;
  // Enforcement disabled: the join was passed through without C4 (lab only).
  bool degraded = false;
  // Set for kConsumeJoin.
  AdmissionCode code = AdmissionCode::kAccepted;
  std::string error_code;  // "BRIDGE_ADMISSION_…"
  std::string audit_name;  // "admission_…"
  std::string reason;      // token-free detail
  std::string jti_prefix;  // first 8 chars, only when the jti shape is valid
  std::string user_id;         // guest user id from the join signal (audit)
  std::string transmission_id; // join target (audit; = container device id)
  // JSON object sent to the signaling server when the join is consumed
  // ({"type":"bridge_admission_rejected",...}; never contains the token).
  std::string response_json;
};

// Evaluates the contract §6.3 checks for an incoming `user_join_transmission` /
// `join_transmission` signal. A signal without a `bridge` row is a direct-mode
// join and passes through unchanged (contract: direct mode is unaffected).
JoinSignalAdmission EvaluateJoinSignal(const nlohmann::json& signal,
                                       const std::string& local_device_id,
                                       AdmissionVerifier& verifier,
                                       int64_t now_unix_seconds);

// Result of applying the admission hook to one raw signaling payload.
struct JoinSignalFilterResult {
  // Exactly what an application signaling adapter must return:
  //   0  -> pass the signal to MiniRTC untouched
  //  >0  -> consume the signal; `response` holds the rejection reply to send
  //  -1  -> fail closed (admission rejected a join but the reply cannot be
  //         delivered); the signaling connection must not fall back to a
  //         no-C4 join
  int handle_result = 0;
  bool bridge_join = false;  // the payload carried a `bridge` extra row
  JoinSignalAdmission admission;
};

// Raw-payload wrapper around EvaluateJoinSignal: applies the cheap pre-filter
// (bridge row + join type), parses the signal, verifies C4 and, when rejecting,
// writes the token-free rejection reply into `response`. Never reads
// `response`/`capacity` unless a join must be consumed.
JoinSignalFilterResult FilterIncomingJoinSignal(const char* message, size_t size,
                                               const std::string& local_device_id,
                                               AdmissionVerifier& verifier,
                                               int64_t now_unix_seconds,
                                               char* response, size_t capacity);

// Startup snapshot for logging: the gate is created once per process from the
// environment (thread-safe) so key-file errors surface before the first join.
struct AdmissionBootstrap {
  bool enforce = true;
  bool keys_loaded = false;
  std::string pubkey_file;
  // Token-free reason when the key file is missing/unusable.
  std::string error;
};

// Reads the environment once, loads the key file and caches the verifier.
// Returns the snapshot; repeated calls are cheap and return the same snapshot.
AdmissionBootstrap EnsureAdmissionBootstrap();

// Process-wide verifier created by EnsureAdmissionBootstrap(); never null once
// the bootstrap ran. It rejects every token when the key file is missing, which
// is exactly the §6.3 "未配置 admission 公钥 → 拒绝 bridge 模式 join" behavior.
AdmissionVerifier* DefaultAdmissionVerifier();

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_BRIDGE_ADMISSION_H_
