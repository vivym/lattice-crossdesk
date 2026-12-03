// Stale device-cache recovery after the signaling server rejected our device
// identity.
//
// Field e2e (docs/field-e2e.md §8.2) / M2 leftover 4: the signaling server's
// device database is persistent, so after a rebuild, restore or a device
// deletion every cached identity (secure_cache_v*.enc: device id + password,
// self-hosted identity) is rejected with `AUTHENTICATION_FAILED`. The client
// then showed a failed login and the host could not register again until the
// cache was removed by hand. The recovery below is automatic, bounded and
// switchable:
//
//   1. one rejection is terminal for the cached identity;
//   2. back up the credential-cache generations as `<name>.invalid-<UTC>`
//      (0600) and clear the rejected identity;
//   3. re-register once (empty device id => the server assigns a new one);
//   4. if that single retry does not log in, stop and ask for a manual reset.
//
// This header is pure logic (no Slint/MiniRTC/spdlog dependency) so the policy,
// retry budget, backup naming and file moves can be unit tested directly.
#ifndef CROSSDESK_GUI_DEVICE_CACHE_RESET_H_
#define CROSSDESK_GUI_DEVICE_CACHE_RESET_H_

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

namespace crossdesk::device_cache_reset {

// Credential-cache generations written by SettingsManager, newest first.
// Together they are the cached "device login" material: the device id with
// password (public server), the self-hosted identity and a pending password
// change. The local preview cipher key lives in the same file and is preserved
// by the caller after the backup.
inline constexpr const char* kCredentialCacheFiles[] = {
    "secure_cache_v3.enc", "secure_cache_v2.enc", "secure_cache.enc"};
inline constexpr std::size_t kCredentialCacheFileCount =
    sizeof(kCredentialCacheFiles) / sizeof(kCredentialCacheFiles[0]);

// Deployment switch (env / INI): enable the automatic reset above.
inline constexpr char kAutoResetSwitchEnv[] =
    "CROSSDESK_RESET_DEVICE_CACHE_ON_AUTH_FAILURE";
inline constexpr char kAutoResetSwitchKey[] =
    "reset_device_cache_on_auth_failure";

// A self-hosted server can have its device database rebuilt by the operator;
// the public cloud database is persistent, so a public-server rejection is not
// recovered automatically (the existing manual registration flow still works).
// `identity_rejected` must be a server-side terminal authentication rejection
// of a cached identity, never a transport/TLS/busy failure.
bool ShouldAutoReset(bool enabled, bool self_hosted, bool identity_rejected,
                     bool budget_consumed);

// One automatic reset attempt per authentication-failure episode. `Take()`
// returns false for the second failure of the same episode, which bounds the
// recovery to a single reconnect and prevents an infinite registration loop.
// `Rearm()` runs after a successful (re-)registration: the next failure is a
// new episode (e.g. another future database rebuild after a restart).
class RetryBudget {
 public:
  bool Take() {
    if (consumed_) return false;
    consumed_ = true;
    return true;
  }
  void Rearm() { consumed_ = false; }
  bool consumed() const { return consumed_; }

 private:
  bool consumed_ = false;
};

// UTC file-name timestamp, e.g. "20261203T121314Z".
std::string BackupTimestamp(
    std::chrono::system_clock::time_point now = std::chrono::system_clock::now());

// "<path>.invalid-<timestamp>"; appends "-1", "-2", ... when that backup name
// already exists so an older backup is never overwritten.
std::filesystem::path BackupPath(const std::filesystem::path& path,
                                 const std::string& timestamp);

struct BackupEntry {
  std::filesystem::path original;
  std::filesystem::path backup;
};

struct BackupResult {
  std::vector<BackupEntry> backed_up;
  // Human-readable problems; these never contain credential material.
  std::vector<std::string> warnings;
  bool ok() const { return warnings.empty(); }
};

// Move every existing credential-cache generation to its backup name, or
// delete it when moving is not possible, so the next login cannot reuse the
// rejected identity. Backups are restricted to owner read/write (0600) and
// symlinks are removed instead of followed. Missing files are not an error.
BackupResult BackUpAndRemove(const std::filesystem::path& cache_directory,
                             const std::string& timestamp);

// Restrict a regular file to owner read/write (0600), rejecting symlinks and
// files owned by another user. Returns false when the file is not a private
// regular file or the change failed.
bool RestrictOwnerOnly(const std::filesystem::path& path);

}  // namespace crossdesk::device_cache_reset

#endif  // CROSSDESK_GUI_DEVICE_CACHE_RESET_H_
