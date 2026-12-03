#include "runtime/device_cache_reset.h"

#include <ctime>
#include <string>
#include <system_error>

#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace crossdesk::device_cache_reset {
namespace {

std::filesystem::path WithNumericSuffix(const std::filesystem::path& path,
                                        int suffix) {
  auto name = path;
  name += "-" + std::to_string(suffix);
  return name;
}

bool Exists(const std::filesystem::path& path) {
  std::error_code error;
  return std::filesystem::symlink_status(path, error).type() !=
         std::filesystem::file_type::not_found;
}

}  // namespace

bool ShouldAutoReset(bool enabled, bool self_hosted, bool identity_rejected,
                     bool budget_consumed) {
  return enabled && self_hosted && identity_rejected && !budget_consumed;
}

std::string BackupTimestamp(std::chrono::system_clock::time_point now) {
  const std::time_t seconds = std::chrono::system_clock::to_time_t(now);
  std::tm utc {};
#if defined(_WIN32)
  if (gmtime_s(&utc, &seconds) != 0) return "unknown";
#else
  if (gmtime_r(&seconds, &utc) == nullptr) return "unknown";
#endif
  char text[32] {};
  if (std::strftime(text, sizeof(text), "%Y%m%dT%H%M%SZ", &utc) == 0)
    return "unknown";
  return text;
}

std::filesystem::path BackupPath(const std::filesystem::path& path,
                                 const std::string& timestamp) {
  std::filesystem::path backup = path;
  backup += ".invalid-" + timestamp;
  if (!Exists(backup)) return backup;
  for (int suffix = 1;; ++suffix) {
    auto candidate = WithNumericSuffix(backup, suffix);
    if (!Exists(candidate)) return candidate;
  }
}

bool RestrictOwnerOnly(const std::filesystem::path& path) {
#if defined(_WIN32)
  // Credential-cache files live in the per-user profile and are created with a
  // private DACL by private_file; there is no POSIX mode to enforce here.
  std::error_code error;
  return std::filesystem::is_regular_file(path, error) && !error;
#else
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return false;
  struct stat info {};
  bool ok = false;
  if (fstat(fd, &info) == 0 && S_ISREG(info.st_mode) &&
      info.st_uid == geteuid()) {
    ok = (info.st_mode & 07777) == 0600 || fchmod(fd, 0600) == 0;
  }
  ::close(fd);
  return ok;
#endif
}

BackupResult BackUpAndRemove(const std::filesystem::path& cache_directory,
                             const std::string& timestamp) {
  BackupResult result;
  for (const char* name : kCredentialCacheFiles) {
    const std::filesystem::path original = cache_directory / name;
    std::error_code error;
    const auto status = std::filesystem::symlink_status(original, error);
    // A missing generation is expected (older clients wrote fewer files).
    if (status.type() == std::filesystem::file_type::not_found) continue;
    if (error) {
      result.warnings.push_back("cannot inspect " + original.string() + ": " +
                                error.message());
      continue;
    }
    if (status.type() != std::filesystem::file_type::regular) {
      // Never follow a link: remove the non-regular entry so a later login
      // cannot be redirected to a stale identity.
      if (!std::filesystem::remove(original, error) || error) {
        result.warnings.push_back("cannot remove non-regular cache entry " +
                                  original.string() + ": " + error.message());
      }
      continue;
    }

    const auto backup = BackupPath(original, timestamp);
    std::filesystem::rename(original, backup, error);
    if (!error) {
      result.backed_up.push_back({original, backup});
      if (!RestrictOwnerOnly(backup)) {
        result.warnings.push_back("cannot restrict backup permissions on " +
                                  backup.string());
      }
      continue;
    }

    // Falling back to deletion keeps the rejected identity from being reused;
    // the backup is lost, which the warning tells the operator.
    std::error_code remove_error;
    if (std::filesystem::remove(original, remove_error) && !remove_error) {
      result.warnings.push_back("cannot back up " + original.string() + ": " +
                                error.message() + "; removed it instead");
    } else {
      result.warnings.push_back("cannot back up or remove " +
                                original.string() + ": " + error.message() +
                                "; remove failed: " + remove_error.message());
    }
  }
  return result;
}

}  // namespace crossdesk::device_cache_reset
