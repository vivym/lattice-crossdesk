#include "viewer/device_id_file.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>

#if defined(__linux__) && !defined(__OHOS__)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <filesystem>
#include <system_error>
#endif

#include "viewer/control_config.h"

namespace crossdesk::viewer {

namespace {

constexpr const char* kDefaultDeviceIdFile = "/run/crossdesk/device-id";

std::mutex& Mutex() {
  static std::mutex mutex;
  return mutex;
}

std::string& LastId() {
  static std::string id;
  return id;
}

std::string& LastPath() {
  static std::string path;
  return path;
}

bool ValidId(const std::string& id) {
  if (id.empty() || id.size() > 128) return false;
  return std::all_of(id.begin(), id.end(), [](unsigned char c) {
    return std::isalnum(c) != 0 || c == '-' || c == '_' || c == '.';
  });
}

#if defined(__linux__) && !defined(__OHOS__)

std::string ErrnoMessage(const char* action, const std::string& path) {
  return std::string(action) + " " + path + ": " + std::strerror(errno);
}

// Write <content> to <path> through a temporary file in the same directory and
// rename it, so a reader never observes a partial id.
bool WriteAtomically(const std::string& path, const std::string& content,
                     std::string* error) {
  const std::filesystem::path target(path);
  const std::filesystem::path directory = target.parent_path();
  if (directory.empty()) {
    if (error != nullptr) *error = "device id file has no parent directory";
    return false;
  }

  std::error_code ec;
  std::filesystem::create_directories(directory, ec);
  if (ec) {
    if (error != nullptr) {
      *error = "cannot create " + directory.string() + ": " + ec.message();
    }
    return false;
  }
  // The contract is a 0755 runtime directory; readers (lattice-agent) need to
  // traverse it even when it was created by another manager.
  std::filesystem::permissions(
      directory,
      std::filesystem::perms::owner_all | std::filesystem::perms::group_read |
          std::filesystem::perms::group_exec |
          std::filesystem::perms::others_read |
          std::filesystem::perms::others_exec,
      std::filesystem::perm_options::replace, ec);
  ec.clear();

  const std::string temporary =
      path + ".tmp." + std::to_string(static_cast<long long>(::getpid()));
  const int fd = ::open(temporary.c_str(),
                        O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
                        0644);
  if (fd < 0) {
    if (error != nullptr) *error = ErrnoMessage("cannot create", temporary);
    return false;
  }

  bool ok = true;
  std::string failure;
  size_t offset = 0;
  while (offset < content.size()) {
    const ssize_t written =
        ::write(fd, content.data() + offset, content.size() - offset);
    if (written < 0) {
      if (errno == EINTR) continue;
      failure = ErrnoMessage("cannot write", temporary);
      ok = false;
      break;
    }
    offset += static_cast<size_t>(written);
  }
  if (ok && ::fchmod(fd, 0644) != 0) {
    failure = ErrnoMessage("cannot set permissions on", temporary);
    ok = false;
  }
  if (ok && ::fsync(fd) != 0) {
    failure = ErrnoMessage("cannot sync", temporary);
    ok = false;
  }
  if (::close(fd) != 0 && ok) {
    failure = ErrnoMessage("cannot close", temporary);
    ok = false;
  }
  if (!ok) {
    ::unlink(temporary.c_str());
    if (error != nullptr) *error = std::move(failure);
    return false;
  }

  if (::rename(temporary.c_str(), path.c_str()) != 0) {
    const std::string message = ErrnoMessage("cannot replace", path);
    ::unlink(temporary.c_str());
    if (error != nullptr) *error = message;
    return false;
  }

  // Persist the rename itself; best effort, the data is already durable.
  const int directory_fd =
      ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (directory_fd >= 0) {
    ::fsync(directory_fd);
    ::close(directory_fd);
  }
  return true;
}

#endif  // defined(__linux__) && !defined(__OHOS__)

}  // namespace

std::string DeviceIdFilePath() {
  const char* override_path = std::getenv("CROSSDESK_DEVICE_ID_FILE");
  if (override_path != nullptr && *override_path != '\0') {
    return override_path;
  }
  return kDefaultDeviceIdFile;
}

bool DeviceIdExportEnabled() {
#if defined(__linux__) && !defined(__OHOS__)
  const char* override_path = std::getenv("CROSSDESK_DEVICE_ID_FILE");
  if (override_path != nullptr && *override_path != '\0') return true;
  // Only the managed no-UI host exports; an interactive client must never
  // write a host runtime file on a user's machine.
  return HostNoUi() && !ViewerOnly();
#else
  return false;
#endif
}

bool PublishDeviceId(const std::string& raw_id, std::string* error) {
  if (!DeviceIdExportEnabled()) return false;

  std::string id = raw_id;
  if (id.rfind("C-", 0) == 0) id.erase(0, 2);
  if (!ValidId(id)) {
    if (error != nullptr) {
      *error = "invalid CrossDesk device id: " + raw_id;
    }
    return false;
  }

  const std::string path = DeviceIdFilePath();
  std::lock_guard<std::mutex> lock(Mutex());
  if (LastId() == id && LastPath() == path) return true;

#if defined(__linux__) && !defined(__OHOS__)
  if (!WriteAtomically(path, id + "\n", error)) return false;
  LastId() = id;
  LastPath() = path;
  return true;
#else
  if (error != nullptr) *error = "device id export is only supported on Linux";
  return false;
#endif
}

}  // namespace crossdesk::viewer
