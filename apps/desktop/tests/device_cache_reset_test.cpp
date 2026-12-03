// Stale device-cache recovery checks: the switch/self-hosted/retry-once
// decision, the bounded retry budget, backup naming and the actual backup +
// clear of the credential-cache generations.
//
// Pure logic only (gui/runtime/device_cache_reset.cpp): no Slint, no MiniRTC,
// no spdlog. Filesystem cases run in a throw-away directory.
//
// xmake b device_cache_reset_test && xmake r device_cache_reset_test
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "runtime/device_cache_reset.h"

namespace {

using crossdesk::device_cache_reset::BackUpAndRemove;
using crossdesk::device_cache_reset::BackupPath;
using crossdesk::device_cache_reset::BackupTimestamp;
using crossdesk::device_cache_reset::RetryBudget;
using crossdesk::device_cache_reset::ShouldAutoReset;

int g_failures = 0;

void Check(bool condition, const std::string& message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << "\n";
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

class TempDirectory {
 public:
  explicit TempDirectory(const std::string& name) {
    std::error_code error;
    root_ = std::filesystem::temp_directory_path(error) /
            ("crossdesk-device-cache-reset-" + name + "-" +
             std::to_string(std::chrono::steady_clock::now()
                                .time_since_epoch()
                                .count()));
    if (error) return;
    created_ = std::filesystem::create_directories(root_, error) && !error;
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

void WriteFile(const std::filesystem::path& path, const std::string& content) {
  std::ofstream file(path, std::ios::binary);
  file << content;
}

std::string ReadFile(const std::filesystem::path& path) {
  std::ifstream file(path, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(file)),
                     std::istreambuf_iterator<char>());
}

void TestShouldAutoReset() {
  // enabled, self_hosted, rejected, budget_consumed
  Check(ShouldAutoReset(true, true, true, false),
        "reset: enabled self-hosted rejection with free budget -> reset");
  Check(!ShouldAutoReset(false, true, true, false),
        "reset: switch disabled -> no reset");
  Check(!ShouldAutoReset(true, false, true, false),
        "reset: public server rejection -> no automatic reset");
  Check(!ShouldAutoReset(true, true, false, false),
        "reset: transient failure (no identity rejection) -> no reset");
  Check(!ShouldAutoReset(true, true, true, true),
        "reset: single retry already consumed -> no second reset");
}

void TestRetryBudget() {
  RetryBudget budget;
  Check(!budget.consumed(), "budget: starts unused");
  Check(budget.Take(), "budget: first attempt is allowed");
  Check(budget.consumed(), "budget: attempt is recorded");
  Check(!budget.Take(), "budget: second attempt in the same episode denied");
  Check(!budget.Take(), "budget: stays denied until rearmed");
  budget.Rearm();
  Check(!budget.consumed(), "budget: rearm after a successful registration");
  Check(budget.Take(), "budget: a later episode can reset once again");
}

// End-to-end policy sequence for one failure episode: repeated rejections of
// the same cached identity must trigger exactly one reset+re-registration, and
// only a successful registration re-arms the budget for a later episode.
void TestFailureEpisodeSequence() {
  RetryBudget budget;
  int resets = 0;
  const auto on_rejected = [&] {
    if (!ShouldAutoReset(true, true, true, budget.consumed())) return;
    if (budget.Take()) ++resets;
  };
  on_rejected();
  on_rejected();
  on_rejected();
  Check(resets == 1,
        "episode: repeated rejections of one identity reset only once");
  budget.Rearm();  // successful re-registration
  on_rejected();
  Check(resets == 2,
        "episode: a later rejection after a successful registration can reset "
        "again");
  on_rejected();
  Check(resets == 2, "episode: the later episode is bounded to one retry too");
}

void TestBackupTimestamp() {
  // 2026-12-03T12:00:00Z; fixed wall clock keeps the check deterministic.
  const auto fixed = std::chrono::system_clock::from_time_t(1796299200);
  CheckStr(BackupTimestamp(fixed), "20261203T120000Z",
           "timestamp: UTC file-name stamp");
}

void TestBackupPath() {
  TempDirectory temp("names");
  if (!temp.ok()) {
    Check(false, "names: cannot create temporary directory");
    return;
  }
  const auto cache = temp.root() / "secure_cache_v3.enc";
  CheckStr(BackupPath(cache, "20261203T120000Z").string(),
           (temp.root() / "secure_cache_v3.enc.invalid-20261203T120000Z")
               .string(),
           "backup path: file name plus .invalid-<stamp>");

  WriteFile(BackupPath(cache, "20261203T120000Z"), "older backup");
  CheckStr(BackupPath(cache, "20261203T120000Z").string(),
           (temp.root() /
            "secure_cache_v3.enc.invalid-20261203T120000Z-1")
               .string(),
           "backup path: existing backup never overwritten (-1)");
  WriteFile(BackupPath(cache, "20261203T120000Z"), "even older backup");
  CheckStr(BackupPath(cache, "20261203T120000Z").string(),
           (temp.root() /
            "secure_cache_v3.enc.invalid-20261203T120000Z-2")
               .string(),
           "backup path: collision counter keeps increasing");
}

void TestBackUpAndRemove() {
  TempDirectory temp("backup");
  if (!temp.ok()) {
    Check(false, "backup: cannot create temporary directory");
    return;
  }
  const std::string stamp = "20261203T120000Z";
  const std::vector<std::string> names = {"secure_cache_v3.enc",
                                          "secure_cache_v2.enc",
                                          "secure_cache.enc"};
  for (const auto& name : names)
    WriteFile(temp.root() / name, "credential material of " + name);
  WriteFile(temp.root() / "unrelated.txt", "keep me");

  const auto result = BackUpAndRemove(temp.root(), stamp);
  Check(result.ok(), "backup: clean run has no warnings");
  Check(result.backed_up.size() == names.size(),
        "backup: every existing generation is moved");
  for (const auto& name : names) {
    Check(!std::filesystem::exists(temp.root() / name),
          "backup: " + name + " removed from the live path");
    const auto backup = temp.root() / (name + ".invalid-" + stamp);
    Check(std::filesystem::exists(backup),
          "backup: " + name + " moved to .invalid-<stamp>");
    CheckStr(ReadFile(backup), "credential material of " + name,
             "backup: " + name + " content preserved");
#if !defined(_WIN32)
    const auto status = std::filesystem::status(backup);
    const auto permissions = status.permissions();
    Check((permissions & std::filesystem::perms::others_all) ==
                  std::filesystem::perms::none &&
              (permissions & std::filesystem::perms::group_all) ==
                  std::filesystem::perms::none,
          "backup: " + name + " backup is owner-only (0600)");
#endif
  }
  Check(std::filesystem::exists(temp.root() / "unrelated.txt"),
        "backup: unrelated files are left alone");

  // A second episode with the same timestamp must not overwrite the backup.
  WriteFile(temp.root() / names.front(), "second episode");
  const auto second = BackUpAndRemove(temp.root(), stamp);
  Check(second.ok(), "backup: second run has no warnings");
  Check(std::filesystem::exists(
            temp.root() / (names.front() + ".invalid-" + stamp + "-1")),
        "backup: second run uses a fresh backup name");
  CheckStr(ReadFile(temp.root() / (names.front() + ".invalid-" + stamp)),
           "credential material of " + names.front(),
           "backup: older backup content is untouched");

  // Missing files are a no-op: a client that never cached an identity can
  // still run the recovery path.
  TempDirectory empty("empty");
  if (empty.ok()) {
    const auto missing = BackUpAndRemove(empty.root(), stamp);
    Check(missing.ok() && missing.backed_up.empty(),
          "backup: missing caches are not an error");
  }
}

}  // namespace

int main() {
  TestShouldAutoReset();
  TestRetryBudget();
  TestFailureEpisodeSequence();
  TestBackupTimestamp();
  TestBackupPath();
  TestBackUpAndRemove();
  if (g_failures != 0) {
    std::cerr << g_failures << " failure(s)\n";
    return 1;
  }
  std::cout << "all checks passed\n";
  return 0;
}
