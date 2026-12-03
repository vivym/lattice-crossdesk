#include "policy_audit.h"

#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>

namespace crossdesk::viewer {

namespace {

std::mutex g_mutex;

std::filesystem::path AuditPath() {
  const char* home = std::getenv("HOME");
  std::filesystem::path base =
      home && *home ? std::filesystem::path(home) : std::filesystem::path("/root");
  return base / ".cache" / "CrossDesk" / "policy-events.jsonl";
}

std::string Escape(const char* value) {
  std::string out;
  if (value == nullptr) return out;
  for (const char* p = value; *p != '\0'; ++p) {
    if (*p == '"' || *p == '\\') {
      out.push_back('\\');
    }
    out.push_back(*p);
  }
  return out;
}

}  // namespace

void PolicyAuditRecord(const char* kind, const char* direction) {
  std::lock_guard<std::mutex> lock(g_mutex);
  std::error_code ec;
  const auto path = AuditPath();
  std::filesystem::create_directories(path.parent_path(), ec);
  std::ofstream out(path, std::ios::app);
  if (!out) return;
  out << "{\"ts\":" << static_cast<long long>(std::time(nullptr))
      << ",\"kind\":\"" << Escape(kind) << "\""
      << ",\"direction\":\"" << Escape(direction) << "\""
      << ",\"action\":\"blocked\"}\n";
}

}  // namespace crossdesk::viewer
