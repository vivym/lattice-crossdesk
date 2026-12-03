// M1 host-bootstrap checks (Linux): managed-host startup configuration
// (viewer/config_source.cpp: env whitelist over an optional INI file) and the
// atomic CrossDesk device-id export (viewer/device_id_file.cpp).
//
// xmake b host_bootstrap_config_test
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

#include "viewer/config_source.h"
#include "viewer/control_config.h"
#include "viewer/device_id_file.h"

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

void SetEnv(const char* name, const char* value) {
  if (value == nullptr) {
    unsetenv(name);
  } else {
    setenv(name, value, 1);
  }
}

void ClearOverrides() {
  for (const char* name :
       {"CROSSDESK_AUTO_VIRTUAL_DISPLAY", "auto_virtual_display",
        "CROSSDESK_LOCK_ON_DISCONNECT", "lock_on_disconnect",
        "CROSSDESK_ENABLE_TURN", "enable_turn", "CROSSDESK_VIDEO_ENCODE_FORMAT",
        "video_encode_format", "CROSSDESK_TURN_MODE", "turn_mode",
        "CROSSDESK_SELF_HOSTED", "enable_self_hosted",
        "CROSSDESK_SIGNAL_SERVER_HOST", "signal_server_host",
        "CROSSDESK_SIGNAL_SERVER_PORT", "signal_server_port",
        "CROSSDESK_RESET_DEVICE_CACHE_ON_AUTH_FAILURE",
        "reset_device_cache_on_auth_failure", "CROSSDESK_TLS_CA_FILE",
        "tls_ca_file", "CROSSDESK_TLS_HOSTNAME", "tls_hostname",
        "CROSSDESK_TLS_INSECURE_SKIP_VERIFY", "tls_insecure_skip_verify",
        "CROSSDESK_CONFIG_FILE", "CROSSDESK_DEVICE_ID_FILE"}) {
    SetEnv(name, nullptr);
  }
}

// Last assignment of `key` in the INI text; overrides are appended, so the last
// one is what SimpleIni stores.
std::string LastValue(const std::string& ini, const std::string& key) {
  std::string value;
  size_t offset = 0;
  while (true) {
    const size_t line_end = ini.find('\n', offset);
    const std::string line =
        ini.substr(offset, line_end == std::string::npos ? std::string::npos
                                                         : line_end - offset);
    const size_t equals = line.find('=');
    if (equals != std::string::npos) {
      std::string name = line.substr(0, equals);
      name.erase(name.find_last_not_of(" \t") + 1);
      if (name == key) {
        value = line.substr(equals + 1);
        value.erase(0, value.find_first_not_of(" \t"));
        value.erase(value.find_last_not_of(" \t") + 1);
      }
    }
    if (line_end == std::string::npos) break;
    offset = line_end + 1;
  }
  return value;
}

bool HasWarning(const crossdesk::viewer::StartupConfig& config,
                const std::string& needle) {
  for (const auto& warning : config.warnings) {
    if (warning.find(needle) != std::string::npos) return true;
  }
  return false;
}

std::string ReadFile(const std::string& path) {
  std::ifstream file(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(file),
                     std::istreambuf_iterator<char>());
}

void TestConfigSource(const std::filesystem::path& root) {
  ClearOverrides();
  crossdesk::viewer::SetConfigFileOverride("");
  Check(!crossdesk::viewer::ManagedConfigRequested(),
        "no managed input -> normal local config mode");

  const std::string ini_path = (root / "base.ini").string();
  {
    std::ofstream ini(ini_path);
    ini << "[Settings]\nauto_virtual_display = false\n"
           "lock_on_disconnect = false\nturn_mode = 0\n"
           "video_encode_format = 0\n[Other]\nignored = 1\n";
  }

  // Prefixed env wins over agent.env alias and over the INI base.
  SetEnv("CROSSDESK_AUTO_VIRTUAL_DISPLAY", "true");
  SetEnv("auto_virtual_display", "false");
  SetEnv("lock_on_disconnect", "true");  // agent.env style (unprefixed)
  SetEnv("CROSSDESK_TURN_MODE", "3");
  SetEnv("CROSSDESK_VIDEO_ENCODE_FORMAT", "av1");
  auto config = crossdesk::viewer::LoadStartupConfig(ini_path);
  Check(config.managed, "env override -> managed mode");
  Check(config.file_found, "base INI found");
  Check(LastValue(config.ini_text, "auto_virtual_display") == "true",
        "CROSSDESK_AUTO_VIRTUAL_DISPLAY wins over alias and INI");
  Check(LastValue(config.ini_text, "lock_on_disconnect") == "true",
        "unprefixed lock_on_disconnect alias applied");
  Check(LastValue(config.ini_text, "turn_mode") == "3", "turn_mode override");
  Check(LastValue(config.ini_text, "enable_turn") == "true",
        "enable_turn kept coherent with turn_mode");
  Check(LastValue(config.ini_text, "video_encode_format") == "1",
        "av1 canonicalized to 1");
  Check(config.applied.size() == 4, "four override sources recorded (alias shadowed)");

  // enable_turn alone must pin turn_mode (ConfigCenter prefers turn_mode).
  ClearOverrides();
  SetEnv("CROSSDESK_ENABLE_TURN", "false");
  config = crossdesk::viewer::LoadStartupConfig(ini_path);
  Check(LastValue(config.ini_text, "enable_turn") == "false",
        "enable_turn=false applied");
  Check(LastValue(config.ini_text, "turn_mode") == "0",
        "enable_turn=false pins turn_mode=0");

  // Invalid values are ignored with a warning, valid ones still apply.
  ClearOverrides();
  SetEnv("CROSSDESK_TURN_MODE", "9");
  SetEnv("CROSSDESK_SIGNAL_SERVER_PORT", "9443");
  SetEnv("CROSSDESK_SIGNAL_SERVER_HOST", "signal.example.com");
  // M2 leftover 4 switch: managed hosts can disable the automatic stale
  // device-cache reset through the same env > INI whitelist.
  SetEnv("CROSSDESK_RESET_DEVICE_CACHE_ON_AUTH_FAILURE", "off");
  config = crossdesk::viewer::LoadStartupConfig(ini_path);
  Check(HasWarning(config, "CROSSDESK_TURN_MODE"),
        "invalid turn mode reported");
  Check(LastValue(config.ini_text, "turn_mode") == "0",
        "invalid turn mode leaves INI value untouched");
  Check(LastValue(config.ini_text, "signal_server_port") == "9443",
        "signal server port override");
  Check(LastValue(config.ini_text, "signal_server_host") == "signal.example.com",
        "signal server host override");
  Check(LastValue(config.ini_text, "reset_device_cache_on_auth_failure") ==
            "false",
        "device cache reset switch override (off canonicalized to false)");
  SetEnv("CROSSDESK_SIGNAL_SERVER_HOST", nullptr);
  SetEnv("CROSSDESK_SIGNAL_SERVER_PORT", nullptr);
  SetEnv("CROSSDESK_RESET_DEVICE_CACHE_ON_AUTH_FAILURE", nullptr);

  // Signaling TLS verification (internal PKI): CA bundle, expected hostname and
  // the lab-only skip switch follow the same env > INI whitelist rules.
  ClearOverrides();
  SetEnv("CROSSDESK_TLS_CA_FILE", "/etc/lattice/pki/root-ca.crt");
  SetEnv("CROSSDESK_TLS_HOSTNAME", "signal.lattice.internal");
  SetEnv("CROSSDESK_TLS_INSECURE_SKIP_VERIFY", "off");
  config = crossdesk::viewer::LoadStartupConfig(ini_path);
  Check(LastValue(config.ini_text, "tls_ca_file") ==
            "/etc/lattice/pki/root-ca.crt",
        "TLS CA bundle path override");
  Check(LastValue(config.ini_text, "tls_hostname") ==
            "signal.lattice.internal",
        "TLS expected hostname override");
  Check(LastValue(config.ini_text, "tls_insecure_skip_verify") == "false",
        "TLS insecure switch canonicalized to false");
  Check(config.applied.size() == 3, "three TLS override sources recorded");

  // agent.env style unprefixed keys are accepted and the prefixed variable wins.
  ClearOverrides();
  SetEnv("tls_ca_file", "/run/lattice/pki/ca.pem");
  SetEnv("CROSSDESK_TLS_INSECURE_SKIP_VERIFY", "yes");
  config = crossdesk::viewer::LoadStartupConfig(ini_path);
  Check(LastValue(config.ini_text, "tls_ca_file") ==
            "/run/lattice/pki/ca.pem",
        "unprefixed tls_ca_file alias applied");
  Check(LastValue(config.ini_text, "tls_insecure_skip_verify") == "true",
        "TLS insecure switch accepts yes");

  // Invalid values warn and are ignored, leaving the INI value untouched.
  ClearOverrides();
  SetEnv("CROSSDESK_TLS_INSECURE_SKIP_VERIFY", "maybe");
  config = crossdesk::viewer::LoadStartupConfig(ini_path);
  Check(HasWarning(config, "CROSSDESK_TLS_INSECURE_SKIP_VERIFY"),
        "invalid TLS insecure switch reported");
  Check(LastValue(config.ini_text, "tls_insecure_skip_verify").empty(),
        "invalid TLS insecure switch leaves the INI untouched");

  // A missing INI file is fine: overrides alone still produce a config.
  ClearOverrides();
  SetEnv("CROSSDESK_TURN_MODE", "1");
  config = crossdesk::viewer::LoadStartupConfig(
      (root / "missing" / "config.ini").string());
  Check(config.managed && !config.file_found,
        "missing base INI tolerated in managed mode");
  Check(LastValue(config.ini_text, "turn_mode") == "1",
        "env override applies without an INI file");

  // --config-file beats CROSSDESK_CONFIG_FILE.
  crossdesk::viewer::SetConfigFileOverride((root / "cli.ini").string());
  SetEnv("CROSSDESK_CONFIG_FILE", (root / "env.ini").string().c_str());
  Check(crossdesk::viewer::ResolveConfigFilePath("fallback.ini") ==
            (root / "cli.ini").string(),
        "--config-file wins over CROSSDESK_CONFIG_FILE");
  crossdesk::viewer::SetConfigFileOverride("");
  Check(crossdesk::viewer::ResolveConfigFilePath("fallback.ini") ==
            (root / "env.ini").string(),
        "CROSSDESK_CONFIG_FILE beats fallback");

  // --no-ui alone requests managed mode.
  ClearOverrides();
  crossdesk::viewer::SetHostNoUi(true);
  Check(crossdesk::viewer::ManagedConfigRequested(),
        "--no-ui host implies managed mode");
  crossdesk::viewer::SetHostNoUi(false);
  Check(!crossdesk::viewer::ManagedConfigRequested(),
        "managed mode cleared with --no-ui flag");
}

void TestDeviceIdFile(const std::filesystem::path& root) {
  ClearOverrides();
  crossdesk::viewer::SetHostNoUi(true);
  const std::string device_id_file =
      (root / "run" / "crossdesk" / "device-id").string();
  SetEnv("CROSSDESK_DEVICE_ID_FILE", device_id_file.c_str());
  Check(crossdesk::viewer::DeviceIdExportEnabled(),
        "explicit CROSSDESK_DEVICE_ID_FILE enables export");
  Check(crossdesk::viewer::DeviceIdFilePath() == device_id_file,
        "device id path override");

  std::string error;
  Check(crossdesk::viewer::PublishDeviceId("C-456064246", &error),
        "publish device id (C- prefix stripped)");
  Check(error.empty(), "no publish error");
  Check(ReadFile(device_id_file) == "456064246\n",
        "device id file content is the bare id plus newline");
  struct stat info {};
  Check(::stat(device_id_file.c_str(), &info) == 0 &&
            (info.st_mode & 0777) == 0644,
        "device id file mode 0644");
  struct stat dir_info {};
  Check(::stat((root / "run" / "crossdesk").c_str(), &dir_info) == 0 &&
            (dir_info.st_mode & 0777) == 0755,
        "device id directory mode 0755");
  Check(crossdesk::viewer::PublishDeviceId("456064246"),
        "repeat publish is a no-op success");
  Check(ReadFile(device_id_file) == "456064246\n", "content unchanged");
  Check(crossdesk::viewer::PublishDeviceId("999999999"),
        "device id change overwrites the file");
  Check(ReadFile(device_id_file) == "999999999\n", "overwritten id");
  Check(!crossdesk::viewer::PublishDeviceId("bad id/with slash", &error) &&
            !error.empty(),
        "invalid device id rejected");
  Check(ReadFile(device_id_file) == "999999999\n",
        "invalid id leaves the file untouched");

  // Disabled unless the host is managed or the path is explicit.
  SetEnv("CROSSDESK_DEVICE_ID_FILE", nullptr);
  crossdesk::viewer::SetHostNoUi(false);
  Check(!crossdesk::viewer::DeviceIdExportEnabled(),
        "interactive client does not export a device id");
  error.clear();
  Check(!crossdesk::viewer::PublishDeviceId("123456789", &error),
        "publish skipped when export disabled");
  Check(error.empty(), "disabled publish is not an error");
}

}  // namespace

int main() {
  const auto root = std::filesystem::temp_directory_path() /
                    ("host-bootstrap-test-" + std::to_string(::getpid()));
  std::filesystem::create_directories(root);
  TestConfigSource(root);
  TestDeviceIdFile(root);
  std::error_code error;
  std::filesystem::remove_all(root, error);
  if (g_failures != 0) {
    std::cerr << g_failures << " check(s) failed\n";
    return 1;
  }
  std::cout << "all checks passed\n";
  return 0;
}
