#include "viewer/config_source.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>

#include "viewer/control_config.h"

namespace crossdesk::viewer {

namespace {

constexpr const char* kConfigFileEnv = "CROSSDESK_CONFIG_FILE";

std::string Env(const char* name) {
  const char* value = std::getenv(name);
  return (value != nullptr && *value != '\0') ? std::string(value)
                                              : std::string();
}

std::string& ConfigOverride() {
  static std::string value;
  return value;
}

std::string Trim(std::string value) {
  const auto is_space = [](unsigned char c) { return std::isspace(c) != 0; };
  value.erase(value.begin(),
              std::find_if(value.begin(), value.end(),
                           [&](char c) { return !is_space(c); }));
  value.erase(std::find_if(value.rbegin(), value.rend(),
                           [&](char c) { return !is_space(c); })
                  .base(),
              value.end());
  return value;
}

std::string Lower(std::string value) {
  for (auto& c : value) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return value;
}

std::optional<bool> ParseBool(const std::string& raw) {
  const std::string value = Lower(Trim(raw));
  if (value == "1" || value == "true" || value == "on" || value == "yes" ||
      value == "enabled") {
    return true;
  }
  if (value == "0" || value == "false" || value == "off" || value == "no" ||
      value == "disabled") {
    return false;
  }
  return std::nullopt;
}

std::optional<int> ParseInt(const std::string& raw, int minimum, int maximum) {
  const std::string value = Trim(raw);
  int parsed = 0;
  const auto result =
      std::from_chars(value.data(), value.data() + value.size(), parsed);
  if (result.ec != std::errc{} || result.ptr != value.data() + value.size() ||
      parsed < minimum || parsed > maximum) {
    return std::nullopt;
  }
  return parsed;
}

// The managed host consumes the same five UX keys the control plane allows
// through /v1/machines/{id}/settings, plus the connection-critical signaling
// knobs a self-hosted deployment needs. Environment variables win over the INI
// file; `CROSSDESK_<KEY>` wins over the bare `KEY` alias that lattice-agent
// writes into /run/lattice/agent.env.
enum class EnvType { kBool, kCodec, kTurnMode, kPort, kText };

struct EnvSetting {
  const char* name;   // CROSSDESK_* variable
  const char* alias;  // KEY=VALUE key from /run/lattice/agent.env
  const char* ini_key;
  EnvType type;
};

constexpr EnvSetting kEnvSettings[] = {
    {"CROSSDESK_AUTO_VIRTUAL_DISPLAY", "auto_virtual_display",
     "auto_virtual_display", EnvType::kBool},
    {"CROSSDESK_LOCK_ON_DISCONNECT", "lock_on_disconnect",
     "lock_on_disconnect", EnvType::kBool},
    {"CROSSDESK_ENABLE_TURN", "enable_turn", "enable_turn", EnvType::kBool},
    {"CROSSDESK_VIDEO_ENCODE_FORMAT", "video_encode_format",
     "video_encode_format", EnvType::kCodec},
    {"CROSSDESK_TURN_MODE", "turn_mode", "turn_mode", EnvType::kTurnMode},
    {"CROSSDESK_SELF_HOSTED", "enable_self_hosted", "enable_self_hosted",
     EnvType::kBool},
    {"CROSSDESK_SIGNAL_SERVER_HOST", "signal_server_host", "signal_server_host",
     EnvType::kText},
    {"CROSSDESK_SIGNAL_SERVER_PORT", "signal_server_port", "signal_server_port",
     EnvType::kPort},
    // M2 leftover 4: recover a stale cached device identity after the
    // signaling server's device database was rebuilt. Default true.
    {"CROSSDESK_RESET_DEVICE_CACHE_ON_AUTH_FAILURE",
     "reset_device_cache_on_auth_failure", "reset_device_cache_on_auth_failure",
     EnvType::kBool},
    // Signaling TLS verification (internal PKI). Optional deployment knobs:
    // CA bundle path, expected hostname, and the lab-only verification switch.
    {"CROSSDESK_TLS_CA_FILE", "tls_ca_file", "tls_ca_file", EnvType::kText},
    {"CROSSDESK_TLS_HOSTNAME", "tls_hostname", "tls_hostname", EnvType::kText},
    {"CROSSDESK_TLS_INSECURE_SKIP_VERIFY", "tls_insecure_skip_verify",
     "tls_insecure_skip_verify", EnvType::kBool},
};

bool AnyOverridePresent() {
  return std::any_of(std::begin(kEnvSettings), std::end(kEnvSettings),
                     [](const EnvSetting& setting) {
                       return !Env(setting.name).empty() ||
                              !Env(setting.alias).empty();
                     });
}

// Canonical INI text for one setting; nullopt when the raw value is invalid.
std::optional<std::string> CanonicalValue(const EnvSetting& setting,
                                          const std::string& raw,
                                          std::string* warning) {
  const auto invalid = [&]() -> std::optional<std::string> {
    if (warning != nullptr) {
      *warning = std::string(setting.name) + "=" + raw +
                 " is invalid for " + setting.ini_key + "; ignored";
    }
    return std::nullopt;
  };
  switch (setting.type) {
    case EnvType::kBool: {
      const auto value = ParseBool(raw);
      if (!value) return invalid();
      return *value ? std::string("true") : std::string("false");
    }
    case EnvType::kPort: {
      const auto value = ParseInt(raw, 1, 65535);
      if (!value) return invalid();
      return std::to_string(*value);
    }
    case EnvType::kCodec: {
      // 0 = H.264/H.265 (default), 1 = AV1; 2 is the legacy H.265 value.
      const auto numeric = ParseInt(raw, 0, 2);
      if (numeric) {
        return std::to_string(*numeric == 1 ? 1 : 0);
      }
      const std::string value = Lower(Trim(raw));
      if (value == "h264" || value == "h.264" || value == "h265" ||
          value == "h.265") {
        return std::string("0");
      }
      if (value == "av1") return std::string("1");
      return invalid();
    }
    case EnvType::kTurnMode: {
      // 0 = disabled, 1 = auto UDP/TCP, 2 = force UDP, 3 = force TCP.
      const auto numeric = ParseInt(raw, 0, 3);
      if (numeric) return std::to_string(*numeric);
      const std::string value = Lower(Trim(raw));
      if (value == "off" || value == "disabled") return std::string("0");
      if (value == "auto") return std::string("1");
      if (value == "udp") return std::string("2");
      if (value == "tcp") return std::string("3");
      return invalid();
    }
    case EnvType::kText: {
      const std::string value = Trim(raw);
      if (value.empty() || value.size() > 255 ||
          std::any_of(value.begin(), value.end(), [](unsigned char c) {
            return c < 0x20 || c == 0x7f;
          })) {
        return invalid();
      }
      return value;
    }
  }
  return invalid();
}

}  // namespace

void SetConfigFileOverride(std::string path) {
  ConfigOverride() = std::move(path);
}

const std::string& ConfigFileOverride() { return ConfigOverride(); }

std::string ResolveConfigFilePath(const std::string& fallback) {
  if (!ConfigOverride().empty()) return ConfigOverride();
  const std::string env_path = Env(kConfigFileEnv);
  if (!env_path.empty()) return env_path;
  return fallback;
}

bool ManagedConfigRequested() {
  if (!ConfigOverride().empty()) return true;
  if (!Env(kConfigFileEnv).empty()) return true;
  // The headless host is always driven by the deployment (agent.env / INI).
  if (HostNoUi() && !ViewerOnly()) return true;
  return AnyOverridePresent();
}

StartupConfig LoadStartupConfig(const std::string& fallback_config_path) {
  StartupConfig result;
  result.managed = ManagedConfigRequested();
  result.config_file = ResolveConfigFilePath(fallback_config_path);
  if (!result.managed) return result;

  if (!result.config_file.empty()) {
    std::ifstream file(result.config_file, std::ios::binary);
    if (file) {
      std::ostringstream content;
      content << file.rdbuf();
      result.ini_text = content.str();
      result.file_found = true;
      if (file.bad()) {
        result.warnings.push_back("cannot read configuration " +
                                  result.config_file);
      }
    } else {
      std::error_code error;
      if (std::filesystem::exists(result.config_file, error)) {
        result.warnings.push_back("cannot read configuration " +
                                  result.config_file);
      }
    }
  }

  if (!result.ini_text.empty() && result.ini_text.back() != '\n') {
    result.ini_text += '\n';
  }
  result.ini_text += "[Settings]\n";

  std::map<std::string, std::string> overrides;
  for (const auto& setting : kEnvSettings) {
    std::string source = setting.name;
    std::string raw = Env(setting.name);
    if (raw.empty()) {
      source = setting.alias;
      raw = Env(setting.alias);
    }
    if (raw.empty()) continue;
    std::string warning;
    const auto canonical = CanonicalValue(setting, raw, &warning);
    if (!canonical) {
      result.warnings.push_back(std::move(warning));
      continue;
    }
    overrides[setting.ini_key] = *canonical;
    result.applied.push_back(std::move(source));
  }

  // Keep the legacy enable_turn switch coherent with turn_mode: ConfigCenter
  // gives turn_mode precedence, so an enable_turn override must also pin
  // turn_mode and vice versa.
  const auto turn_mode = overrides.find("turn_mode");
  const auto enable_turn = overrides.find("enable_turn");
  if (turn_mode != overrides.end()) {
    overrides["enable_turn"] = turn_mode->second == "0" ? "false" : "true";
  } else if (enable_turn != overrides.end()) {
    overrides["turn_mode"] = enable_turn->second == "true" ? "1" : "0";
  }

  for (const auto& [key, value] : overrides) {
    result.ini_text += key + " = " + value + "\n";
  }
  return result;
}

}  // namespace crossdesk::viewer
