// Managed-host startup configuration: whitelist environment variables layered
// over an optional INI file. The values stay in memory and are never written
// back to disk (the control plane owns them; lattice-agent publishes them as
// KEY=VALUE through systemd's EnvironmentFile).
#ifndef CROSSDESK_VIEWER_CONFIG_SOURCE_H_
#define CROSSDESK_VIEWER_CONFIG_SOURCE_H_

#include <string>
#include <vector>

namespace crossdesk::viewer {

// Parsed startup configuration handed to ConfigCenter::LoadFromIniText.
struct StartupConfig {
  // True when the deployment drives configuration (managed host / overrides).
  bool managed = false;
  // True when the base INI file existed and was read.
  bool file_found = false;
  // Resolved INI path (may not exist; it is optional).
  std::string config_file;
  // Base INI text with the whitelisted environment overrides appended to the
  // [Settings] section (last value wins inside SimpleIni).
  std::string ini_text;
  // Environment variable names that were applied, in precedence order.
  std::vector<std::string> applied;
  // Non-fatal problems (unreadable INI, ignored invalid values).
  std::vector<std::string> warnings;
};

// `--config-file <path>` from the command line; empty when not supplied.
void SetConfigFileOverride(std::string path);
const std::string& ConfigFileOverride();

// Resolve the configuration file path, in order:
//   --config-file > CROSSDESK_CONFIG_FILE > fallback (typically
//   <cache>/config.ini).
std::string ResolveConfigFilePath(const std::string& fallback);

// True when any managed-configuration input is present: a config-file override,
// host mode (`--no-ui`) or a whitelisted CROSSDESK_* environment variable.
// In that mode the process never reads or writes the persistent config file on
// its own: the INI base is loaded into memory and env values win.
bool ManagedConfigRequested();

// Read the optional INI file and append the whitelist environment overrides.
// Never touches the disk. `managed` in the result mirrors
// ManagedConfigRequested().
StartupConfig LoadStartupConfig(const std::string& fallback_config_path);

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_CONFIG_SOURCE_H_
