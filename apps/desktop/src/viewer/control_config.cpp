#include "control_config.h"

namespace crossdesk::viewer {

namespace {
std::string& Path() {
  static std::string path;
  return path;
}
bool& ViewerOnlyFlag() {
  static bool value = false;
  return value;
}
}  // namespace

void SetControlSocketPath(std::string path) { Path() = std::move(path); }

const std::string& ControlSocketPath() { return Path(); }

void SetViewerOnly(bool enabled) { ViewerOnlyFlag() = enabled; }

bool ViewerOnly() { return ViewerOnlyFlag(); }

namespace {
bool& HostNoUiFlag() {
  static bool value = false;
  return value;
}
}  // namespace

void SetHostNoUi(bool enabled) { HostNoUiFlag() = enabled; }

bool HostNoUi() { return HostNoUiFlag(); }

namespace {
bool& AllowBackgroundInputFlag() {
  static bool value = false;
  return value;
}
}  // namespace

void SetAllowBackgroundInput(bool enabled) {
  AllowBackgroundInputFlag() = enabled;
}

bool AllowBackgroundInput() { return AllowBackgroundInputFlag(); }

}  // namespace crossdesk::viewer
