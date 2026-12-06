// crossdesk-viewer: 进程级控制配置（由 main.cpp 解析命令行后写入）
#ifndef CROSSDESK_VIEWER_CONTROL_CONFIG_H_
#define CROSSDESK_VIEWER_CONTROL_CONFIG_H_

#include <string>

namespace crossdesk::viewer {

void SetControlSocketPath(std::string path);
const std::string& ControlSocketPath();
void SetViewerOnly(bool enabled);
bool ViewerOnly();
void SetHostNoUi(bool enabled);
bool HostNoUi();
/// Viewer-only input may be embedded in a shell. Background capture is OFF by
/// default: macOS global key taps must never outlive the viewer's key window.
/// A shell that truly forwards focus must opt in explicitly.
void SetAllowBackgroundInput(bool enabled);
bool AllowBackgroundInput();

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_CONTROL_CONFIG_H_
