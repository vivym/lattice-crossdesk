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

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_CONTROL_CONFIG_H_
