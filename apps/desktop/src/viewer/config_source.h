// 从控制服务拉取 host 配置（不落文件）
#ifndef CROSSDESK_VIEWER_CONFIG_SOURCE_H_
#define CROSSDESK_VIEWER_CONFIG_SOURCE_H_

#include <cstdint>
#include <string>

namespace crossdesk::viewer {

struct RemoteConfig {
  bool ok = false;
  int64_t revision = -1;
  std::string ini_text;  // 直接喂给 ConfigCenter::LoadFromIniText
  std::string error;
};

bool RemoteConfigEnabled();
RemoteConfig FetchRemoteConfig();

}  // namespace crossdesk::viewer

#endif
