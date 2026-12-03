#include "config_source.h"

#include <cstdlib>

#include <httplib.h>
#include <nlohmann/json.hpp>

namespace crossdesk::viewer {

namespace {

std::string Env(const char* name) {
  const char* value = std::getenv(name);
  return value ? std::string(value) : std::string();
}

// 仅支持 http://host[:port]/path（内网控制面；TLS 由外部代理终止）
bool SplitUrl(const std::string& url, std::string* host, int* port,
              std::string* path) {
  const std::string prefix = "http://";
  if (url.rfind(prefix, 0) != 0) return false;
  std::string rest = url.substr(prefix.size());
  const auto slash = rest.find('/');
  std::string authority = slash == std::string::npos ? rest : rest.substr(0, slash);
  *path = slash == std::string::npos ? "/" : rest.substr(slash);
  const auto colon = authority.find(':');
  if (colon == std::string::npos) {
    *host = authority;
    *port = 80;
    return !host->empty();
  }
  *host = authority.substr(0, colon);
  *port = std::atoi(authority.substr(colon + 1).c_str());
  return !host->empty() && *port > 0;
}

}  // namespace

bool RemoteConfigEnabled() { return !Env("CROSSDESK_CONFIG_URL").empty(); }

RemoteConfig FetchRemoteConfig() {
  RemoteConfig result;
  const std::string url = Env("CROSSDESK_CONFIG_URL");
  const std::string token = Env("CROSSDESK_HOST_TOKEN");
  std::string host;
  std::string path;
  int port = 80;
  if (url.empty()) {
    result.error = "CROSSDESK_CONFIG_URL not set";
    return result;
  }
  if (!SplitUrl(url, &host, &port, &path)) {
    result.error = "invalid CROSSDESK_CONFIG_URL";
    return result;
  }

  httplib::Client client(host, port);
  client.set_connection_timeout(5);
  client.set_read_timeout(5);
  httplib::Headers headers;
  if (!token.empty()) headers.emplace("X-Host-Token", token);
  auto response = client.Get(path.c_str(), headers);
  if (!response) {
    result.error = std::string("request failed: ") +
                   httplib::to_string(response.error());
    return result;
  }
  if (response->status != 200) {
    result.error = "control returned " + std::to_string(response->status);
    return result;
  }
  auto json = nlohmann::json::parse(response->body, nullptr, false);
  if (json.is_discarded() || !json.is_object()) {
    result.error = "invalid config json";
    return result;
  }

  result.revision = json.value("revision", static_cast<int64_t>(-1));
  std::string ini = "[Settings]\n";
  auto append = [&ini](const nlohmann::json& values) {
    if (!values.is_object()) return;
    for (auto it = values.begin(); it != values.end(); ++it) {
      if (it.value().is_string()) {
        ini += it.key() + " = " + it.value().get<std::string>() + "\n";
      }
    }
  };
  if (json.contains("base")) append(json["base"]);
  if (json.contains("values")) append(json["values"]);
  result.ini_text = std::move(ini);
  result.ok = true;
  return result;
}

}  // namespace crossdesk::viewer
