#include "control_server.h"

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#include "pop_key.h"
#include "viewer_stats.h"

namespace crossdesk::viewer {

namespace {
constexpr size_t kMaxLine = 1 << 20;  // 1 MiB
constexpr size_t kMaxBridgeField = 512;

// connect 的可选 additive 字符串参数（bridge-ticket.md §3.2/§12 #8）：
// 缺省/非字符串都按“未提供”处理，旧壳的请求逐字节兼容。
std::string OptionalString(const nlohmann::json& params, const char* key) {
  const auto field = params.find(key);
  if (field == params.end() || !field->is_string()) return {};
  const std::string value = field->get<std::string>();
  if (value.size() > kMaxBridgeField) return {};
  return value;
}
}  // namespace

ControlServer::ControlServer(std::string socket_path,
                             SessionController* controller)
    : socket_path_(std::move(socket_path)), controller_(controller) {}

ControlServer::~ControlServer() { Stop(); }

bool ControlServer::Start(std::string* error) {
  if (running_.load()) return true;
  if (socket_path_.empty() ||
      socket_path_.size() >= sizeof(sockaddr_un::sun_path)) {
    if (error) *error = "invalid control socket path";
    return false;
  }
  ::unlink(socket_path_.c_str());
  int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    if (error) *error = std::string("socket: ") + std::strerror(errno);
    return false;
  }
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::strncpy(addr.sun_path, socket_path_.c_str(), sizeof(addr.sun_path) - 1);
  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    if (error) *error = std::string("bind: ") + std::strerror(errno);
    ::close(fd);
    return false;
  }
  // 仅当前用户可访问；路径本身含随机 session id。
  ::chmod(socket_path_.c_str(), 0600);
  if (::listen(fd, 1) != 0) {
    if (error) *error = std::string("listen: ") + std::strerror(errno);
    ::close(fd);
    return false;
  }
  listen_fd_ = fd;
  if (controller_) {
    controller_->SetEventSink(
        [this](const nlohmann::json& event) { Emit(event); });
  }
  running_.store(true);
  thread_ = std::thread([this] { Loop(); });
  return true;
}

void ControlServer::Stop() {
  // 必须幂等且始终 join：quit 命令会先置 running_=false，
  // 构造函数里的早退会让 std::thread 在析构时仍 joinable → terminate。
  running_.store(false);
  if (listen_fd_ >= 0) {
    ::shutdown(listen_fd_, SHUT_RDWR);
    ::close(listen_fd_);
    listen_fd_ = -1;
  }
  {
    std::lock_guard<std::mutex> lk(write_mutex_);
    if (client_fd_ >= 0) {
      ::shutdown(client_fd_, SHUT_RDWR);
      ::close(client_fd_);
      client_fd_ = -1;
    }
  }
  if (thread_.joinable() &&
      thread_.get_id() != std::this_thread::get_id()) {
    thread_.join();
  } else if (thread_.joinable()) {
    thread_.detach();  // 从控制线程自身调用 Stop（防御性）
  }
  ::unlink(socket_path_.c_str());
}

void ControlServer::Loop() {
  while (running_.load()) {
    int client = ::accept(listen_fd_, nullptr, nullptr);
    if (client < 0) {
      if (!running_.load()) break;
      continue;
    }
    {
      std::lock_guard<std::mutex> lk(write_mutex_);
      if (client_fd_ >= 0) ::close(client_fd_);  // 新连接顶掉旧连接
      client_fd_ = client;
    }
    std::string buffer;
    char chunk[4096];
    while (running_.load()) {
      ssize_t n = ::read(client, chunk, sizeof(chunk));
      if (n <= 0) break;
      buffer.append(chunk, static_cast<size_t>(n));
      size_t pos = 0;
      while ((pos = buffer.find('\n')) != std::string::npos) {
        std::string line = buffer.substr(0, pos);
        buffer.erase(0, pos + 1);
        if (!line.empty()) HandleLine(line);
      }
      if (buffer.size() > kMaxLine) buffer.clear();
    }
    std::lock_guard<std::mutex> lk(write_mutex_);
    if (client_fd_ == client) {
      ::close(client_fd_);
      client_fd_ = -1;
    } else {
      ::close(client);  // 已被新连接替换
    }
  }
}

void ControlServer::HandleLine(const std::string& line) {
  nlohmann::json req;
  try {
    req = nlohmann::json::parse(line);
  } catch (const std::exception& e) {
    Reply({{"ok", false}, {"error", std::string("bad json: ") + e.what()}});
    return;
  }

  const nlohmann::json id = req.contains("id") ? req["id"] : nlohmann::json();
  const std::string cmd = req.value("cmd", "");
  const nlohmann::json params =
      req.contains("params") ? req["params"] : nlohmann::json::object();

  nlohmann::json resp = {{"id", id}, {"ok", true}};
  std::string error;
  // 可选的机器可读错误码（如 NOT_READY）。只有 connect 失败且实现方给出
  // 分类时才写进响应；旧壳只读 id/ok/error，未知字段被忽略（proto 仍为 1）。
  std::string code;

  if (cmd == "hello") {
    // PoP 握手：壳在取票前先拿 viewer 的会话公钥（cnf.x）。不依赖 controller。
    const auto& pubkey = PopSessionKey::Instance().PublicKeyBase64Url();
    if (pubkey.empty()) {
      resp = {{"id", id}, {"ok", false}, {"error", "pop session key unavailable"}};
    } else {
      resp = {{"id", id}, {"ok", true}, {"proto", 1}, {"pubkey", pubkey}};
    }
  } else if (!controller_) {
    resp = {{"id", id}, {"ok", false}, {"error", "no controller"}};
  } else if (cmd == "connect") {
    ConnectRequest cr;
    cr.service = params.value("service", "");
    cr.ticket = params.value("ticket", "");
    cr.display = params.value("display", 0);
    cr.fps = params.value("fps", 0);
    cr.codec = params.value("codec", "");
    // bridge-ticket 响应的 additive 字段：新壳可透传，旧壳/直连票留空。
    cr.bridge_response.machine = OptionalString(params, "machine");
    cr.bridge_response.target_machine = OptionalString(params, "target_machine");
    cr.bridge_response.bridge_sid = OptionalString(params, "bridge_sid");
    cr.bridge_response.bridge_host = OptionalString(params, "bridge_host");
    cr.bridge_response.worker_id = OptionalString(params, "worker_id");
    cr.bridge_response.transport = OptionalString(params, "transport");
    if (cr.service.empty() || cr.ticket.empty()) {
      resp = {{"id", id}, {"ok", false}, {"error", "service and ticket required"}};
    } else if (!controller_->Connect(cr, &error, &code)) {
      resp = {{"id", id}, {"ok", false}, {"error", error}};
      if (!code.empty()) resp["code"] = code;
    }
  } else if (cmd == "set_stream") {
    if (!controller_->SetStream(params.value("fps", 0),
                                params.value("max_kbps", 0), &error)) {
      resp = {{"id", id}, {"ok", false}, {"error", error}};
    }
  } else if (cmd == "set_policy") {
    TransferPolicy policy;
    policy.clipboard_client_to_host = params.value("clipboard_client_to_host", true);
    policy.clipboard_host_to_client = params.value("clipboard_host_to_client", true);
    policy.file_transfer_client_to_host = params.value("file_transfer_client_to_host", true);
    policy.file_transfer_host_to_client = params.value("file_transfer_host_to_client", true);
    if (!controller_->SetPolicy(policy, &error)) {
      resp = {{"id", id}, {"ok", false}, {"error", error}};
    }
  } else if (cmd == "set_title") {
    if (!controller_->SetTitle(params.value("title", ""), &error)) {
      resp = {{"id", id}, {"ok", false}, {"error", error}};
    }
  } else if (cmd == "stats") {
    ViewerStats stats;
    if (!controller_->GetStats(&stats, &error)) {
      resp = {{"id", id}, {"ok", false}, {"error", error}};
    } else {
      // 旧字段 fps/kbps/rtt_ms 仍在顶层（proto 1 兼容）；新字段只做加法，
      // 不可用为 null。旧壳忽略未知键，行为不变。
      resp = {{"id", id}, {"ok", true}};
      resp.update(ViewerStatsPayload(stats));
    }
  } else if (cmd == "disconnect") {
    if (!controller_->Disconnect(&error)) {
      resp = {{"id", id}, {"ok", false}, {"error", error}};
    }
  } else if (cmd == "quit") {
    Reply(resp);
    if (controller_) controller_->Quit();
    running_.store(false);
    return;
  } else {
    resp = {{"id", id}, {"ok", false},
            {"error", "unknown cmd: " + cmd}};
  }
  Reply(resp);
}

void ControlServer::Reply(const nlohmann::json& response) {
  std::lock_guard<std::mutex> lk(write_mutex_);
  if (client_fd_ < 0) return;
  WriteAll(client_fd_, response.dump() + "\n");
}

void ControlServer::Emit(const nlohmann::json& event) {
  std::lock_guard<std::mutex> lk(write_mutex_);
  if (client_fd_ < 0) return;
  WriteAll(client_fd_, event.dump() + "\n");
}

void ControlServer::EmitState(const std::string& state,
                              const std::string& reason) {
  nlohmann::json event = {{"event", "state"}, {"state", state}};
  if (!reason.empty()) event["reason"] = reason;
  Emit(event);
}

void ControlServer::EmitStats(const ViewerStats& stats) {
  nlohmann::json event = {{"event", "stats"}};
  event.update(ViewerStatsPayload(stats));
  Emit(event);
}

bool ControlServer::WriteAll(int fd, const std::string& data) {
  size_t off = 0;
  while (off < data.size()) {
    ssize_t n = ::write(fd, data.data() + off, data.size() - off);
    if (n <= 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

}  // namespace crossdesk::viewer
