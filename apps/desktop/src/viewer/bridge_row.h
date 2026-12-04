// crossdesk-viewer: hop B bridge 信令行的只读消费（诊断用）
//
// 契约：contracts/bridge-ticket.md §3.4 末（crossdesk-server 向 bridge 转发
// 已验证 join 上下文）、§5.2/§6.4（join 顶层的 `bridge` 扩展行）。bridge 模式
// 下这类行可能随信令到达 viewer；viewer 作为 hop B 客户端**只消费诊断字段**：
//   * 不把行内容当作授权依据（信任决策在服务端 C1 先验与 bridge §3.5 二次绑定）；
//   * 不改变 join/媒体行为，不向网络回包；
//   * 旧消息（无 `bridge` 键）完全不受影响。
//
// 解析是容错的：形状不合法时返回 kInvalid + 细分 reason，调用方记 WARN 后继续
// （行不参与安全决策，不需要 fail closed）。admission/ticket/cnf_sig 等字段对
// viewer 是不透明/敏感数据：不解析、不记录。
#ifndef CROSSDESK_VIEWER_BRIDGE_ROW_H_
#define CROSSDESK_VIEWER_BRIDGE_ROW_H_

#include <cstddef>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "pop_key.h"

namespace crossdesk::viewer {

// 单行 `bridge` 顶层的字段上限（契约 §1.3：票据最大 8 KB；绑定字段本身是
// 短 ID，48 字节足够，这里放宽到 64 防误伤）。
inline constexpr size_t kMaxBridgeRowFieldBytes = 64;

enum class BridgeSignalRowState {
  kAbsent = 0,  // 消息没有 `bridge` 键（旧直连行）
  kFlagOnly,    // `bridge: true`（§3.4 转发给 bridge host 的标记，无行内容）
  kAccepted,    // `bridge` 对象形状合法
  kInvalid,     // `bridge` 存在但形状非法（仅诊断）
};

struct BridgeSignalRow {
  BridgeSignalRowState state = BridgeSignalRowState::kAbsent;
  int version = 0;
  std::string bridge_sid;
  std::string bridge_host;
  std::string worker_id;
  std::string target_machine;
  // accepted=false/kInvalid 时的细分原因（只含字段名/形状，不含值）。
  std::string reason;
};

namespace bridge_row_detail {

inline bool ReadBoundedString(const nlohmann::json& row, const char* key,
                              std::string* out) {
  const auto field = row.find(key);
  if (field == row.end()) return false;
  if (!field->is_string()) return false;
  const std::string& value = field->get_ref<const std::string&>();
  if (value.empty() || value.size() > kMaxBridgeRowFieldBytes) return false;
  *out = value;
  return true;
}

}  // namespace bridge_row_detail

// 读取一条 signaling JSON 里的 `bridge` 行。返回值与 row->state 一致。
inline BridgeSignalRowState ReadBridgeSignalRow(const nlohmann::json& message,
                                                BridgeSignalRow* row) {
  if (row == nullptr) return BridgeSignalRowState::kAbsent;
  *row = BridgeSignalRow{};
  const auto field = message.find("bridge");
  if (field == message.end()) return BridgeSignalRowState::kAbsent;
  // `bridge: null` 等同未携带（容错读，旧/新服务端都可能省略该键）。
  if (field->is_null()) return BridgeSignalRowState::kAbsent;
  // §3.4：服务端给 bridge host 的 join 上下文用 `bridge: true` 标记，具体
  // 绑定字段在消息顶层；viewer 不是该行的消费方，只识别出标记即可。
  if (field->is_boolean()) {
    row->state = field->get<bool>() ? BridgeSignalRowState::kFlagOnly
                                    : BridgeSignalRowState::kAbsent;
    return row->state;
  }
  if (!field->is_object()) {
    row->state = BridgeSignalRowState::kInvalid;
    row->reason = "bridge row is not an object";
    return row->state;
  }
  const auto& object = *field;
  const auto version = object.find("v");
  if (version == object.end() || !version->is_number_integer() ||
      version->get<int64_t>() != 1) {
    row->state = BridgeSignalRowState::kInvalid;
    row->reason = "bridge row version is not 1";
    return row->state;
  }
  row->version = 1;
  if (!bridge_row_detail::ReadBoundedString(object, "bridge_sid",
                                            &row->bridge_sid) ||
      !IsBridgeSid(row->bridge_sid)) {
    row->state = BridgeSignalRowState::kInvalid;
    row->reason = "missing/invalid bridge_sid";
    return row->state;
  }
  if (!bridge_row_detail::ReadBoundedString(object, "bridge_host",
                                            &row->bridge_host) ||
      !IsBridgeHostId(row->bridge_host)) {
    row->state = BridgeSignalRowState::kInvalid;
    row->reason = "missing/invalid bridge_host";
    return row->state;
  }
  if (!bridge_row_detail::ReadBoundedString(object, "worker_id",
                                            &row->worker_id) ||
      !IsWorkerId(row->worker_id)) {
    row->state = BridgeSignalRowState::kInvalid;
    row->reason = "missing/invalid worker_id";
    return row->state;
  }
  if (!bridge_row_detail::ReadBoundedString(object, "target_machine",
                                            &row->target_machine) ||
      !IsTargetMachineId(row->target_machine)) {
    row->state = BridgeSignalRowState::kInvalid;
    row->reason = "missing/invalid target_machine";
    return row->state;
  }
  // 未知键（含 admission/ticket/cnf 等不透明数据）一律忽略：viewer 不解析、
  // 不记录、不回显。
  row->state = BridgeSignalRowState::kAccepted;
  return row->state;
}

// 供日志使用的稳定短名（不包含任何字段值之外的敏感内容）。
inline const char* BridgeSignalRowStateName(BridgeSignalRowState state) {
  switch (state) {
    case BridgeSignalRowState::kAbsent:
      return "absent";
    case BridgeSignalRowState::kFlagOnly:
      return "flag";
    case BridgeSignalRowState::kAccepted:
      return "accepted";
    case BridgeSignalRowState::kInvalid:
      return "invalid";
  }
  return "unknown";
}

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_BRIDGE_ROW_H_
