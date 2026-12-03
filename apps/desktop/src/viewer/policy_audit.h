// 传输策略违规的本地审计记录（JSONL，按行追加）。
// 由壳读取并上报控制面；文件损坏不影响主流程。
#ifndef CROSSDESK_VIEWER_POLICY_AUDIT_H_
#define CROSSDESK_VIEWER_POLICY_AUDIT_H_

namespace crossdesk::viewer {

// kind: clipboard_text / clipboard_files / file_transfer
// direction: client_to_host / host_to_client
void PolicyAuditRecord(const char* kind, const char* direction);

}  // namespace crossdesk::viewer

#endif
