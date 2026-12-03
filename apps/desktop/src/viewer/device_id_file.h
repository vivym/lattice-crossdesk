// CrossDesk device ID export for lattice-agent.
//
// The managed host learns its CrossDesk transmission id when it registers with
// the signaling service. The id is published to a tmpfs file so the host agent
// can report it to the control plane (`POST /v1/host/report`) without sharing
// memory or parsing logs.
//
// File contract (consumed by `lattice-agent --desk-device-file`):
//   path     /run/crossdesk/device-id, overridable with CROSSDESK_DEVICE_ID_FILE
//   content  the bare transmission id plus a trailing newline
//   mode     0644 (directory 0755), atomically replaced on id changes
#ifndef CROSSDESK_VIEWER_DEVICE_ID_FILE_H_
#define CROSSDESK_VIEWER_DEVICE_ID_FILE_H_

#include <string>

namespace crossdesk::viewer {

// CrossDesk device id file path: CROSSDESK_DEVICE_ID_FILE when set, otherwise
// /run/crossdesk/device-id.
std::string DeviceIdFilePath();

// True when this process should publish its device id: either an explicit
// CROSSDESK_DEVICE_ID_FILE path, or the managed no-UI host. Linux only.
bool DeviceIdExportEnabled();

// Atomically publish `raw_id` (a leading "C-" is stripped) to
// DeviceIdFilePath(). Repeated calls with the same id are no-ops. Returns false
// when export is disabled, the id is invalid, or the write failed; `error`
// receives a human-readable reason in the failing cases.
bool PublishDeviceId(const std::string& raw_id, std::string* error = nullptr);

}  // namespace crossdesk::viewer

#endif  // CROSSDESK_VIEWER_DEVICE_ID_FILE_H_
