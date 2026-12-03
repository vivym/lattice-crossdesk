// Stream-level product policy for Marslab Lattice builds.
//
// File transfer and clipboard-file channels are never registered: there is no
// configuration switch that can turn them back on at runtime, and no UI path
// can reach them. Text clipboard stays registered and is gated per direction
// by the control plane's policy.
//
// Files are exchanged through the controlled gateway (Warpgate SFTP + audit),
// not through the desktop session.
#pragma once

namespace crossdesk {

constexpr bool kRegisterFileTransferChannels = false;

}  // namespace crossdesk
