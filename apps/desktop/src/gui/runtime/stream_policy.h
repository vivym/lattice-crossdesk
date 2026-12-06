// Stream-level product policy for Marslab Lattice builds.
//
// File transfer and clipboard-file channels are registered; whether a given
// user/machine/direction may use them is decided by the signed bridge data
// policy snapshot (control plane per-user/per-machine flags + grants). Direct
// LAN sessions have no bridge policy and fall back to the CrossDesk session
// policy configured by the shell/viewer.
#pragma once

namespace crossdesk {

constexpr bool kRegisterFileTransferChannels = true;

}  // namespace crossdesk
