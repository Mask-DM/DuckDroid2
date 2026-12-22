// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <string_view>

namespace duckemu {

// A NotFound result may carry evidence from a component walk. Other
// backends can leave the failing component unspecified.
enum class PathMiss : unsigned char { Unknown, Parent, Leaf, LinkTarget };

// Coarse error categories. Specific codes are added when a caller actually
// has to branch on them; do not pre-populate this with syscall errnos.
enum class ErrorCode : int {
    Ok = 0,
    InvalidArgument,
    NotFound,
    AlreadyExists,
    OutOfMemory,
    Unsupported,
    PermissionDenied,
    Unmapped,
    EmulationFault,
    Internal,
    // Added when the VFS became a syscall-facing component: fs_handlers has to
    // turn these back into distinct errno values.
    BadFileDescriptor,
    IsDirectory,
    NotDirectory,
    NotSeekable, // ESPIPE: a pipe/socket-like description
    WouldBlock,  // EAGAIN: the operation would have blocked
    Timeout,     // a host-initiated guest call exceeded its budget
    ReadOnly,    // EROFS: a mutation on a read-only mount
    CrossDevice, // EXDEV: a rename between different mounts
    NoMatchingDirectory, // Linker config was read, but no dir.* entry selects the executable.
    NotConnected, // ENOTCONN: a socket has no peer
    SymlinkLoop, // ELOOP, including a final link rejected by O_NOFOLLOW.
    NoDeviceAddress, // ENXIO, including opening a Unix socket node.
    BrokenPipe, // EPIPE: a pipe no longer has readers
};

constexpr std::string_view to_string(ErrorCode code) noexcept {
    switch (code) {
    case ErrorCode::Ok:
        return "ok";
    case ErrorCode::InvalidArgument:
        return "invalid-argument";
    case ErrorCode::NotFound:
        return "not-found";
    case ErrorCode::AlreadyExists:
        return "already-exists";
    case ErrorCode::OutOfMemory:
        return "out-of-memory";
    case ErrorCode::Unsupported:
        return "unsupported";
    case ErrorCode::PermissionDenied:
        return "permission-denied";
    case ErrorCode::Unmapped:
        return "unmapped";
    case ErrorCode::EmulationFault:
        return "emulation-fault";
    case ErrorCode::Internal:
        return "internal";
    case ErrorCode::BadFileDescriptor:
        return "bad-file-descriptor";
    case ErrorCode::IsDirectory:
        return "is-directory";
    case ErrorCode::NotDirectory:
        return "not-directory";
    case ErrorCode::NotSeekable:
        return "not-seekable";
    case ErrorCode::WouldBlock:
        return "would-block";
    case ErrorCode::Timeout:
        return "timeout";
    case ErrorCode::ReadOnly:
        return "read-only";
    case ErrorCode::CrossDevice:
        return "cross-device";
    case ErrorCode::NotConnected:
        return "not-connected";
    case ErrorCode::BrokenPipe:
        return "broken-pipe";
    case ErrorCode::NoDeviceAddress:
        return "no-device-address";
    case ErrorCode::SymlinkLoop:
        return "symlink-loop";
    case ErrorCode::NoMatchingDirectory:
        return "no-matching-directory";
    }
    return "unknown";
}

} // namespace duckemu
