//! POSIX calls the standard library doesn't expose.

extern "C" {
    fn geteuid() -> u32;
}

/// The process's effective user ID.
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments, touches no memory we own, can't fail and is
    // async-signal-safe; uid_t is a 32-bit unsigned integer on macOS, iOS and Linux.
    unsafe { geteuid() }
}
