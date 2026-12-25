/*
 * @file signal.rs
 * @brief The request of the user to stop, taken from SIGINT and SIGTERM.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The request of the user to stop, taken from SIGINT and SIGTERM.

use std::ffi::c_int;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{io, mem, ptr};

/// @brief Whether one of the signals has arrived. A handler belongs to the whole
/// process, and so does this.
static REQUESTED: AtomicBool = AtomicBool::new(false);

/// @brief The signals that ask for a stop: Ctrl-C, and what `kill` sends.
const SIGNALS: [c_int; 2] = [libc::SIGINT, libc::SIGTERM];

/// @brief Records that a signal arrived, and does nothing else.
///
/// It can interrupt any instruction of the process, so it may not allocate,
/// lock or print.
///
/// @param _signal Its number.
extern "C" fn request(_signal: c_int) {
    // The flag guards no other data, so its order with them does not matter.
    REQUESTED.store(true, Ordering::Relaxed);
}

/// @brief Tells whether SIGINT or SIGTERM asked this process to stop.
///
/// The first signal only sets a flag, so that the work can end cleanly. It also
/// gives that signal its default effect back: a second one of the same kind ends
/// the process at once, also if the work never looks at the flag.
///
/// @note Each of the two signals has its own first time. A SIGTERM after a
/// SIGINT is a second request, and not yet the end.
#[derive(Debug, Clone, Copy)]
pub struct StopRequest {
    /// @brief Keeps the type from being built without
    /// [`StopRequest::install`].
    _installed: (),
}

impl StopRequest {
    /// @brief Replaces what SIGINT and SIGTERM do in this process.
    ///
    /// @return What tells whether one arrived. If it is called again, the
    /// handler is there again for both signals, and a request that was made
    /// stays made.
    ///
    /// @retval `Err(_)` The system refused.
    ///
    /// @warning It replaces the handlers that the program had, for the whole
    /// process. A library should leave this to the program.
    pub fn install() -> io::Result<Self> {
        let handler: extern "C" fn(c_int) = request;
        // SAFETY: `sigaction` is a C struct of integers, a set of signals that
        // is an array of integers, and an optional function pointer. All zeros
        // is a valid value of each, and it is how Linux writes an empty set.
        let mut action: libc::sigaction = unsafe { mem::zeroed() };
        action.sa_sigaction = handler as libc::sighandler_t;
        // Calls that the signal interrupts are started again where the kernel
        // can do it, and the first signal takes the handler away.
        action.sa_flags = libc::SA_RESTART | libc::SA_RESETHAND;
        for signal in SIGNALS {
            // SAFETY: `action` is initialized and lives through the call, and a
            // null pointer says that the old action is not wanted. The handler
            // has the signature for these flags, lives as long as the program,
            // and only stores to an atomic, which is async-signal-safe.
            let result = unsafe { libc::sigaction(signal, &raw const action, ptr::null_mut()) };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self { _installed: () })
    }

    /// @brief Tells whether a signal arrived.
    ///
    /// @return Whether one of the two did, since the process started. It never
    /// goes back to `false`.
    #[must_use]
    pub fn is_requested(&self) -> bool {
        REQUESTED.load(Ordering::Relaxed)
    }
}
