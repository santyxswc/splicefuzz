/*
 * @file limits.rs
 * @brief How much a target may use, and what tells that it used it up.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief How much a target may use, and what tells that it used it up.
//!
//! The size of a file is limited by the kernel, with a signal of its own. Memory
//! is not that simple. AddressSanitizer and its relatives reserve terabytes of
//! addresses when they start, so a limit on the address space would stop them
//! before `main`. They get a limit on each single allocation instead, which is
//! weaker: nothing limits the sum of many small ones.
//!
//! Which of the two a program needs is read in its file ([`Runtimes::find`]).

use std::path::Path;

use splicefuzz_core::{Resource, Signal, Verdict};
use splicefuzz_os::file::{ReadError, search_program};
use splicefuzz_os::spawn::Limits;

use crate::sanitizer_options::Allocator;

/// @brief The signal of a process that writes past the limit of a file: SIGXFSZ on
/// Linux.
const FILE_SIZE_SIGNAL: u8 = 25;

/// @brief Most bytes of a program that are looked at.
const LARGEST_PROGRAM: u64 = 1 << 32;

/// @brief The field of a runtime.
type Field = fn(&mut Runtimes) -> &mut bool;

/// @brief What each runtime leaves in a program: the function that starts it, and
/// the name of its shared library, with clang and with gcc.
const NAMES: [(&[u8], Field); 10] = [
    (b"__asan_init", |found| &mut found.address),
    (b"libclang_rt.asan", |found| &mut found.address),
    (b"libasan.so", |found| &mut found.address),
    (b"__msan_init", |found| &mut found.memory),
    (b"__tsan_init", |found| &mut found.thread),
    (b"libclang_rt.tsan", |found| &mut found.thread),
    (b"libtsan.so", |found| &mut found.thread),
    (b"__hwasan_init", |found| &mut found.hwaddress),
    (b"libclang_rt.hwasan", |found| &mut found.hwaddress),
    (b"libhwasan.so", |found| &mut found.hwaddress),
];

/// @brief What a sanitizer writes when it cannot reserve its memory.
const NO_ROOM: [&[u8]; 3] = [
    b"ReserveShadowMemoryRange failed",
    b"can not mmap the shadow memory",
    b"limited virtual address space",
];

/// @brief The sanitizers that reserve a large part of the addresses of a process.
///
/// UndefinedBehaviorSanitizer is not one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "a program can show the names of any of them"
)]
pub struct Runtimes {
    /// @brief AddressSanitizer.
    pub address: bool,
    /// @brief MemorySanitizer.
    pub memory: bool,
    /// @brief ThreadSanitizer.
    pub thread: bool,
    /// @brief HWAddressSanitizer.
    pub hwaddress: bool,
}

impl Runtimes {
    /// @brief Looks in a program for the names of these runtimes.
    ///
    /// **It is a guess.** A program that only has one of the names as text counts as
    /// one with that sanitizer. A program that leaves no name, such as a script that
    /// starts another one, counts as one without. The file can also change before it
    /// is executed.
    ///
    /// @param program The program. Links are followed, as when it is executed.
    ///
    /// @return The runtimes whose names are in it.
    ///
    /// @retval `Err(_)` It is not a regular file, cannot be read, or has more than
    /// 4 GiB.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_exec::Runtimes;
    ///
    /// let found = Runtimes::find("/bin/sh".as_ref())?;
    /// assert!(!found.any());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn find(program: &Path) -> Result<Self, ReadError> {
        let names = NAMES.map(|(name, _)| name);
        let there = search_program(program, &names, LARGEST_PROGRAM)?;
        let mut found = Self::default();
        for ((_, runtime), there) in NAMES.iter().zip(there) {
            *runtime(&mut found) |= there;
        }
        Ok(found)
    }

    /// @brief Tells whether there is one.
    ///
    /// @return Whether there is.
    #[must_use]
    pub const fn any(self) -> bool {
        self.address || self.memory || self.thread || self.hwaddress
    }
}

/// @brief How the memory of a target is limited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MemoryLimit {
    /// @brief It is not.
    #[default]
    None,
    /// @brief The kernel limits its address space to this many bytes.
    AddressSpace(u64),
    /// @brief Its sanitizer refuses a single allocation of more than this many
    /// MiB. Many small ones have no limit.
    Allocation(u32),
}

impl MemoryLimit {
    /// @brief Chooses the limit that a program can work with.
    ///
    /// @param bytes The most memory that it may use.
    ///
    /// @param runtimes What is known about its sanitizers.
    ///
    /// @return [`MemoryLimit::Allocation`] with one of these sanitizers, whose
    /// option is in MiB, so the limit is rounded up. [`MemoryLimit::AddressSpace`]
    /// without.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_exec::{MemoryLimit, Runtimes};
    ///
    /// let asan = Runtimes { address: true, ..Runtimes::default() };
    /// assert_eq!(MemoryLimit::new(1 << 31, asan), MemoryLimit::Allocation(2048));
    /// let none = Runtimes::default();
    /// assert_eq!(MemoryLimit::new(1 << 31, none), MemoryLimit::AddressSpace(1 << 31));
    /// ```
    #[must_use]
    pub fn new(bytes: u64, runtimes: Runtimes) -> Self {
        if !runtimes.any() {
            return Self::AddressSpace(bytes);
        }
        // Zero would mean no limit to the sanitizer, which reads a signed number.
        let largest = i32::MAX.unsigned_abs();
        let mebibytes = u32::try_from(bytes.div_ceil(1 << 20)).unwrap_or(largest);
        Self::Allocation(mebibytes.clamp(1, largest))
    }
}

/// @brief How much a target may use. By default nothing is limited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResourceLimits {
    /// @brief Most bytes of one file that it writes. It has to be more than what is
    /// kept of its standard error, which is a file too.
    ///
    /// A run that ends because of it is a [`Verdict::LimitReached`].
    pub file_size: Option<u64>,
    /// @brief Its memory. An allocation over the limit fails, and what the target
    /// does then is its own verdict.
    pub memory: MemoryLimit,
    /// @brief The sanitizers that it is said to have. They get their options in the
    /// environment.
    pub runtimes: Runtimes,
    /// @brief Whether a sanitizer ends the target with a report when an allocation
    /// cannot be made. By default `malloc` returns a null pointer. Without a
    /// sanitizer it changes nothing.
    pub oom_is_bug: bool,
}

impl ResourceLimits {
    /// @brief Gives what the kernel has to enforce.
    ///
    /// @return The limits of the process.
    pub(crate) const fn of_process(&self) -> Limits {
        Limits {
            file_size: self.file_size,
            address_space: match self.memory {
                MemoryLimit::AddressSpace(bytes) => Some(bytes),
                MemoryLimit::None | MemoryLimit::Allocation(_) => None,
            },
        }
    }

    /// @brief Gives what a sanitizer has to be told.
    ///
    /// @return What its allocator does.
    pub(crate) const fn allocator(&self) -> Allocator {
        Allocator {
            maximum_mb: match self.memory {
                MemoryLimit::Allocation(mebibytes) => Some(mebibytes),
                MemoryLimit::None | MemoryLimit::AddressSpace(_) => None,
            },
            may_return_null: !self.oom_is_bug,
        }
    }

    /// @brief Judges a signal that ended a process of the target.
    ///
    /// @param signal The signal.
    ///
    /// @return [`Verdict::LimitReached`] only if this run had the limit that the
    /// signal is about. Otherwise it is a crash like any other.
    pub(crate) const fn judge(&self, signal: Signal) -> Verdict {
        if self.file_size.is_some() && signal.number() == FILE_SIZE_SIGNAL {
            Verdict::LimitReached {
                resource: Resource::FileSize,
            }
        } else {
            Verdict::Crashed { signal }
        }
    }

    /// @brief Tells whether a target could not start because a sanitizer that
    /// nobody knew about found no room under the limit of the address space.
    ///
    /// @param diagnostics What the target wrote. It can be forged, so the answer is
    /// good for a message and for nothing else.
    ///
    /// @return The limit in bytes, or `None` if that is not what happened.
    #[must_use]
    pub fn hides_sanitizer(&self, diagnostics: &[u8]) -> Option<u64> {
        let MemoryLimit::AddressSpace(bytes) = self.memory else {
            return None;
        };
        let start = diagnostics.get(..4096).unwrap_or(diagnostics);
        NO_ROOM
            .iter()
            .any(|text| start.windows(text.len()).any(|part| part == *text))
            .then_some(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signal_is_a_limit_only_if_there_was_one() {
        let with = ResourceLimits {
            file_size: Some(1),
            ..ResourceLimits::default()
        };
        let without = ResourceLimits {
            memory: MemoryLimit::AddressSpace(1),
            ..ResourceLimits::default()
        };
        for number in 1..=64 {
            let signal = Signal::new(number).unwrap();
            assert_eq!(without.judge(signal), Verdict::Crashed { signal });
            let resource = Resource::FileSize;
            let expected = if number == 25 {
                Verdict::LimitReached { resource }
            } else {
                Verdict::Crashed { signal }
            };
            assert_eq!(with.judge(signal), expected);
        }
    }

    #[test]
    fn every_size_is_a_limit_for_a_sanitizer() {
        let asan = Runtimes {
            address: true,
            ..Runtimes::default()
        };
        for (bytes, mebibytes) in [
            (0, 1),
            (1, 1),
            (1 << 20, 1),
            ((1 << 20) + 1, 2),
            (u64::MAX, i32::MAX.unsigned_abs()),
        ] {
            let limit = MemoryLimit::new(bytes, asan);
            assert_eq!(limit, MemoryLimit::Allocation(mebibytes));
            let limits = ResourceLimits {
                memory: limit,
                ..ResourceLimits::default()
            };
            assert_eq!(limits.of_process(), Limits::default());
            assert_eq!(limits.allocator().maximum_mb, Some(mebibytes));
        }
    }

    #[test]
    fn a_sanitizer_without_room_is_recognised_only_under_the_limit() {
        let mut limits = ResourceLimits {
            memory: MemoryLimit::AddressSpace(7),
            ..ResourceLimits::default()
        };
        for text in NO_ROOM {
            let text = [b"==1==", text, b" 0x1"].concat();
            assert_eq!(limits.hides_sanitizer(&text), Some(7));
        }
        // What it writes when only an allocation fails.
        let failed = b"==1==WARNING: AddressSanitizer failed to allocate 0x1 bytes";
        assert_eq!(limits.hides_sanitizer(failed), None);
        limits.memory = MemoryLimit::None;
        assert_eq!(limits.hides_sanitizer(NO_ROOM[0]), None);
    }
}
