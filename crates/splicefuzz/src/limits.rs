/*
 * @file limits.rs
 * @brief How much a target may use, as the options say it and as it is enforced.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief How much a target may use, as the options say it and as it is enforced.

use std::fmt::Write as _;
use std::path::Path;

use serde::Serialize;
use splicefuzz_exec::{MemoryLimit, ResourceLimits, Runtimes};
use splicefuzz_os::probe;
use splicefuzz_os::spawn::Limits;

/// @brief Most bytes of one file that a target writes, by default: 1 GiB.
pub const FILE_SIZE: u64 = 1 << 30;

/// @brief Most memory of a target, by default: 2 GiB.
pub const MEMORY: u64 = 2 << 30;

/// @brief How much a target may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitOptions {
    /// @brief Most bytes of one file that it writes. [`FILE_SIZE`] by default, and
    /// `None` for no limit. It has to be more than what is kept of its standard
    /// error. A run that ends because of it is a
    /// [`Verdict::LimitReached`](crate::Verdict::LimitReached), which is no finding.
    pub file_size: Option<u64>,
    /// @brief Its memory in bytes. [`MEMORY`] by default, and `None` for no limit.
    ///
    /// It is the size of the address space. A target with AddressSanitizer,
    /// MemorySanitizer, ThreadSanitizer or HWAddressSanitizer cannot start with such a
    /// limit, so for it this is the size of the largest single allocation, in whole
    /// MiB. **Many small ones have no limit then.**
    pub memory: Option<u64>,
    /// @brief Whether an allocation that a sanitizer refuses ends the target with a
    /// report. By default `malloc` returns a null pointer, as without a sanitizer.
    pub oom_is_bug: bool,
}

impl Default for LimitOptions {
    /// @brief Gives [`FILE_SIZE`], [`MEMORY`] and a null pointer.
    ///
    /// @return The options.
    fn default() -> Self {
        Self {
            file_size: Some(FILE_SIZE),
            memory: Some(MEMORY),
            oom_is_bug: false,
        }
    }
}

impl From<&ResourceLimits> for LimitOptions {
    /// @brief Gives the options that lead to some limits.
    ///
    /// @param limits The limits.
    ///
    /// @return The options.
    fn from(limits: &ResourceLimits) -> Self {
        Self {
            file_size: limits.file_size,
            memory: match limits.memory {
                MemoryLimit::None => None,
                MemoryLimit::AddressSpace(bytes) => Some(bytes),
                MemoryLimit::Allocation(mebibytes) => Some(u64::from(mebibytes) << 20),
            },
            oom_is_bug: limits.oom_is_bug,
        }
    }
}

impl LimitOptions {
    /// @brief Decides what is enforced for a program.
    ///
    /// @param program The program, whose file is read to find its sanitizers. If it
    /// cannot be read, it counts as one without.
    ///
    /// @return The limits. None is above the hard one of this process, which nobody
    /// here could raise.
    pub(crate) fn resolve(&self, program: &Path) -> ResourceLimits {
        let runtimes = Runtimes::find(program).unwrap_or_default();
        self.enforced(runtimes, probe::hard_limits())
    }

    /// @brief Decides what is enforced.
    ///
    /// @param runtimes The sanitizers of the program.
    ///
    /// @param hard The hard limits of this process.
    ///
    /// @return The limits.
    fn enforced(&self, runtimes: Runtimes, hard: Limits) -> ResourceLimits {
        let lower = |wanted: u64, hard: Option<u64>| hard.map_or(wanted, |hard| wanted.min(hard));
        let memory = self.memory.map(|bytes| MemoryLimit::new(bytes, runtimes));
        ResourceLimits {
            file_size: self.file_size.map(|bytes| lower(bytes, hard.file_size)),
            memory: match memory.unwrap_or_default() {
                MemoryLimit::AddressSpace(bytes) => {
                    MemoryLimit::AddressSpace(lower(bytes, hard.address_space))
                }
                other => other,
            },
            runtimes,
            oom_is_bug: self.oom_is_bug,
        }
    }

    /// @brief Writes the options of the command line that ask for this.
    ///
    /// @return Each one after a space. The ones that have their default are left out.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz::LimitOptions;
    ///
    /// let mut limits = LimitOptions::default();
    /// assert_eq!(limits.arguments(), "");
    /// limits.memory = None;
    /// assert_eq!(limits.arguments(), " --memory-limit none");
    /// ```
    #[must_use]
    pub fn arguments(&self) -> String {
        let default = Self::default();
        let mut text = String::new();
        for (name, value, default) in [
            ("file-size-limit", self.file_size, default.file_size),
            ("memory-limit", self.memory, default.memory),
        ] {
            if value != default {
                let value = value.map_or_else(|| "none".to_owned(), size);
                // Writing to a `String` does not fail.
                let _ = write!(text, " --{name} {value}");
            }
        }
        if self.oom_is_bug {
            text.push_str(" --oom-is-bug");
        }
        text
    }
}

/// @brief Writes a size as the options take it.
///
/// @param bytes The size.
///
/// @return A whole number of the largest unit, such as `2GiB`, or of bytes.
#[must_use]
pub fn size(bytes: u64) -> String {
    [("GiB", 30_u32), ("MiB", 20), ("KiB", 10)]
        .into_iter()
        .find(|(_, shift)| bytes > 0 && bytes.trailing_zeros() >= *shift)
        .map_or_else(
            || bytes.to_string(),
            |(unit, shift)| format!("{}{unit}", bytes >> shift),
        )
}

/// @brief The limits of a run, in the JSON of a report.
#[derive(Debug, Serialize)]
pub(crate) struct InPlace {
    /// @brief Most bytes of a file.
    file_size: Option<u64>,
    /// @brief The limit on memory.
    memory: Option<Memory>,
    /// @brief Whether an allocation that is refused is an error.
    oom_is_bug: bool,
}

/// @brief The limit on memory, in the JSON of a report.
#[derive(Debug, Serialize)]
struct Memory {
    /// @brief What is limited: `address_space` or `single_allocation`.
    kind: &'static str,
    /// @brief How many bytes it may have.
    bytes: u64,
}

impl From<&ResourceLimits> for InPlace {
    /// @brief Describes the limits.
    ///
    /// @param limits The limits.
    ///
    /// @return Their serialized form.
    fn from(limits: &ResourceLimits) -> Self {
        let options = LimitOptions::from(limits);
        Self {
            file_size: options.file_size,
            memory: options.memory.map(|bytes| Memory {
                kind: memory_kind(limits.memory),
                bytes,
            }),
            oom_is_bug: options.oom_is_bug,
        }
    }
}

/// @brief Names what a limit on memory is about.
///
/// @param limit The limit.
///
/// @return The name in the JSON of a report.
pub(crate) const fn memory_kind(limit: MemoryLimit) -> &'static str {
    match limit {
        MemoryLimit::None => "none",
        MemoryLimit::AddressSpace(_) => "address_space",
        MemoryLimit::Allocation(_) => "single_allocation",
    }
}

/// @brief Says that an option does nothing for a target.
///
/// @param limits The limits.
///
/// @return The sentence, if there is something to say.
pub(crate) fn about(limits: &ResourceLimits) -> Option<String> {
    (limits.oom_is_bug && !limits.runtimes.any()).then(|| {
        "--oom-is-bug changes nothing: the file of the target shows no sanitizer that could \
         report an allocation, and `malloc` gives a null pointer"
            .to_owned()
    })
}

/// @brief Says that a sanitizer found no room.
///
/// @param limit The limit on memory in bytes.
///
/// @return The sentence.
pub(crate) fn no_room(limit: u64) -> String {
    format!(
        "a sanitizer in the target could not start with a limit of {} on memory, and the file of \
         the target does not show it: use `--memory-limit none`",
        size(limit)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// @brief AddressSanitizer alone.
    const ASAN: Runtimes = Runtimes {
        address: true,
        memory: false,
        thread: false,
        hwaddress: false,
    };

    #[test]
    fn a_hard_limit_that_is_lower_is_the_one_in_place() {
        let options = LimitOptions::default();
        let none = Runtimes::default();
        let free = options.enforced(none, Limits::default());
        assert_eq!(free.file_size, Some(FILE_SIZE));
        assert_eq!(free.memory, MemoryLimit::AddressSpace(MEMORY));
        let hard = Limits {
            file_size: Some(7),
            address_space: Some(8),
        };
        let lower = options.enforced(none, hard);
        assert_eq!(lower.file_size, Some(7));
        assert_eq!(lower.memory, MemoryLimit::AddressSpace(8));
        // The sanitizer does not ask the kernel.
        let asan = options.enforced(ASAN, hard);
        assert_eq!(asan.memory, MemoryLimit::Allocation(2048));
        let high = Limits {
            file_size: Some(u64::MAX),
            address_space: Some(u64::MAX),
        };
        assert_eq!(options.enforced(none, high), free);
    }

    #[test]
    fn without_a_limit_nothing_is_enforced() {
        let options = LimitOptions {
            file_size: None,
            memory: None,
            oom_is_bug: true,
        };
        let hard = Limits {
            file_size: Some(7),
            address_space: Some(8),
        };
        let limits = options.enforced(ASAN, hard);
        assert_eq!((limits.file_size, limits.memory), (None, MemoryLimit::None));
        assert_eq!(LimitOptions::from(&limits), options);
        assert_eq!(
            options.arguments(),
            " --file-size-limit none --memory-limit none --oom-is-bug"
        );
        let json = serde_json::to_value(InPlace::from(&limits)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"file_size": null, "memory": null, "oom_is_bug": true})
        );
    }

    #[test]
    fn the_kind_of_the_limit_on_memory_is_said() {
        for (runtimes, kind) in [
            (Runtimes::default(), "address_space"),
            (ASAN, "single_allocation"),
        ] {
            let limits = LimitOptions::default().enforced(runtimes, Limits::default());
            assert_eq!(LimitOptions::from(&limits), LimitOptions::default());
            let json = serde_json::to_value(InPlace::from(&limits)).unwrap();
            assert_eq!(
                json,
                serde_json::json!({
                    "file_size": FILE_SIZE,
                    "memory": {"kind": kind, "bytes": MEMORY},
                    "oom_is_bug": false,
                })
            );
        }
        assert_eq!(memory_kind(MemoryLimit::None), "none");
    }

    #[test]
    fn an_option_that_does_nothing_is_told() {
        let strict = LimitOptions {
            oom_is_bug: true,
            ..LimitOptions::default()
        };
        let about = |options: LimitOptions, runtimes| {
            super::about(&options.enforced(runtimes, Limits::default()))
        };
        assert!(
            about(strict, Runtimes::default())
                .unwrap()
                .contains("--oom-is-bug")
        );
        assert_eq!(about(strict, ASAN), None);
        assert_eq!(about(LimitOptions::default(), Runtimes::default()), None);
        assert!(no_room(MEMORY).contains("limit of 2GiB"));
    }

    #[test]
    fn a_size_has_the_largest_unit_that_is_exact() {
        for (bytes, text) in [
            (0, "0"),
            (1, "1"),
            (1023, "1023"),
            (1 << 10, "1KiB"),
            (3 << 19, "1536KiB"),
            (5 << 20, "5MiB"),
            (2 << 30, "2GiB"),
            (u64::MAX, "18446744073709551615"),
        ] {
            assert_eq!(size(bytes), text);
        }
    }
}
