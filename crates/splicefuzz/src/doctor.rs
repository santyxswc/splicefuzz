/*
 * @file doctor.rs
 * @brief Says what this host offers, and what splicefuzz does about it today.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Says what this host offers, and what splicefuzz does about it today.

use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use serde::Serialize;
use splicefuzz_core::Escaped;
use splicefuzz_exec::{Landlock, Layer};
use splicefuzz_os::file::find_program;
use splicefuzz_os::probe::{self, CorePattern, MemoryControl};
use splicefuzz_os::sandbox::{self, Trial};

use crate::limits::{FILE_SIZE, MEMORY, size};
use crate::sandbox::denied;

mod clang;

/// @brief Longest value, in bytes, that is repeated from the host.
const SHOWN: usize = 300;

/// @brief The oldest kernel with every call that starting a target needs. The
/// last one that arrived was `close_range` with the flag that this uses.
const OLDEST_KERNEL: (u32, u32) = (5, 11);

/// @brief What this version does with the parts of the confinement that it lacks.
const NOT_USED: &str = "This version only reports it, and does not use it.";

/// @brief What a check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// @brief It is there, or nothing has to be done.
    Ok,
    /// @brief It works with a limitation, which the note explains.
    Warning,
    /// @brief The host does not have it or does not allow it.
    Missing,
    /// @brief It could not be found out.
    Unknown,
}

/// @brief One fact about the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    /// @brief Name of the fact. It is part of the interface.
    pub name: &'static str,
    /// @brief What was found.
    pub status: Status,
    /// @brief The fact itself, in printable ASCII.
    pub value: String,
    /// @brief What splicefuzz does about it in this version.
    pub note: String,
}

impl Check {
    /// @brief Describes a fact.
    ///
    /// @param name Its name.
    ///
    /// @param status What was found.
    ///
    /// @param value The fact. It can come from anywhere, so it is escaped.
    ///
    /// @param note What splicefuzz does about it.
    ///
    /// @return The check.
    fn new(
        name: &'static str,
        status: Status,
        value: impl AsRef<[u8]>,
        note: impl Into<String>,
    ) -> Self {
        Self {
            name,
            status,
            value: Escaped::truncated(value.as_ref(), SHOWN).to_string(),
            note: note.into(),
        }
    }

    /// @brief Describes a fact that could not be found out.
    ///
    /// @param name Its name.
    ///
    /// @param error The reason.
    ///
    /// @param note What splicefuzz does about the fact.
    ///
    /// @return The check.
    fn unknown(name: &'static str, error: &io::Error, note: impl Into<String>) -> Self {
        Self::new(name, Status::Unknown, error.to_string(), note)
    }
}

/// @brief What this host offers.
///
/// `Serialize` writes the object that `docs/cli.md` describes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    /// @brief Name and version of the serialized format.
    pub schema: &'static str,
    /// @brief The facts, always the same ones and in the same order.
    pub checks: Vec<Check>,
}

/// @brief Looks at what this host offers.
///
/// Nothing is changed. The compiler is executed to ask where its libraries are,
/// and it has to answer within a deadline. Each layer of the sandbox is used once, in a
/// process that exists only for that.
///
/// @param launcher The program that starts targets in a sandbox, as in
/// [`SandboxOptions::launcher`](crate::SandboxOptions::launcher). Without one, the
/// layers are [`Status::Unknown`].
///
/// @return The facts. One that cannot be found out is [`Status::Unknown`], and
/// the others are still there.
///
/// @example
///
/// ```
/// let report = splicefuzz::doctor(None);
/// let kernel = &report.checks[0];
/// assert_eq!(kernel.name, "kernel");
/// ```
#[must_use]
pub fn doctor(launcher: Option<&Path>) -> DoctorReport {
    let mut checks = vec![
        kernel(probe::kernel_release()),
        container(probe::container_sign()),
        cpus(std::thread::available_parallelism().map(usize::from)),
        cpu_governor(probe::cpu_governor()),
        pidfd(probe::has_pidfd()),
        child_subreaper(probe::has_child_subreaper()),
        core_pattern(probe::core_pattern(), probe::core_limit_is_zero()),
        file_size_limit(probe::hard_limits().file_size),
        memory_limit(probe::hard_limits().address_space),
    ];
    let trial = match launcher {
        Some(launcher) => sandbox::probe(launcher).map_err(|error| error.to_string()),
        None => Err("this program named no launcher".to_owned()),
    };
    checks.extend(layers(&trial));
    checks.push(engine(&trial));
    checks.push(memory_cgroup(probe::memory_control()));
    checks.extend(clang::checks());
    checks.push(symbolizer(find_program("llvm-symbolizer".as_ref())));
    DoctorReport {
        schema: "splicefuzz.doctor/1",
        checks,
    }
}

/// @brief Judges the release of the kernel.
///
/// @param release The release.
///
/// @return The check.
fn kernel(release: io::Result<String>) -> Check {
    let (major, minor) = OLDEST_KERNEL;
    let name = "kernel";
    let note = format!("Running a target needs Linux {major}.{minor} or newer.");
    let release = match release {
        Ok(release) => release,
        Err(error) => return Check::unknown(name, &error, note),
    };
    let mut numbers = release
        .split(|character: char| !character.is_ascii_digit())
        .map(str::parse::<u32>);
    let status = match (numbers.next(), numbers.next()) {
        (Some(Ok(major)), Some(Ok(minor))) if (major, minor) >= OLDEST_KERNEL => Status::Ok,
        (Some(Ok(_)), Some(Ok(_))) => Status::Missing,
        _ => Status::Unknown,
    };
    Check::new(name, status, release, note)
}

/// @brief Describes whether this looks like a container.
///
/// @param sign What was found.
///
/// @return The check.
fn container(sign: Option<&str>) -> Check {
    let value = sign.map_or_else(
        || "probably not: no known sign of one".to_owned(),
        |sign| format!("probably: {sign} exists"),
    );
    Check::new(
        "container",
        Status::Ok,
        value,
        "This is a guess. A container often denies namespaces that its host allows, and the \
         core pattern below is the one of the host.",
    )
}

/// @brief Describes the processors.
///
/// @param count How many this process may use.
///
/// @return The check.
fn cpus(count: io::Result<usize>) -> Check {
    let note = "This version runs one target at a time, and needs only one.";
    match count {
        Ok(count) => Check::new("cpus", Status::Ok, count.to_string(), note),
        Err(error) => Check::unknown("cpus", &error, note),
    }
}

/// @brief Judges how the frequency of the processor is chosen.
///
/// @param governor The governor.
///
/// @return The check.
fn cpu_governor(governor: io::Result<Option<String>>) -> Check {
    let name = "cpu_governor";
    let note = "It makes measurements of speed vary unless it is `performance`. It does not \
                change a verdict, and splicefuzz does not touch it.";
    match governor {
        Ok(Some(governor)) if governor == "performance" => {
            Check::new(name, Status::Ok, governor, note)
        }
        Ok(Some(governor)) => Check::new(name, Status::Warning, governor, note),
        Ok(None) => Check::new(name, Status::Unknown, "the host does not say", note),
        Err(error) => Check::unknown(name, &error, note),
    }
}

/// @brief Describes something that running a target cannot do without.
///
/// @param name Name of the check.
///
/// @param available Whether it is there.
///
/// @param note What it is used for.
///
/// @return The check.
fn needed(name: &'static str, available: bool, note: &str) -> Check {
    if available {
        Check::new(name, Status::Ok, "available", note)
    } else {
        let note = format!("{note} Without it, no target can be run.");
        Check::new(name, Status::Missing, "not available", note)
    }
}

/// @brief Judges whether a process can be watched through a descriptor.
///
/// @param available Whether it can.
///
/// @return The check.
fn pidfd(available: bool) -> Check {
    needed(
        "pidfd",
        available,
        "It is used to wait for the target with a deadline.",
    )
}

/// @brief Judges whether this process can adopt orphans.
///
/// @param available Whether it can.
///
/// @return The check.
fn child_subreaper(available: bool) -> Check {
    needed(
        "child_subreaper",
        available,
        "It is used to find and kill the processes that a target leaves behind.",
    )
}

/// @brief Judges what happens with core dumps.
///
/// @param pattern What the kernel does with them.
///
/// @param limit_is_zero Whether the hard limit of this process is zero.
///
/// @return The check.
fn core_pattern(pattern: io::Result<CorePattern>, limit_is_zero: bool) -> Check {
    let name = "core_pattern";
    let default = "By default `repro` leaves the limits of the user, so a crash may leave a dump.";
    match pattern {
        Ok(CorePattern::Pipe(command)) => {
            let value = [b"|", command.as_bytes()].concat();
            if limit_is_zero {
                let note = "The kernel starts this program for each crash, even with a limit of \
                            0. Only a limit of 1 byte stops it, and the hard limit of this \
                            process is 0 and cannot be raised: splicefuzz cannot suppress the \
                            dumps here. Start it with a hard limit that is not 0, which \
                            `ulimit -Hc` shows.";
                Check::new(name, Status::Warning, value, note)
            } else {
                let note = format!(
                    "The kernel starts this program for each crash. {default} With `--no-core` \
                     splicefuzz limits the dump to 1 byte, which the kernel treats as an order \
                     not to start the program. A limit of 0 would not stop it."
                );
                Check::new(name, Status::Ok, value, note)
            }
        }
        Ok(CorePattern::File(form)) => Check::new(
            name,
            Status::Ok,
            form.as_bytes(),
            format!("The kernel writes a file. {default} `--no-core` suppresses it."),
        ),
        Ok(CorePattern::Empty) => Check::new(
            name,
            Status::Ok,
            "empty",
            format!("The kernel writes no dump, or a file named core. {default}"),
        ),
        Err(error) => Check::unknown(name, &error, default),
    }
}

/// @brief Describes a limit of a target, which the hard one of this process can lower.
///
/// @param name Name of the check.
///
/// @param default The limit that the commands have by default.
///
/// @param hard The hard limit of this process.
///
/// @param note What the limit does.
///
/// @return The check.
fn limit(name: &'static str, default: u64, hard: Option<u64>, note: &str) -> Check {
    match hard {
        Some(hard) if hard < default => Check::new(
            name,
            Status::Warning,
            size(hard),
            format!(
                "{note} The default is {}, and the hard limit of this process is lower.",
                size(default)
            ),
        ),
        _ => Check::new(name, Status::Ok, size(default), note),
    }
}

/// @brief Describes the limit on the size of a file.
///
/// @param hard The hard limit of this process.
///
/// @return The check.
fn file_size_limit(hard: Option<u64>) -> Check {
    limit(
        "file_size_limit",
        FILE_SIZE,
        hard,
        "A target that writes a larger file is ended, and it is no finding. `--file-size-limit` \
         changes it.",
    )
}

/// @brief Describes the limit on memory.
///
/// @param hard The hard limit of this process.
///
/// @return The check.
fn memory_limit(hard: Option<u64>) -> Check {
    limit(
        "memory_limit",
        MEMORY,
        hard,
        "It is the address space of a target. One with AddressSanitizer, or another sanitizer \
         that needs much, has this limit for each allocation and none for all of them together. \
         `--memory-limit` changes it.",
    )
}

/// @brief Describes the layers of the sandbox, each of which was really used.
///
/// @param trial What became of them, or why nothing did.
///
/// @return One check for each layer.
fn layers(trial: &Result<Trial, String>) -> [Check; Layer::ALL.len()] {
    Layer::ALL.map(|layer| {
        let (name, purpose) = match layer {
            Layer::User => (
                "namespace_user",
                "A target has no capability in it, and every other layer but `landlock` needs it.",
            ),
            Layer::Pid => (
                "namespace_user_pid",
                "A target reaches only its own processes, and all of them end with it.",
            ),
            Layer::Network => ("namespace_user_net", "A target has no network."),
            Layer::Mount => (
                "namespace_user_mount",
                "The home of the user is hidden from a target, and it gets temporary directories \
                 of its own.",
            ),
            Layer::Proc => (
                "namespace_proc",
                "A target sees only its own processes in /proc.",
            ),
            Layer::Processes => (
                "process_limit",
                "A target has a limit on the number of its processes, which counts no other.",
            ),
            Layer::Ipc => (
                "namespace_user_ipc",
                "A target does not find the System V objects and message queues of the host.",
            ),
            Layer::Landlock => (
                "landlock",
                "A target writes only in its temporary directories and in what \
                 `--sandbox-write` names, and where nothing can be mounted it hides files too.",
            ),
        };
        let note = format!("{purpose} It is used if it is there, unless `--sandbox off` is given.");
        match trial {
            Err(reason) => Check::new(name, Status::Unknown, reason, note),
            Ok(trial) => match trial.trouble(layer) {
                None => {
                    let landlock = Landlock::of_this_kernel();
                    let value = match landlock.filter(|_| layer == Layer::Landlock) {
                        Some(landlock) => format!(
                            "works, ABI {}: denies {}",
                            landlock.version(),
                            denied(landlock)
                        ),
                        None => "works".to_owned(),
                    };
                    Check::new(name, Status::Ok, value, note)
                }
                Some(trouble) => {
                    let value = format!("cannot {}: {}", trouble.step, trouble.error());
                    Check::new(name, Status::Missing, value, note)
                }
            },
        }
    })
}

/// @brief Describes whether the fuzzer could confine itself. It needs what the layer of
/// Landlock needs, and that one was used in a process of its own: this one stays as it is.
///
/// @param trial What became of the layers, or why nothing did.
///
/// @return The check.
fn engine(trial: &Result<Trial, String>) -> Check {
    let name = "engine_confinement";
    let note = "The fuzzer writes only in its output, reads only its inputs and its output, and \
                executes nothing, while another process starts the target. `showmap` does \
                without it, and so does every command with `--sandbox off`.";
    match trial {
        Err(reason) => Check::new(name, Status::Unknown, reason, note),
        Ok(trial) => match trial.trouble(Layer::Landlock) {
            None => Check::new(name, Status::Ok, "possible", note),
            Some(trouble) => {
                let value = format!("not possible: {}", trouble.error());
                Check::new(name, Status::Missing, value, note)
            }
        },
    }
}

/// @brief Describes whether memory can be limited with a control group.
///
/// @param control What is offered.
///
/// @return The check.
fn memory_cgroup(control: io::Result<MemoryControl>) -> Check {
    let name = "memory_cgroup";
    let note = format!("It would limit the memory of a target. {NOT_USED}");
    let (status, value) = match control {
        Ok(MemoryControl::Delegated) => (Status::Ok, "delegated to this process"),
        Ok(MemoryControl::NotDelegated) => (Status::Missing, "not delegated to this process"),
        Ok(MemoryControl::NoCgroup2) => (Status::Missing, "no control groups of version 2"),
        Err(error) => return Check::unknown(name, &error, note),
    };
    Check::new(name, status, value, note)
}

/// @brief Describes whether reports can have names.
///
/// @param path The program.
///
/// @return The check.
fn symbolizer(path: Option<PathBuf>) -> Check {
    let name = "llvm_symbolizer";
    match path {
        Some(path) => Check::new(
            name,
            Status::Ok,
            path.as_os_str().as_bytes(),
            "`repro` gives it to the sanitizer and `showmap` asks it, so that both have functions and lines.",
        ),
        None => Check::new(
            name,
            Status::Missing,
            "not in PATH",
            "`repro` works, and its reports have addresses instead of functions and lines. \
             Names with a version, such as llvm-symbolizer-20, are not looked for.",
        ),
    }
}

#[cfg(test)]
mod tests;
