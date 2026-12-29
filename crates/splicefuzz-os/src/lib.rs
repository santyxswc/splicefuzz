/*
 * @file lib.rs
 * @brief What the fuzzer asks of Linux: sealed files, processes and host facts.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief What the fuzzer asks of Linux: sealed files, processes and host facts.
//!
//! This is the only crate of the workspace where unsafe code is allowed. Its
//! interface is safe, and `docs/unsafe.md` lists every unsafe piece with the
//! reason why it is correct.
//!
//! * [`memfd`]: the input that the target can read and not change, the one that
//!   is written again for each execution, and the file of limited size that
//!   receives its standard error.
//! * [`spawn`]: starting a target, waiting for it with a deadline, and ending
//!   everything that it left behind.
//! * [`sandbox`]: the namespaces of a target, what it sees in them, and the launcher
//!   that starts it there.
//! * [`auxiliary`]: the process that starts the targets when the fuzzer has confined
//!   itself.
//! * [`reserved`]: an output that exists before there is anything to write in it.
//! * [`shared`]: memory that the target writes and the fuzzer copies out of, and
//!   memory that only the fuzzer writes.
//! * [`channel`]: messages of a fixed size to a target and back, with a
//!   deadline.
//! * [`tool`]: running a program that the user trusts, such as a compiler.
//! * [`probe`]: what the kernel and the host offer.
//! * [`file`](mod@file): reading a file that can be a trap, and finding a program.
//! * [`directory`]: an open directory that no later change of a path can
//!   redirect, and files that appear in it complete or not at all.
//! * [`signal`]: the request of the user to stop, as a flag.
//! * [`random`]: a number that nobody can guess, to start a campaign from.
//!
//! The target is hostile (ADR 0009). Everything that comes back from it is
//! data without trust: its exit status, the bytes of the capture, what is in the
//! shared memory, and every message.
//!
//! On any other operating system the crate is empty (ADR 0010).

#![cfg(target_os = "linux")]

pub mod auxiliary;
pub mod channel;
pub mod directory;
pub mod file;
pub mod memfd;
pub mod probe;
pub mod random;
pub mod reserved;
pub mod sandbox;
pub mod shared;
pub mod signal;
pub mod spawn;
pub mod tool;

/// @brief Compiles the example of the README with the other examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
