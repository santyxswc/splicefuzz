/*
 * @file lib.rs
 * @brief The use cases of splicefuzz, one function for each.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The use cases of splicefuzz, one function for each.
//!
//! This is what the command line calls, and what another program would. It reads
//! the files, finds the programs and starts the processes, and leaves the
//! decisions to the crates below.
//!
//! * [`cc()`]: compiles a target with the instrumentation that reports its
//!   coverage.
//! * [`fuzz()`]: runs a target on random changes of the seeds, keeps the inputs
//!   that reach new code, and saves the ones that make it crash or hang.
//! * [`lineage()`]: rebuilds one of those inputs from its seed.
//! * [`repro()`]: runs a target once on an input, says how it ended and reads
//!   the report of AddressSanitizer.
//! * [`showmap()`]: runs a target once on an input, and lists the edges of the
//!   program that it reached.
//! * [`comparisons()`]: runs a target once on an input, and lists what it compared.
//! * [`cmin()`]: finds a few files of a corpus that together reach what all of them
//!   do.
//! * [`triage()`]: runs the findings of a campaign again, puts them in groups by their
//!   signatures, and writes a report.
//! * [`tmin()`]: makes an input smaller while it shows the same.
//! * [`doctor()`]: says what this host offers.
//!
//! The pieces of a mutator that no use case has yet are here too, for the program
//! that wants them: [`load_dictionary`], [`Havoc::with_dictionary`], [`splice()`] and
//! [`walk`]. [`fuzz()`] uses none of them.
//!
//! ```
//! use splicefuzz::walk::{Stage, WalkConfig};
//! use splicefuzz::{DictionaryLimits, parse_dictionary};
//!
//! # fn main() -> Result<(), splicefuzz::DictionaryError> {
//! let text = b"magic=\"BOOM\"\nhuge@2=\"no\"\n";
//! let dictionary = parse_dictionary(text, 0, &DictionaryLimits::default())?;
//! assert_eq!((dictionary.tokens().len(), dictionary.above_level()), (1, 1));
//! // It fits at five places of eight bytes.
//! let count = Stage::OverwriteTokens.count(8, &dictionary, WalkConfig::default());
//! assert_eq!(count, 5);
//! # Ok(())
//! # }
//! ```
//!
//! The target is hostile (ADR 0009). It runs in a sandbox if the options name a
//! launcher, with the layers that the system allows ([`sandbox`]), and can still read every
//! file that this process can read and that is not hidden. Run what you do not trust in
//! a disposable machine.
//!
//! The results can be serialized. In that form everything that the target or
//! another program chose is printable ASCII. In the fields of the types it is
//! as it came, inside types that escape it when they are displayed, except where
//! the documentation of a field warns.
//!
//! @warning All of them except [`lineage()`] and [`cc()`] make this process the one that adopts the orphans of
//! its descendants, and kill the children that splicefuzz did not start. Do not
//! start others from the same process, and [`cc()`] starts a compiler. See [`ForkExec`](splicefuzz_exec::ForkExec).

// The code that ships must not panic. The tests of the modules are compiled
// apart, and a panic is how they fail.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::as_conversions
    )
)]

pub mod cc;
pub mod cmin;
pub mod doctor;
mod error;
pub mod fuzz;
pub mod limits;
pub mod lineage;
pub mod repro;
pub mod sandbox;
pub mod showmap;
mod target;
pub mod tmin;
pub mod triaging;
mod watched;

pub use cc::{CcOptions, Language, cc};
pub use cmin::{CminOptions, CminReport, cmin};
pub use doctor::{DoctorReport, doctor};
pub use error::{Error, ErrorClass};
pub use fuzz::{
    CHECKPOINT_EVERY, ComparisonReport, ExecutorKind, FuzzOptions, FuzzReport, ITERATIONS,
    ResumeError, Resumption, Setting, StopOnSignal, Watcher, fuzz, resume,
};
pub use limits::LimitOptions;
pub use lineage::{LineageReport, lineage, save_new};
pub use repro::{ReproOptions, ReproReport, repro};
pub use sandbox::{EngineReport, LayerState, SandboxMode, SandboxOptions, SandboxReport};
pub use showmap::{ComparisonsReport, ShowmapOptions, ShowmapReport, comparisons, showmap};

pub use tmin::{Keep, Kept, TminOptions, TminReport, tmin};
pub use triaging::{TriageOptions, TriagedCampaign, triage};

pub use splicefuzz_core::comparison;
pub use splicefuzz_core::coverage::Buckets;
pub use splicefuzz_core::dictionary::{
    Dictionary, DictionaryError, DictionaryLimits, EntryError, parse as parse_dictionary,
};
pub use splicefuzz_core::{Escaped, Resource, Signal, Verdict};
pub use splicefuzz_engine::{
    BlockSizes, Budget, CampaignConfig, Compared, ComparisonLog, Cost, Coverage, Event, EventSink,
    FindingCounts, FindingKind, MementoError, Mutations, QueueWork, ReportOutcome, Reproducibility,
    Reproduction, Schedule, StopReason, StopSignal, Summary, TakenBack, TminEnd, Trimmed,
};
pub use splicefuzz_exec::{
    CoreDumps, CoverageMode, Denial, ExecError, GreetingError, Hiding, Landlock, Layer,
    MemoryLimit, ResourceLimits, Runtimes, SessionError, TargetGuards,
};
pub use splicefuzz_mutators::{Havoc, HavocConfig, splice, walk};
pub use splicefuzz_os::file::ReadError;
pub use splicefuzz_os::probe::signal_name;
pub use splicefuzz_store::{
    CorpusError, DictionaryLoadError, FileName, ReportError, SavedInput, SkipReason, Skipped, Step,
    StoreError, load_dictionary,
};
pub use splicefuzz_triage as triage;

/// @brief Compiles the examples of the README with the other examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
