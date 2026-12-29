/*
 * @file lib.rs
 * @brief The engine of the fuzzer, and the ports it works through.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The engine of the fuzzer, and the ports it works through.
//!
//! The engine decides what to run and what a result means. It knows no
//! processes and never looks at a clock: what it needs from the outside, it
//! asks for through a trait that an outer crate implements (ADR 0007).
//!
//! The use cases:
//!
//! * [`repro()`]: runs a target once and reads its sanitizer report.
//! * [`campaign()`]: fuzzes a target in a way that can be repeated. It keeps the
//!   inputs that reach something new, if the executor says what they reach.
//! * [`resumable()`] and [`resume()`]: the same, with a [`Memento`] of the campaign now and
//!   then, from which another process goes on.
//! * [`showmap()`]: runs a target once and lists what the input reached.
//! * [`comparisons()`]: runs a target once and lists what it compared.
//! * [`cmin()`]: finds a few inputs that together reach what all of them do.
//! * [`Triage`]: runs saved findings again, one by one, and puts them in groups.
//! * [`tmin()`]: makes an input smaller while an [`Oracle`] says that it still shows
//!   what matters.
//!
//! The ports:
//!
//! * [`Executor`]: runs a target.
//! * [`Corpus`]: has the inputs that others are made from.
//! * [`Feedback`]: says whether an execution reached something new.
//!   [`CoverageFeedback`] is one.
//! * [`Scheduler`]: chooses which one is mutated next, and how often. [`Cycles`]
//!   and [`Uniform`] are the two that there are, and [`Configured`] is the one that
//!   a configuration names.
//! * [`Stage`]: makes the inputs of an entry that was chosen. [`Random`] is the one
//!   of a mutator.
//! * [`Mutator`]: changes an input.
//! * [`FindingSink`]: saves what was found. A [`CheckpointSink`] saves a [`Memento`] too.
//! * [`Resumable`]: what a port needs for that.
//! * [`EventSink`]: is told what happens.
//! * [`Symbolizer`]: gives names to addresses.
//! * [`Clock`] and [`StopSignal`]: the time, and the request to stop.

#![no_std]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::as_conversions
)]

extern crate alloc;

mod blocks;
mod campaign;
mod cmin;
mod compared;
mod control;
mod corpus;
mod event;
mod executor;
mod feedback;
mod finding;
mod memento;
mod mutator;
mod policy;
mod repro;
mod scheduler;
mod showmap;
mod stage;
mod tmin;
mod triage;

pub use campaign::{
    BlockSizes, Budget, CampaignConfig, CampaignError, Checkpoints, Cost, Coverage, Deadline,
    DeadlineRule, Mutations, Parts, Ports, PortsError, ProgressInterval, QueueWork,
    Reproducibility, RestoreError, Restored, Schedule, StopReason, Summary, TakenBack, Trimmed,
    campaign, resumable, resume,
};
pub use cmin::{CminConfig, Fate, Reduced, cmin};
pub use compared::{Compared, ShownComparisons, comparisons};
pub use control::{Clock, StopSignal};
pub use corpus::Corpus;
pub use event::{Calibration, CalibrationOutcome, Event, EventSink, Origin, Trimming};
pub use executor::{ComparisonLog, Doubts, Evidence, Execution, Executor, Standing};
pub use feedback::{CoverageFeedback, Ending, Feedback, PositionCounts};
pub use finding::{CheckpointSink, Finding, FindingKind, FindingSink};
pub use memento::{Expected, Memento, MementoError, Reader, Resumable, Subject, Writer};
pub use mutator::Mutator;
pub use policy::FindingCounts;
pub use repro::{Reproduction, repro};
pub use scheduler::{
    Candidate, Choice, Configured, CycleState, Cycles, Favored, PathCounts, Power, Scheduler,
    Uniform,
};
pub use showmap::{Place, Reached, Shown, Symbolizer, showmap};
pub use splicefuzz_triage::ReportOutcome;
pub use stage::{Material, Random, Stage, Turn, Unreadable};
pub use tmin::{
    KeptPositions, Minimized, Oracle, Run, SameEdges, SameSignature, TminConfig, TminEnd,
    TminError, tmin,
};
pub use triage::{Case, Known, Triage, Triaged};

/// @brief Compiles the example of the README with the other examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
