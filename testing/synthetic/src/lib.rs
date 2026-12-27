/*
 * @file lib.rs
 * @brief A target that is not a process, and ports in memory.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief A target that is not a process, and ports in memory.
//!
//! With them a campaign runs in a test without processes, files or a clock, and
//! gives the same result every time. The tests of
//! [`campaign`](splicefuzz_engine::campaign()) are in this package and not in
//! `splicefuzz-engine`: a pure crate depends only on pure crates, in its tests
//! too, and these need a mutator, which depends on the engine.
//!
//! * [`SyntheticTarget`]: an executor whose verdicts come from a table, and
//!   which can have coverage.
//! * [`MemoryCorpus`], [`MemoryFindings`] and [`Recorder`]: keep what they are
//!   given.
//! * [`ManualClock`] and [`StopFlag`]: handles that the test keeps a copy of.
//! * [`ports`], [`scheduled`] and [`with_stages`]: put them together.
//!
//! @example
//!
//! ```
//! use splicefuzz_engine::{Budget, CampaignConfig, campaign};
//! use splicefuzz_mutators::{Havoc, HavocConfig};
//! use splicefuzz_synthetic::{SyntheticTarget, ports};
//!
//! let target = SyntheticTarget::new().crashes(11, |input| input.len() > 40);
//! let mutator = Havoc::new(HavocConfig { max_len: 64, ..HavocConfig::default() });
//! let mut ports = ports(target, ["a seed", "another"], mutator);
//! let summary = campaign(&mut ports, &CampaignConfig::new(1, Budget::Executions(2000)))?;
//! assert_eq!(summary.executions, 2000);
//! assert!(ports.findings.saved[0].input.len() > 40);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod memory;
mod target;

use std::fmt;

use splicefuzz_engine::{
    CampaignConfig, Configured, CoverageFeedback, Executor, Mutator, Ports, Random, Uniform,
};

pub use memory::{
    ManualClock, MemoryCorpus, MemoryFindings, Recorder, SavedFinding, StopFlag, without_times,
};
pub use target::SyntheticTarget;

/// @brief The ports of a campaign in memory, with the feedback and the schedulers
/// that ship, and any stages.
pub type StagedPorts<X, G> = Ports<
    X,
    MemoryCorpus,
    MemoryFindings,
    CoverageFeedback,
    Configured,
    G,
    Recorder,
    ManualClock,
    StopFlag,
>;

/// @brief The same with one random stage.
pub type MemoryPorts<X, M> = StagedPorts<X, Random<M>>;

/// @brief Puts the ports of a campaign together.
///
/// @param executor The target. The feedback has as many positions as it reports.
///
/// @param seeds The entries of the corpus.
///
/// @param mutator The mutator.
///
/// @return The ports. The scheduler is the uniform one, whatever the configuration
/// says: [`scheduled`] changes it. The clock is at zero and no stop is requested.
pub fn ports<X: Executor, M: Mutator>(
    executor: X,
    seeds: impl IntoIterator<Item = impl Into<Vec<u8>>>,
    mutator: M,
) -> MemoryPorts<X, M> {
    Ports {
        feedback: CoverageFeedback::new(executor.map_len()),
        executor,
        corpus: MemoryCorpus::new(seeds),
        findings: MemoryFindings::default(),
        scheduler: Configured::Uniform(Uniform),
        stages: Random::new(mutator),
        events: Recorder::default(),
        clock: ManualClock::default(),
        stop: StopFlag::default(),
    }
}

/// @brief Gives the ports the scheduler that a configuration names.
///
/// @param ports The ports.
///
/// @param config The configuration.
///
/// @return The same ports with the other scheduler.
#[must_use]
pub fn scheduled<X, G>(ports: StagedPorts<X, G>, config: &CampaignConfig) -> StagedPorts<X, G> {
    Ports {
        scheduler: Configured::new(config),
        ..ports
    }
}

/// @brief Gives the ports other stages.
///
/// @param ports The ports.
///
/// @param stages The stages.
///
/// @return The same ports with them.
pub fn with_stages<X, G, H>(ports: StagedPorts<X, G>, stages: H) -> StagedPorts<X, H> {
    // The syntax for a changed field does not change a type.
    Ports {
        executor: ports.executor,
        corpus: ports.corpus,
        findings: ports.findings,
        feedback: ports.feedback,
        scheduler: ports.scheduler,
        stages,
        events: ports.events,
        clock: ports.clock,
        stop: ports.stop,
    }
}

/// @brief A failure that a test asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Injected {
    /// @brief The number of the call that failed, from 1.
    pub call: u64,
}

impl fmt::Display for Injected {
    /// @brief Writes which call it was.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "call {} was told to fail", self.call)
    }
}

impl std::error::Error for Injected {}

/// @brief Counts the calls of a port and makes one of them fail.
#[derive(Debug, Clone, Default)]
struct Calls {
    /// @brief How many there were.
    count: u64,
    /// @brief The one that fails.
    failing: Option<u64>,
}

impl Calls {
    /// @brief Counts a call.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(Injected)` It is the one that has to fail.
    fn next(&mut self) -> Result<(), Injected> {
        self.count += 1;
        if self.failing == Some(self.count) {
            Err(Injected { call: self.count })
        } else {
            Ok(())
        }
    }
}
