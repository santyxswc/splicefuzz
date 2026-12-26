/*
 * @file config.rs
 * @brief What a campaign is told to do, and what it says at the end.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief What a campaign is told to do, and what it says at the end.

use alloc::collections::BTreeMap;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::time::Duration;

use splicefuzz_core::coverage::Buckets;

use crate::{FindingCounts, FindingKind};

/// @brief When a campaign ends by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Budget {
    /// @brief After exactly so many executions. Those of the seeds count, so a
    /// small budget can end before every seed was run.
    Executions(u64),
    /// @brief Before the first execution that would start when the clock has
    /// reached this time.
    Duration(Duration),
}

/// @brief How often [`Event::Progress`](crate::Event::Progress) is emitted.
///
/// Whether it is time is looked at after each execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressInterval {
    /// @brief Each time that the number of executions is a multiple of this.
    Executions(NonZeroU64),
    /// @brief When at least this time has passed since the last one, or since
    /// the campaign started.
    Duration(Duration),
}

/// @brief What decides how a campaign runs, apart from its ports.
///
/// @example
///
/// ```
/// use core::time::Duration;
///
/// use splicefuzz_engine::{Budget, CampaignConfig};
///
/// let mut config = CampaignConfig::new(7, Budget::Executions(100_000));
/// assert_eq!(config.max_findings_per_kind.get(), 8);
/// assert!(config.is_deterministic());
///
/// config.budget = Budget::Duration(Duration::from_secs(60));
/// assert!(!config.is_deterministic());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CampaignConfig {
    /// @brief The seed of every random decision.
    pub seed: u64,
    /// @brief When the campaign ends.
    pub budget: Budget,
    /// @brief How often it says how it is going.
    pub progress: ProgressInterval,
    /// @brief Most findings of each [`FindingKind`] that are saved. A copy of
    /// their inputs stays in memory.
    pub max_findings_per_kind: NonZeroUsize,
    /// @brief How the counts of a trace are grouped. Without coverage it decides
    /// nothing.
    pub buckets: Buckets,
    /// @brief How many times each entry is run in all when it enters, to find
    /// what changes between runs. With 1 it is not repeated. Without coverage it
    /// decides nothing, and each seed is run once.
    pub calibration_runs: NonZeroU32,
}

impl CampaignConfig {
    /// @brief Findings of each kind that are saved, if nothing else is said.
    const MAX_FINDINGS_PER_KIND: NonZeroUsize = match NonZeroUsize::new(8) {
        Some(limit) => limit,
        None => NonZeroUsize::MIN,
    };

    /// @brief Executions between two progress events, if nothing else is said.
    const PROGRESS_EXECUTIONS: NonZeroU64 = match NonZeroU64::new(1000) {
        Some(executions) => executions,
        None => NonZeroU64::MIN,
    };

    /// @brief Runs of each entry, if nothing else is said.
    ///
    /// A position that is reached in half of the runs looks the same in all of
    /// `n` runs with a probability of 2 / 2^n. That is 1 in 16 with 5 runs. Each
    /// run after them would halve it again for the same price, which every
    /// entry pays, and what is missed has another chance with the next entry.
    const CALIBRATION_RUNS: NonZeroU32 = match NonZeroU32::new(5) {
        Some(runs) => runs,
        None => NonZeroU32::MIN,
    };

    /// @brief Configures a campaign with the default values.
    ///
    /// @param seed The seed.
    ///
    /// @param budget When it ends.
    ///
    /// @return The configuration: progress every 1000 executions, at most 8
    /// findings of each kind, the classic buckets, and 5 runs of each entry.
    #[must_use]
    pub const fn new(seed: u64, budget: Budget) -> Self {
        Self {
            seed,
            budget,
            progress: ProgressInterval::Executions(Self::PROGRESS_EXECUTIONS),
            max_findings_per_kind: Self::MAX_FINDINGS_PER_KIND,
            buckets: Buckets::Classic,
            calibration_runs: Self::CALIBRATION_RUNS,
        }
    }

    /// @brief Tells whether no decision of the campaign looks at the clock.
    ///
    /// @return `true` if both the budget and the progress are counted in
    /// executions.
    #[must_use]
    pub const fn is_deterministic(&self) -> bool {
        matches!(
            (self.budget, self.progress),
            (Budget::Executions(_), ProgressInterval::Executions(_))
        )
    }
}

/// @brief Why a campaign ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// @brief The budget was spent. It is also the reason if a stop was
    /// requested when nothing was left to do.
    BudgetSpent,
    /// @brief Somebody asked for it.
    StopRequested,
}

/// @brief Whether the findings of a campaign can be had again.
///
/// Repeating means the same version, seed, corpus, mutator and limit of
/// findings, and a budget of [`Summary::executions`]. That works too for a
/// campaign that was stopped by the clock or by a request: neither changes what
/// was done before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reproducibility {
    /// @brief Nothing that was observed depends on time.
    ///
    /// @note It assumes that the target depends only on its input. The engine
    /// cannot check that, and it cannot see that an execution almost timed out.
    /// Positions that are unstable, in [`Coverage`], are a sign that it does not.
    Kept,
    /// @brief An execution timed out. Whether it does so again depends on the
    /// load of the machine, and so does what follows from it.
    Lost {
        /// @brief The first execution that did. What came before it can still be
        /// repeated.
        execution: u64,
    },
}

/// @brief What a campaign with coverage has so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coverage {
    /// @brief Entries of the corpus, the seeds included.
    pub entries: u32,
    /// @brief Positions of the map.
    pub map_len: usize,
    /// @brief Those that an execution that completed has reached.
    pub positions: usize,
    /// @brief Those of them that changed between two runs of the same entry.
    pub unstable: usize,
}

impl Coverage {
    /// @brief Says which part of what was reached does not change between runs.
    ///
    /// @return The positions that are not unstable, in thousandths of the ones
    /// that were reached and rounded down: it is 1000 only if none is unstable.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_engine::Coverage;
    ///
    /// let coverage = Coverage { entries: 2, map_len: 4096, positions: 3000, unstable: 1 };
    /// assert_eq!(coverage.stability(), 999);
    /// ```
    #[must_use]
    pub fn stability(&self) -> u16 {
        let wide = |count: usize| u64::try_from(count).map_or(u128::MAX, u128::from);
        let stable = wide(self.positions.saturating_sub(self.unstable));
        stable
            .saturating_mul(1000)
            .checked_div(wide(self.positions))
            .and_then(|stability| u16::try_from(stability).ok())
            .unwrap_or(1000)
    }
}

/// @brief What a campaign did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// @brief How many times the target was run, those of the seeds included.
    pub executions: u64,
    /// @brief The findings of each kind that was seen.
    pub findings: BTreeMap<FindingKind, FindingCounts>,
    /// @brief Why it ended.
    pub stop: StopReason,
    /// @brief Whether it can be repeated.
    pub reproducibility: Reproducibility,
    /// @brief What it reached. `None` if the executor reports no coverage.
    pub coverage: Option<Coverage>,
    /// @brief What the clock said at the end. It is an observation, and it
    /// differs when the campaign is repeated.
    pub elapsed: Duration,
}
