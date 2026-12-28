/*
 * @file cmin.rs
 * @brief The use case that finds the few inputs that reach what all of them do.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief The use case that finds the few inputs that reach what all of them do.
//!
//! The idea comes from `afl-cmin` of AFL. The choice is the usual greedy one for
//! covering a set. After it, the inputs that later ones made unnecessary are left
//! out, so that doing it again on its result changes nothing.

use alloc::collections::BinaryHeap;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Reverse;

use splicefuzz_core::coverage::{Buckets, Classified, Trace};
use splicefuzz_core::{Resource, Signal, Verdict};

use crate::Executor;

/// @brief How a set of inputs is reduced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CminConfig {
    /// @brief How the counts of a trace are grouped.
    pub buckets: Buckets,
    /// @brief Whether each input that completes is run a second time, to see whether
    /// it reaches the same.
    pub check: bool,
}

impl Default for CminConfig {
    /// @brief The buckets of a campaign, and a second run.
    ///
    /// @return The values.
    fn default() -> Self {
        Self {
            buckets: Buckets::default(),
            check: true,
        }
    }
}

/// @brief What becomes of an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// @brief It is part of the result.
    Kept,
    /// @brief The ones that are kept reach everything that it does.
    Covered,
    /// @brief A signal ended the target in one of its runs. It is not kept, and what
    /// it reached is not counted.
    Crashed {
        /// @brief The signal.
        signal: Signal,
    },
    /// @brief The target did not end in time in one of its runs. It is treated as a
    /// crash.
    TimedOut,
    /// @brief The target went over a limit of the fuzzer in one of its runs. What it
    /// reached ends there, so it is not kept and not counted either.
    LimitReached {
        /// @brief What the limit was about.
        resource: Resource,
    },
}

/// @brief The result of reducing a set of inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reduced {
    /// @brief What becomes of each input, in the order in which they were given.
    pub fates: Vec<Fate>,
    /// @brief The inputs whose two runs completed and reached something different,
    /// from the first to the last. What their first run reached is what counts.
    pub unstable: Vec<usize>,
    /// @brief How many positions the inputs that completed reach.
    pub positions: usize,
    /// @brief How many pairs of a position and a bucket they reach. The ones that are
    /// kept reach exactly the same pairs.
    pub pairs: usize,
    /// @brief How often the target was run.
    pub executions: u64,
}

/// @brief A position, and the bit of its bucket.
type Pair = (u32, u8);

/// @brief An input that reaches a pair that no smaller one does.
struct Candidate {
    /// @brief Its place among the inputs.
    index: usize,
    /// @brief Every pair that it reaches, in order.
    pairs: Vec<Pair>,
}

/// @brief Finds a few inputs that together reach what all of them do.
///
/// Every input is run. For each pair of a position and a bucket the smallest input
/// that reaches it is a candidate, and of two of the same size the one that was given
/// first. Of the candidates, the one that reaches most pairs that are still missing
/// is taken, until none is missing. At the end the ones that became unnecessary are
/// left out, the largest first.
///
/// The traces of the candidates are kept in memory, and no other: at most one for each
/// pair.
///
/// @param executor Runs the target, with coverage. It should start a new process for
/// each input: in one that ran others before, what an input reaches can depend on
/// them.
///
/// @param inputs The inputs. The result depends on their order only for inputs of the
/// same size.
///
/// @param config How it is done.
///
/// @return What becomes of each one.
///
/// @retval `Err(_)` An execution did not take place. It is the error of the executor,
/// unchanged.
///
/// @post If the target does the same each time, the kept inputs reach exactly the
/// pairs of all the ones that completed, and doing this again with only them keeps all
/// of them.
pub fn cmin<E: Executor, I: AsRef<[u8]>>(
    executor: &mut E,
    inputs: &[I],
    config: CminConfig,
) -> Result<Reduced, E::Error> {
    let mut by_size: Vec<(usize, usize)> = inputs
        .iter()
        .enumerate()
        .map(|(index, input)| (input.as_ref().len(), index))
        .collect();
    by_size.sort_unstable();

    let mut fates = vec![Fate::Covered; inputs.len()];
    let mut unstable = Vec::new();
    let mut executions: u64 = 0;
    let mut seen: Vec<u8> = Vec::new();
    let mut candidates = Vec::new();
    let mut buffer = Trace::new();
    for (_, index) in by_size {
        let (Some(input), Some(fate)) = (inputs.get(index), fates.get_mut(index)) else {
            continue;
        };
        let mut run = |mut trace| {
            executions = executions.saturating_add(1);
            let verdict = executor.run(input.as_ref(), &mut trace)?.verdict;
            Ok((verdict, trace.classify(&config.buckets)))
        };
        let (verdict, first) = run(buffer)?;
        *fate = after(verdict);
        if config.check && *fate == Fate::Covered {
            let (verdict, second) = run(Trace::new())?;
            *fate = after(verdict);
            if *fate == Fate::Covered && first != second {
                unstable.push(index);
            }
        }
        if *fate == Fate::Covered && add(&mut seen, &first) {
            let pairs = pairs(&first).collect();
            candidates.push(Candidate { index, pairs });
        }
        buffer = first.recycle();
    }

    // In the order of the candidates' own lists.
    let all: Vec<Pair> = (0..=u32::MAX)
        .zip(&seen)
        .flat_map(|(position, seen)| each_bit(*seen).map(move |bit| (position, bit)))
        .collect();
    for candidate in choose(&candidates, &all) {
        if let Some(fate) = fates.get_mut(candidate.index) {
            *fate = Fate::Kept;
        }
    }
    unstable.sort_unstable();
    Ok(Reduced {
        fates,
        unstable,
        positions: seen.iter().filter(|bits| **bits != 0).count(),
        pairs: all.len(),
        executions,
    })
}

/// @brief Says what is known about an input after a run.
///
/// @param verdict How the run ended.
///
/// @return [`Fate::Covered`] if it completed: nothing was chosen yet.
const fn after(verdict: Verdict) -> Fate {
    match verdict {
        Verdict::Completed { .. } => Fate::Covered,
        Verdict::Crashed { signal } => Fate::Crashed { signal },
        Verdict::TimedOut => Fate::TimedOut,
        Verdict::LimitReached { resource } => Fate::LimitReached { resource },
    }
}

/// @brief Lists what a trace reaches.
///
/// @param trace The trace.
///
/// @return The pairs, by their position.
fn pairs(trace: &Trace<Classified>) -> impl Iterator<Item = Pair> {
    // A target counts its edges with 32 bits.
    (0..=u32::MAX)
        .zip(trace.bits().iter().copied())
        .filter(|(_, bit)| *bit != 0)
}

/// @brief Takes a byte apart.
///
/// @param byte The byte.
///
/// @return Each bit that it has, the least significant first.
fn each_bit(byte: u8) -> impl Iterator<Item = u8> {
    let bits = (0..u8::BITS).map(|bit| 1_u8.wrapping_shl(bit));
    bits.filter(move |bit| byte & bit != 0)
}

/// @brief Adds a trace to what was seen.
///
/// @param\[in,out\] seen The bits of each position. It grows to the length of the
/// trace.
///
/// @param trace The trace.
///
/// @return Whether it has a pair that was not there.
fn add(seen: &mut Vec<u8>, trace: &Trace<Classified>) -> bool {
    seen.resize(seen.len().max(trace.len()), 0);
    let mut is_new = false;
    for (seen, bit) in seen.iter_mut().zip(trace.bits()) {
        is_new |= *bit & !*seen != 0;
        *seen |= *bit;
    }
    is_new
}

/// @brief Chooses candidates until every pair is reached.
///
/// @param candidates The candidates, the smallest first.
///
/// @param all Every pair that one of them reaches, in order.
///
/// @return The ones that are kept. Each of them reaches a pair that no other one of
/// them does.
fn choose<'a>(candidates: &'a [Candidate], all: &[Pair]) -> Vec<&'a Candidate> {
    // How many of the chosen ones reach each pair.
    let mut reached = vec![0_u32; all.len()];

    // What a candidate adds only gets less, so one that still adds what it did
    // when it was put here is the best one. The others do not have to be asked.
    let mut queue: BinaryHeap<(usize, Reverse<usize>)> = candidates
        .iter()
        .enumerate()
        .map(|(rank, candidate)| (candidate.pairs.len(), Reverse(rank)))
        .collect();
    let mut chosen = Vec::new();
    while let Some((expected, Reverse(rank))) = queue.pop() {
        let Some(candidate) = candidates.get(rank) else {
            continue;
        };
        let added = count(candidate, all, &reached, 0);
        if added == 0 {
            continue;
        }
        if added < expected {
            queue.push((added, Reverse(rank)));
            continue;
        }
        change(candidate, all, &mut reached, |times| {
            times.saturating_add(1)
        });
        chosen.push(rank);
    }

    // A large one that was taken early can have nothing of its own at the end.
    chosen.sort_unstable();
    let mut kept: Vec<&Candidate> = Vec::new();
    for candidate in chosen
        .into_iter()
        .rev()
        .filter_map(|rank| candidates.get(rank))
    {
        if count(candidate, all, &reached, 1) == 0 {
            change(candidate, all, &mut reached, |times| {
                times.saturating_sub(1)
            });
        } else {
            kept.push(candidate);
        }
    }
    kept
}

/// @brief Counts the pairs of a candidate that so many chosen ones reach.
///
/// @param candidate The candidate.
///
/// @param all Every pair, in order.
///
/// @param reached How many of the chosen ones reach each of them.
///
/// @param times The number.
///
/// @return How many pairs have it.
fn count(candidate: &Candidate, all: &[Pair], reached: &[u32], times: u32) -> usize {
    let places = candidate.pairs.iter().map(|pair| all.binary_search(pair));
    places
        .filter(|place| place.is_ok_and(|place| reached.get(place) == Some(&times)))
        .count()
}

/// @brief Changes how many of the chosen ones reach the pairs of a candidate.
///
/// @param candidate The candidate.
///
/// @param all Every pair, in order.
///
/// @param\[in,out\] reached The numbers.
///
/// @param to Gives the new number.
fn change(candidate: &Candidate, all: &[Pair], reached: &mut [u32], to: impl Fn(u32) -> u32) {
    for pair in &candidate.pairs {
        let place = all.binary_search(pair).ok();
        if let Some(times) = place.and_then(|place| reached.get_mut(place)) {
            *times = to(*times);
        }
    }
}
