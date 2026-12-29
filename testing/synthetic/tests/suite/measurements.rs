/*
 * @file measurements.rs
 * @brief What the schedules cost, and what they give over many seeds.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief What the schedules cost, and what they give over many seeds.
//!
//! These are measurements and not tests: they print what `docs/roadblocks.md` and
//! `docs/architecture.md` and `docs/performance.md` have. Run them with optimizations:
//! `cargo nextest run --cargo-profile release --package splicefuzz-synthetic
//! --run-ignored only --success-output final`.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::num::{NonZeroU64, NonZeroUsize};
use std::thread;
use std::time::{Duration, Instant};

use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::{
    Buckets, Classified, LengthMismatch, PathId, Positions, Raw, Trace,
};
use splicefuzz_core::dictionary::Dictionary;
use splicefuzz_core::lineage::EntryId;
use splicefuzz_core::rng::Rng;
use splicefuzz_engine::{
    BlockSizes, Budget, CampaignConfig, Candidate, Checkpoints, Choice, Configured, CycleState,
    Cycles, Execution, Executor, Memento, Parts, PathCounts, Ports, Power, Restored, Schedule,
    Scheduler, Subject, TakenBack, campaign, resumable, resume,
};
use splicefuzz_mutators::{Havoc, HavocConfig, Stages, stages};
use splicefuzz_synthetic::{
    MemoryCorpus, StagedPorts, StopFlag, SyntheticTarget, ports, scheduled, with_stages,
};

use crate::support::After;

/// @brief Campaigns with each configuration, to compare them.
const CAMPAIGNS: u64 = 3000;

/// @brief Campaigns of each experiment about the schedule `fast`.
const EXPERIMENTS: u64 = 300;

/// @brief Executions after which a campaign is given up.
const BUDGET: u64 = 3_000_000;

/// @brief Looks for the word of `targets/roadblocks/magic-bytes.c`.
///
/// @param config The configuration.
///
/// @param scheduler Its scheduler.
///
/// @return The execution that found it, or the budget, and the scheduler.
fn solve<S: Scheduler>(config: &CampaignConfig, scheduler: S) -> (u64, S) {
    let stop = StopFlag::default();
    let request = stop.clone();
    let executor = After {
        executor: SyntheticTarget::new().stages(11, "BOOM"),
        hook: move |_: &[u8], verdict: &mut Verdict, _: &mut Trace<Raw>| {
            if verdict.is_finding() {
                request.request();
            }
        },
    };
    let bounds = HavocConfig {
        max_len: 48,
        blocks: config.mutations.blocks,
        ..HavocConfig::default()
    };
    let nothing = Dictionary::new(Vec::new());
    let usual = ports(executor, ["AAAAAAAA"], Havoc::new(bounds));
    let mut ports = Ports {
        executor: usual.executor,
        corpus: usual.corpus,
        findings: usual.findings,
        feedback: usual.feedback,
        scheduler,
        stages: stages(&config.mutations, bounds, &nothing),
        events: usual.events,
        clock: usual.clock,
        stop,
    };
    let executions = campaign(&mut ports, config).unwrap().executions;
    (executions, ports.scheduler)
}

/// @brief Runs a campaign with each seed, on all the processors, and prints what
/// they needed.
///
/// @param name What they have in common.
///
/// @param campaigns How many there are.
///
/// @param run Runs the campaign with a seed, and gives the executions.
fn over_the_seeds(name: &str, campaigns: u64, run: impl Fn(u64) -> u64 + Sync) {
    let threads = u64::try_from(thread::available_parallelism().unwrap().get()).unwrap();
    let mut solved: Vec<u64> = thread::scope(|scope| {
        let part = |first| {
            let seeds = (first..=campaigns).step_by(usize::try_from(threads).unwrap());
            let run = &run;
            scope.spawn(move || seeds.map(run).collect::<Vec<_>>())
        };
        let parts: Vec<_> = (1..=threads).map(part).collect();
        let parts = parts.into_iter();
        parts.flat_map(|part| part.join().unwrap()).collect()
    });
    solved.sort_unstable();
    let at = |percent: usize| solved[solved.len() * percent / 100];
    println!(
        "{name}: half under {}, 95 % under {}, 99 % under {}, slowest {}",
        at(50),
        at(95),
        at(99),
        solved.last().unwrap()
    );
}

/// @brief The configuration of a campaign that may use the whole budget.
///
/// @param seed The seed.
///
/// @param schedule The schedule.
///
/// @return The configuration, with the defaults of everything else.
fn config(seed: u64, schedule: Schedule) -> CampaignConfig {
    CampaignConfig {
        schedule,
        ..CampaignConfig::new(seed, Budget::Executions(BUDGET))
    }
}

#[test]
#[ignore = "a measurement that takes minutes, and passes whatever it finds"]
fn how_many_executions_the_word_takes() {
    for (schedule, trims) in [
        (Schedule::Uniform, false),
        (Schedule::Explore, false),
        (Schedule::Explore, true),
        (Schedule::Fast, false),
        (Schedule::Fast, true),
    ] {
        for blocks in [BlockSizes::Even, BlockSizes::Small] {
            for splice in [false, true] {
                if splice && schedule == Schedule::Uniform {
                    continue;
                }
                let name = format!(
                    "{:<8} trimming={trims:<5} blocks={:<5} splice={splice:<5}",
                    schedule.name(),
                    blocks.name()
                );
                over_the_seeds(&name, CAMPAIGNS, |seed| {
                    let mut config = config(seed, schedule);
                    config.trim = config.trim.filter(|_| trims);
                    config.mutations.blocks = blocks;
                    config.mutations.splice = splice;
                    solve(&config, Configured::new(&config)).0
                });
            }
        }
    }
}

/// @brief A scheduler that writes down each choice of another one, and can change
/// its energy.
struct Watched<S> {
    /// @brief The other one.
    scheduler: S,
    /// @brief The least and the most that a turn gets.
    bounds: [u32; 2],
    /// @brief The choices.
    choices: Vec<Choice>,
}

impl<S: Scheduler> Scheduler for Watched<S> {
    /// @brief Passes it on.
    ///
    /// @param map_len The positions.
    fn begin(&mut self, map_len: usize) {
        self.scheduler.begin(map_len);
    }

    /// @brief Passes it on.
    ///
    /// @param candidate The entry.
    ///
    /// @param trace What it reaches.
    ///
    /// @param unstable What does not count.
    ///
    /// @return What the other one says.
    fn add(
        &mut self,
        candidate: &Candidate,
        trace: &Trace<Classified>,
        unstable: &Positions,
    ) -> Result<(), LengthMismatch> {
        self.scheduler.add(candidate, trace, unstable)
    }

    /// @brief Passes it on.
    ///
    /// @param trace What an input reached.
    ///
    /// @param unstable What does not count.
    ///
    /// @return What the other one says.
    fn observe(
        &mut self,
        trace: &Trace<Classified>,
        unstable: &Positions,
    ) -> Result<(), LengthMismatch> {
        self.scheduler.observe(trace, unstable)
    }

    /// @brief Lets the other one choose.
    ///
    /// @param parents How many there are.
    ///
    /// @param rng The generator.
    ///
    /// @return The choice, with its energy in the bounds.
    fn choose(&mut self, parents: NonZeroUsize, rng: &mut Rng) -> Choice {
        let mut choice = self.scheduler.choose(parents, rng);
        let [least, most] = self.bounds;
        choice.energy = choice.energy.get().clamp(least, most).try_into().unwrap();
        self.choices.push(choice);
        choice
    }

    /// @brief Passes it on.
    ///
    /// @return What the other one says.
    fn state(&self) -> CycleState {
        self.scheduler.state()
    }
}

/// @brief The published schedule alone: 128 inputs, times 2 for each earlier turn,
/// divided by the inputs that took the path.
struct Published {
    /// @brief Whether the entry with the fewest turns comes next, and of those the
    /// one with the rarest path. If not, they have their turns in order.
    rarest_first: bool,
    /// @brief The path of each entry, and its turns.
    rows: Vec<(PathId, u32)>,
    /// @brief The paths.
    paths: PathCounts,
    /// @brief The last one that had a turn.
    last: usize,
}

impl Scheduler for Published {
    /// @brief Adds an entry.
    ///
    /// @param _candidate Not used.
    ///
    /// @param trace What it reaches.
    ///
    /// @param unstable What does not count.
    ///
    /// @return Nothing.
    fn add(
        &mut self,
        _candidate: &Candidate,
        trace: &Trace<Classified>,
        unstable: &Positions,
    ) -> Result<(), LengthMismatch> {
        self.rows.push((trace.path(unstable)?, 0));
        Ok(())
    }

    /// @brief Counts a path.
    ///
    /// @param trace What an input reached.
    ///
    /// @param unstable What does not count.
    ///
    /// @return Nothing.
    fn observe(
        &mut self,
        trace: &Trace<Classified>,
        unstable: &Positions,
    ) -> Result<(), LengthMismatch> {
        self.paths.see(trace.path(unstable)?);
        Ok(())
    }

    /// @brief Chooses the next one.
    ///
    /// @param parents How many there are.
    ///
    /// @param _rng Not used.
    ///
    /// @return The choice.
    fn choose(&mut self, parents: NonZeroUsize, _rng: &mut Rng) -> Choice {
        let rank = |entry: &usize| {
            let (path, turns) = self.rows[*entry];
            (turns, self.paths.count(path))
        };
        let position = if self.rarest_first {
            (0..parents.get()).min_by_key(rank).unwrap()
        } else {
            (self.last + 1) % parents
        };
        self.last = position;
        let (path, turns) = &mut self.rows[position];
        let seen = u64::from(self.paths.count(*path)).max(1);
        let energy = (128_u64 << (*turns).min(32)) / seen;
        *turns += 1;
        let energy = u32::try_from(energy.clamp(16, 4096)).unwrap();
        Choice {
            position,
            energy: energy.try_into().unwrap(),
        }
    }
}

#[test]
#[ignore = "a measurement that takes minutes, and passes whatever it finds"]
fn why_the_schedule_fast_is_slow_here() {
    let watched = |power, bounds| Watched {
        scheduler: Cycles::new(power, true),
        bounds,
        choices: Vec::new(),
    };
    // What a turn gives: that of the seed, and that of an entry which was found.
    for power in [Power::Explore, Power::Fast] {
        let mut sums = [[(0_u64, 0_u64); 14]; 2];
        for seed in 1..=EXPERIMENTS {
            let (_, scheduler) = solve(&config(seed, Schedule::Fast), watched(power, [16, 4096]));
            let mut turns = BTreeMap::<usize, usize>::new();
            for choice in scheduler.choices {
                let turn = turns.entry(choice.position).or_default();
                let row = &mut sums[usize::from(choice.position > 0)];
                if let Some((energy, count)) = row.get_mut(*turn) {
                    *energy += u64::from(choice.energy.get());
                    *count += 1;
                }
                *turn += 1;
            }
        }
        for (name, row) in ["the seed", "the others"].iter().zip(sums) {
            let means = row.map(|(energy, count)| energy / count.max(1));
            println!("{power:?}, mean energy of each turn of {name}: {means:?}");
        }
    }
    for bounds in [[16, 4096], [16, 1024], [16, 256], [128, 4096], [256, 4096]] {
        over_the_seeds(
            &format!("fast, energy in {bounds:?}"),
            EXPERIMENTS,
            |seed| {
                let config = config(seed, Schedule::Fast);
                solve(&config, watched(Power::Fast, bounds)).0
            },
        );
    }
    for rarest_first in [false, true] {
        let name = format!("the formula alone, the rarest first={rarest_first}");
        over_the_seeds(&name, EXPERIMENTS, |seed| {
            let scheduler = Published {
                rarest_first,
                rows: Vec::new(),
                paths: PathCounts::new(),
                last: usize::MAX - 1,
            };
            solve(&config(seed, Schedule::Fast), scheduler).0
        });
    }
}

#[test]
#[ignore = "a measurement, which passes whatever it finds"]
fn how_long_the_scheduler_takes() {
    const ENTRIES: usize = 5000;
    for map_len in [1 << 12, 1 << 16, 1 << 20] {
        let mut rng = Rng::from_seed(1);
        let map = map_len.try_into().unwrap();
        // One position of 20 is reached, half of them by every entry.
        let traces: Vec<_> = (0..16)
            .map(|_| {
                let mut trace = Trace::new();
                trace.reset(map_len);
                trace.counts_mut()[..map_len / 40].fill(1);
                for _ in 0..map_len / 40 {
                    trace.counts_mut()[rng.index(map)] = 1;
                }
                trace.classify(&Buckets::Classic)
            })
            .collect();
        let stable = Positions::new(map_len);
        let mut cycles = Cycles::new(Power::Fast, true);
        cycles.begin(map_len);
        let mut add = |entries: usize| {
            let start = Instant::now();
            for number in 0..entries {
                let candidate = Candidate {
                    len: 100,
                    effort: rng.below(1000.try_into().unwrap()),
                    reached: map_len / 20,
                    depth: 1,
                };
                let trace = &traces[number % traces.len()];
                cycles.add(&candidate, trace, &stable).unwrap();
            }
            start.elapsed() / u32::try_from(entries).unwrap()
        };
        let first = add(100);
        add(ENTRIES - 200);
        let last = add(100);

        let start = Instant::now();
        for trace in &traces {
            cycles.observe(trace, &stable).unwrap();
        }
        let observe = start.elapsed() / 16;
        let start = Instant::now();
        let parents = ENTRIES.try_into().unwrap();
        for _ in 0..100_000 {
            cycles.choose(parents, &mut rng);
        }
        let choose = start.elapsed() / 100_000;
        println!(
            "map of {map_len}: {first:?} to add each of the first 100 entries, {last:?} each of \
             the last 100 of {ENTRIES}, {observe:?} to count a path, {choose:?} to choose"
        );
    }
}

/// @brief A target with a large map, in which each seed reaches something of its own.
#[derive(Debug, Clone, Copy)]
struct Wide {
    /// @brief How many seeds there are. No other input reaches anything new.
    seeds: u32,
}

impl Wide {
    /// @brief Positions of the map.
    const MAP_LEN: usize = 1 << 16;
}

impl Executor for Wide {
    type Error = Infallible;

    /// @brief Gives the length of the map.
    ///
    /// @return It.
    fn map_len(&self) -> usize {
        Self::MAP_LEN
    }

    /// @brief Reaches the first positions, as every input does, and one that the number at
    /// the start of the input chooses.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace What it reached.
    ///
    /// @return A normal end.
    ///
    /// @retval `Err(_)` Never.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, Infallible> {
        trace.reset(Self::MAP_LEN);
        let (all, own) = trace.counts_mut().split_at_mut(3000);
        all.fill(1);
        let number = input
            .first_chunk()
            .map_or(0, |bytes| u32::from_le_bytes(*bytes));
        if let Some(count) = own.get_mut(usize::try_from(number % self.seeds).unwrap()) {
            *count = 1;
        }
        Ok(Execution::firm(
            Verdict::Completed { exit_code: 0 },
            Duration::from_micros(50),
        ))
    }

    /// @brief Gives nothing.
    ///
    /// @return No bytes.
    fn diagnostics(&self) -> &[u8] {
        &[]
    }
}

/// @brief Makes the ports of a campaign with many seeds.
///
/// @param seeds How many.
///
/// @param config The configuration.
///
/// @return They.
fn wide(seeds: u32, config: &CampaignConfig) -> StagedPorts<Wide, Stages> {
    let bounds = HavocConfig::default();
    let nothing = Dictionary::new(Vec::new());
    let inputs = (0..seeds).map(|number| {
        let mut input = number.to_le_bytes().to_vec();
        input.resize(200, b'x');
        input
    });
    let usual = ports(Wide { seeds }, inputs, Havoc::new(bounds));
    scheduled(
        with_stages(usual, stages(&config.mutations, bounds, &nothing)),
        config,
    )
}

#[test]
#[ignore = "a measurement, which passes whatever it finds"]
fn how_large_a_checkpoint_is_and_how_long_it_takes() {
    const MADE: u32 = 50;
    let checkpoints = |every| Checkpoints {
        every: NonZeroU64::new(every),
        subject: Subject::default(),
    };
    // Each seed is trimmed, and its short form is another entry.
    for seeds in [5, 500, 5000] {
        let config = |executions| CampaignConfig::new(1, Budget::Executions(executions));
        let first = config(u64::from(seeds) * 20);
        let mut before = wide(seeds, &first);
        let done = resumable(&mut before, &first, &checkpoints(u64::MAX)).unwrap();
        let bytes = before.findings.mementos.last().unwrap();

        let more = config(done.executions + u64::from(MADE));
        let go_on = |every| {
            let mut ports = wide(seeds, &more);
            // What the stop itself added is newer than the checkpoint.
            let kept = (0..Memento::decode(bytes).unwrap().entries()).map(EntryId::new);
            ports.corpus = MemoryCorpus::new(kept.map(|entry| before.corpus.bytes(entry)));
            let start = Instant::now();
            let memento = Memento::decode(bytes).unwrap();
            let state = Parts {
                corpus: &mut ports.corpus,
                feedback: &mut ports.feedback,
                scheduler: &mut ports.scheduler,
                stages: &mut ports.stages,
            };
            let found = Vec::new();
            let restored = Restored::new(&memento, &more, Wide::MAP_LEN, state, found).unwrap();
            let read = start.elapsed();
            let start = Instant::now();
            let taken = TakenBack::default();
            resume(&mut ports, &more, &checkpoints(every), restored, taken).unwrap();
            (read, start.elapsed(), ports.findings.mementos.len())
        };
        let mut rounds: Vec<_> = (0..9)
            .map(|_| {
                let ((read, with, count), (_, without, _)) = (go_on(1), go_on(0));
                let made = with.saturating_sub(without) / u32::try_from(count).unwrap();
                (made, read)
            })
            .collect();
        rounds.sort_unstable();
        let made = rounds[rounds.len() / 2].0;
        rounds.sort_unstable_by_key(|(_, read)| *read);
        let read = rounds[rounds.len() / 2].1;
        println!(
            "{} entries: {} bytes, made in {made:?}, read and checked in {read:?}",
            Memento::decode(bytes).unwrap().entries(),
            bytes.len()
        );
    }
}
