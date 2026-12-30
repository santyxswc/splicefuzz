/*
 * @file schedules.rs
 * @brief Which entry gets a turn, when, and with how much energy.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Which entry gets a turn, when, and with how much energy.

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU32, NonZeroUsize};
use std::time::Duration;

use splicefuzz_core::coverage::{
    Buckets, Classified, LengthMismatch, PathId, Positions, Raw, Trace,
};
use splicefuzz_core::rng::{Rng, Streams};
use splicefuzz_engine::{
    Candidate, Choice, Configured, Cost, Cycles, Event, Execution, Executor, Expected, Favored,
    MementoError, PathCounts, Ports, Power, Reader, Resumable as _, Schedule, Scheduler, Writer,
    campaign,
};
use splicefuzz_synthetic::{ManualClock, SyntheticTarget, ports, scheduled, without_times};

use crate::support::{SEEDS, executions, havoc};

/// @brief Positions of the map of the models.
const MAP: usize = 100;

/// @brief Draws a number.
///
/// @param rng The generator.
///
/// @param below The number is under this one.
///
/// @return The number.
fn draw(rng: &mut Rng, below: usize) -> usize {
    rng.index(NonZeroUsize::new(below).unwrap())
}

/// @brief Builds a trace that reached some positions once.
///
/// @param reached The positions.
///
/// @return The trace, with [`MAP`] positions.
fn trace(reached: impl IntoIterator<Item = usize>) -> Trace<Classified> {
    let mut trace = Trace::new();
    trace.reset(MAP);
    for position in reached {
        trace.counts_mut()[position] = 1;
    }
    trace.classify(&Buckets::Classic)
}

/// @brief An entry of a model: what it costs and what it reaches.
type Entry = (u64, BTreeSet<usize>);

/// @brief Draws an entry.
///
/// @param rng The generator.
///
/// @return The entry. Costs are repeated often.
fn entry(rng: &mut Rng) -> Entry {
    let reached = (0..draw(rng, 12)).map(|_| draw(rng, MAP)).collect();
    (u64::try_from(draw(rng, 9)).unwrap(), reached)
}

/// @brief Computes the best entry of each position from nothing.
///
/// @param entries All the entries.
///
/// @param unstable Positions without one.
///
/// @return The best entry of each position that has one.
fn best(entries: &[Entry], unstable: &BTreeSet<usize>) -> BTreeMap<usize, usize> {
    (0..MAP)
        .filter(|position| !unstable.contains(position))
        .filter_map(|position| {
            let reaches = |(_, (_, reached)): &(usize, &Entry)| reached.contains(&position);
            // The first one of those with the same cost.
            let best = entries.iter().enumerate().filter(reaches);
            Some((position, best.min_by_key(|(_, (cost, _))| *cost)?.0))
        })
        .collect()
}

#[test]
fn every_seen_position_has_one_best_entry_that_reaches_it() {
    for seed in 0..60 {
        let mut rng = Streams::from_seed(seed).selection;
        let mut favored = Favored::new(MAP);
        let mut unstable = Positions::new(MAP);
        let mut left_out = BTreeSet::new();
        let mut entries: Vec<Entry> = Vec::new();
        for step in 0..60 {
            if step % 20 == 19 {
                // Two positions turn out to be unstable.
                let mut changed = Positions::new(MAP);
                let found = trace([draw(&mut rng, MAP), draw(&mut rng, MAP)]);
                changed.add_differences(&found, &trace([])).unwrap();
                left_out.extend((0..MAP).filter(|position| changed.contains(*position)));
                unstable.add_all(&changed).unwrap();
                favored.forget(&changed).unwrap();
            } else {
                let (cost, reached) = entry(&mut rng);
                let found = trace(reached.iter().copied());
                favored.add(cost, &found, &unstable).unwrap();
                entries.push((cost, reached));
            }

            let best = best(&entries, &left_out);
            for position in 0..MAP {
                let found = favored.best(position);
                assert_eq!(found, best.get(&position).copied(), "{seed} {step}");
            }
            let winners: BTreeSet<_> = best.values().copied().collect();
            for number in 0..=entries.len() {
                assert_eq!(favored.is_favored(number), winners.contains(&number));
            }
            assert_eq!(favored.count(), winners.len());
            assert_eq!(favored.positions(), best.len());
        }
        assert_eq!(favored.best(MAP), None);
    }
}

#[test]
fn a_trace_of_another_map_is_refused_and_changes_nothing() {
    let mut favored = Favored::new(MAP + 1);
    let error = LengthMismatch {
        expected: MAP + 1,
        found: MAP,
    };
    let stable = Positions::new(MAP);
    assert_eq!(favored.add(1, &trace([1]), &stable), Err(error));
    assert_eq!(favored.forget(&stable), Err(error));
    assert_eq!(favored, Favored::new(MAP + 1));

    for power in [Power::Explore, Power::Fast] {
        let mut cycles = Cycles::new(power, true);
        cycles.begin(MAP);
        let other = Positions::new(MAP + 1);
        assert!(cycles.add(&candidate(1), &trace([1]), &other).is_err());
        assert!(cycles.mark_unstable(&other).is_err());
        let observed = cycles.observe(&trace([1]), &other);
        assert_eq!(observed.is_err(), power == Power::Fast);
    }
}

/// @brief Describes an entry that is like all the others but for its effort.
///
/// @param effort The effort.
///
/// @return What a scheduler is told.
fn candidate(effort: u64) -> Candidate {
    Candidate {
        len: 10,
        effort,
        reached: 4,
        depth: 0,
    }
}

/// @brief A scheduler with a queue, and what has to be known to check it.
struct Model {
    /// @brief The scheduler.
    cycles: Cycles,
    /// @brief How many entries it has.
    entries: usize,
    /// @brief The generator of the entries.
    rng: Rng,
    /// @brief The one of the scheduler.
    selection: Rng,
}

impl Model {
    /// @brief Creates a queue.
    ///
    /// @param seed The seed.
    ///
    /// @param power How the energy is computed.
    ///
    /// @param favored Whether there is a favored set.
    ///
    /// @return The queue, with 40 entries.
    fn new(seed: u64, power: Power, favored: bool) -> Self {
        let streams = Streams::from_seed(seed);
        let mut model = Self {
            cycles: Cycles::new(power, favored),
            entries: 0,
            rng: streams.mutation,
            selection: streams.selection,
        };
        model.cycles.begin(MAP);
        for _ in 0..40 {
            model.add();
        }
        model
    }

    /// @brief Adds an entry with anything.
    fn add(&mut self) {
        let (cost, reached) = entry(&mut self.rng);
        let candidate = Candidate {
            len: draw(&mut self.rng, 3000),
            effort: 1 << (cost * 7),
            reached: reached.len(),
            depth: u32::try_from(draw(&mut self.rng, 40)).unwrap(),
        };
        let stable = Positions::new(MAP);
        self.cycles
            .add(&candidate, &trace(reached), &stable)
            .unwrap();
        self.entries += 1;
    }

    /// @brief Gives an entry its turn, and says that its inputs went anywhere.
    ///
    /// @return The cycle and the choice.
    fn choose(&mut self) -> (u64, Choice) {
        let entries = NonZeroUsize::new(self.entries).unwrap();
        let choice = self.cycles.choose(entries, &mut self.selection);
        assert!(choice.position < self.entries);
        let reached = entry(&mut self.rng).1;
        let stable = Positions::new(MAP);
        self.cycles.observe(&trace(reached), &stable).unwrap();
        (self.cycles.state().cycle, choice)
    }

    /// @brief Tells whether an entry is favored now.
    ///
    /// @param entry The entry.
    ///
    /// @return Whether it is.
    fn is_favored(&self, entry: usize) -> bool {
        self.cycles.favored().unwrap().is_favored(entry)
    }
}

/// @brief Both ways to compute the energy.
const POWERS: [Power; 2] = [Power::Explore, Power::Fast];

#[test]
fn the_favored_entries_come_before_the_others_in_each_cycle() {
    for (seed, power) in (0..20).flat_map(|seed| POWERS.map(|power| (seed, power))) {
        let mut model = Model::new(seed, power, true);
        let favored: Vec<usize> = (0..model.entries)
            .filter(|entry| model.is_favored(*entry))
            .collect();
        assert!((5..40).contains(&favored.len()), "{}", favored.len());
        assert_eq!(model.cycles.state().favored, favored.len());

        let mut turns: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
        for _ in 0..3000 {
            let (cycle, choice) = model.choose();
            turns.entry(cycle).or_default().push(choice.position);
        }
        turns.pop_last();
        assert!(turns.len() > 20);
        assert!(
            turns
                .keys()
                .copied()
                .eq(1..=turns.len().try_into().unwrap())
        );
        let mut others = 0;
        for order in turns.values() {
            let (first, rest) = order.split_at(favored.len());
            assert_eq!(first, favored);
            assert!(rest.is_sorted_by(|one, next| one < next));
            assert!(rest.iter().all(|entry| !favored.contains(entry)));
            others += rest.len();
        }
        // About one in twenty, or a bit more because of the first turns.
        let chances = turns.len() * (model.entries - favored.len());
        assert!(
            (chances / 40..chances / 8).contains(&others),
            "{others} of {chances}"
        );
    }
}

#[test]
fn no_entry_waits_longer_than_the_limit() {
    let limit = u64::from(Cycles::MAX_SKIPPED) + 1;
    for (seed, power) in (0..10).flat_map(|seed| POWERS.map(|power| (seed, power))) {
        let mut model = Model::new(seed, power, true);
        let mut last = vec![0; model.entries];
        let mut longest = 0;
        for turn in 0..20_000 {
            // The queue grows in the middle of the cycles.
            if turn % 400 == 7 {
                model.add();
                // This cycle can go over it.
                last.push(model.cycles.state().cycle - 1);
            }
            let (cycle, choice) = model.choose();
            longest = longest.max(cycle - last[choice.position]);
            last[choice.position] = cycle;
            for waiting in &last {
                assert!(cycle - waiting <= limit, "{waiting} in {cycle}");
            }
        }
        assert!(longest > 20, "the limit has something to do: {longest}");
    }
}

#[test]
fn without_a_favored_set_each_entry_has_one_turn_in_each_cycle() {
    for power in POWERS {
        let mut model = Model::new(3, power, false);
        assert!(model.cycles.favored().is_none());
        for cycle in 1..=5 {
            for position in 0..model.entries {
                let (found, choice) = model.choose();
                assert_eq!((found, choice.position), (cycle, position));
            }
        }
        assert_eq!(model.cycles.state().favored, 0);
    }
    // The same if there is a set and nothing in it.
    let mut cycles = Cycles::new(Power::Explore, true);
    cycles.begin(MAP);
    let mut rng = Streams::from_seed(1).selection;
    let stable = Positions::new(MAP);
    for _ in 0..3 {
        cycles.add(&candidate(1), &trace([]), &stable).unwrap();
    }
    let three = NonZeroUsize::new(3).unwrap();
    let order = [0; 6].map(|_| cycles.choose(three, &mut rng).position);
    assert_eq!(order, [0, 1, 2, 0, 1, 2]);
}

#[test]
fn the_energy_stays_within_its_bounds_and_reaches_both() {
    let bounds = Cycles::MIN_ENERGY..=Cycles::MAX_ENERGY;
    for power in POWERS {
        let mut seen = BTreeSet::new();
        for seed in 0..10 {
            let mut model = Model::new(seed, power, seed % 2 == 0);
            for _ in 0..6000 {
                let energy = model.choose().1.energy.get();
                assert!(bounds.contains(&energy), "{energy}");
                seen.insert(energy);
            }
        }
        assert_eq!(seen.first(), Some(bounds.start()));
        if power == Power::Fast {
            assert_eq!(seen.last(), Some(bounds.end()));
        }
        assert!(seen.len() > 4, "{seen:?}");
    }
    // Numbers that do not fit do not matter.
    let mut cycles = Cycles::new(Power::Fast, true);
    cycles.begin(MAP);
    let huge = Candidate {
        len: usize::MAX,
        effort: u64::MAX,
        reached: usize::MAX,
        depth: u32::MAX,
    };
    let stable = Positions::new(MAP);
    let mut rng = Streams::from_seed(1).selection;
    for _ in 0..3 {
        cycles.add(&huge, &trace([1]), &stable).unwrap();
        for _ in 0..50 {
            let energy = cycles.choose(NonZeroUsize::MIN, &mut rng).energy;
            assert!(bounds.contains(&energy.get()));
        }
    }
}

#[test]
fn a_better_entry_has_more_energy() {
    let stable = Positions::new(MAP);
    // The energy of the last of four entries, of which three are the same.
    let energy = |turns: usize, last: Candidate| {
        let mut cycles = Cycles::new(Power::Explore, false);
        cycles.begin(MAP);
        let mut rng = Streams::from_seed(1).selection;
        for candidate in [candidate(1000), candidate(1000), candidate(1000), last] {
            cycles.add(&candidate, &trace([1]), &stable).unwrap();
        }
        let four = NonZeroUsize::new(4).unwrap();
        let choices = (0..turns * 4).map(|_| cycles.choose(four, &mut rng));
        choices.last().unwrap().energy.get()
    };
    let usual = candidate(1000);
    assert_eq!(energy(2, usual), 128);
    assert_eq!(energy(1, usual), 256, "the first turn");
    for (effort, expected) in [(100, 512), (400, 256), (3000, 64), (1_000_000, 64)] {
        assert_eq!(energy(2, candidate(effort)), expected, "effort {effort}");
    }
    for (reached, expected) in [(1, 64), (4, 128), (20, 256)] {
        assert_eq!(energy(2, Candidate { reached, ..usual }), expected);
    }
    for (depth, expected) in [(3, 128), (4, 256), (8, 384), (12, 512), (99, 512)] {
        assert_eq!(energy(2, Candidate { depth, ..usual }), expected);
    }
}

/// @brief Gives the energy of the last entry of a queue, after a turn of each one.
///
/// @param others How many others there are, which are all the same.
///
/// @param other One of them.
///
/// @param last The last entry.
///
/// @return The energy of its second turn, with [`Power::Explore`].
fn energy_among(others: usize, other: Candidate, last: Candidate) -> u32 {
    let stable = Positions::new(MAP);
    let mut cycles = Cycles::new(Power::Explore, false);
    cycles.begin(MAP);
    let mut rng = Streams::from_seed(1).selection;
    for candidate in std::iter::repeat_n(other, others).chain([last]) {
        cycles.add(&candidate, &trace([1]), &stable).unwrap();
    }
    let entries = NonZeroUsize::new(others + 1).unwrap();
    let choices = (0..entries.get() * 2).map(|_| cycles.choose(entries, &mut rng));
    choices.last().unwrap().energy.get()
}

#[test]
fn the_energy_changes_exactly_at_the_limits_of_its_table() {
    let slow = |other, last| energy_among(9, candidate(other), candidate(last));
    // One of each two is at the limit, and the other one is next to it. The averages at the
    // limits are 1200, 1800, 1125 and 1500.
    for (other, last, expected) in [
        (1300, 300, 512),
        (1300, 301, 256),
        (1900, 900, 256),
        (1900, 901, 128),
        (1000, 2249, 128),
        (1000, 2250, 64),
        (1000, 5999, 64),
        (1000, 6000, 32),
    ] {
        assert_eq!(slow(other, last), expected, "{last} among {other}");
    }
    let reaches = |reached| Candidate {
        reached,
        ..candidate(1000)
    };
    for (other, last, expected) in [(19, 9, 64), (19, 10, 128), (4, 8, 128), (4, 9, 256)] {
        let energy = energy_among(9, reaches(other), reaches(last));
        assert_eq!(energy, expected, "{last} among {other}");
    }
    // Without coverage no entry reaches anything, and none is better for that.
    assert_eq!(energy_among(9, reaches(0), reaches(0)), 128);
}

#[test]
fn the_rare_path_gets_more_than_the_common_one() {
    let stable = Positions::new(MAP);
    let given = |power| {
        let mut cycles = Cycles::new(power, false);
        cycles.begin(MAP);
        let mut rng = Streams::from_seed(1).selection;
        let paths = [trace([1]), trace([2])];
        for path in &paths {
            cycles.add(&candidate(1), path, &stable).unwrap();
        }
        let mut given = [0_u64; 2];
        for _ in 0..40 {
            let choice = cycles.choose(NonZeroUsize::new(2).unwrap(), &mut rng);
            let energy = choice.energy.get();
            given[choice.position] += u64::from(energy);
            // Whatever is mutated, one input in 100 takes the second path.
            for number in 0..energy {
                let path = usize::from(number % 100 == 99);
                cycles.observe(&paths[path], &stable).unwrap();
            }
        }
        given
    };
    let [common, rare] = given(Power::Fast);
    assert!(rare > common * 2, "{rare} and {common}");
    let [common, rare] = given(Power::Explore);
    assert_eq!(common, rare, "it does not look at that");
}

#[test]
fn with_fast_a_late_entry_catches_up_until_it_gets_the_maximum() {
    let stable = Positions::new(MAP);
    for (power, favored) in POWERS
        .into_iter()
        .flat_map(|power| [(power, true), (power, false)])
    {
        let mut cycles = Cycles::new(power, favored);
        cycles.begin(MAP);
        let mut rng = Streams::from_seed(1).selection;
        // An entry with 20 turns, and then one that is as good, for something else.
        cycles.add(&candidate(1), &trace([1]), &stable).unwrap();
        for _ in 0..20 {
            assert_eq!(cycles.choose(NonZeroUsize::MIN, &mut rng).position, 0);
        }
        cycles.add(&candidate(1), &trace([2]), &stable).unwrap();
        let two = NonZeroUsize::new(2).unwrap();
        let mut order = Vec::new();
        for _ in 0..40 {
            let choice = cycles.choose(two, &mut rng);
            order.push((cycles.state().cycle, choice.position, choice.energy.get()));
        }
        let first = order.iter().filter(|(cycle, ..)| *cycle == 20);
        let energies: Vec<u32> = first.map(|(.., energy)| *energy).collect();
        if power == Power::Fast {
            // No input was counted for any path, so only the turns decide.
            assert_eq!(energies, [256, 256, 512, 1024, 2048, 4096]);
            // From then on both get the same.
            assert!(order[6..].iter().all(|(.., energy)| *energy == 4096));
        } else {
            assert_eq!(energies, [256]);
        }
        let later = &order[energies.len()..];
        assert!(
            later
                .iter()
                .map(|(_, entry, _)| *entry)
                .eq((0..later.len()).map(|n| n % 2))
        );
    }
}

#[test]
fn with_fast_an_entry_that_is_not_the_best_any_more_does_not_catch_up() {
    let stable = Positions::new(MAP);
    let mut cycles = Cycles::new(Power::Fast, true);
    cycles.begin(MAP);
    let mut rng = Streams::from_seed(1).selection;
    cycles.add(&candidate(1), &trace([1]), &stable).unwrap();
    for _ in 0..20 {
        cycles.choose(NonZeroUsize::MIN, &mut rng);
    }
    cycles.add(&candidate(100), &trace([2]), &stable).unwrap();
    let two = NonZeroUsize::new(2).unwrap();
    assert_eq!(cycles.choose(two, &mut rng).position, 1);
    // A cheaper one for the same comes while it catches up.
    cycles.add(&candidate(1), &trace([2]), &stable).unwrap();
    let three = NonZeroUsize::new(3).unwrap();
    assert_eq!(cycles.choose(three, &mut rng).position, 2);
}

#[test]
fn a_path_is_counted_up_to_the_end() {
    let stable = Positions::new(MAP);
    let path = |position| trace([position]).path(&stable).unwrap();
    let mut counts = PathCounts::default();
    for _ in 0..5 {
        counts.see(path(3));
    }
    counts.see(path(4));
    assert_eq!(
        [3, 4, 5].map(|position| counts.count(path(position))),
        [5, 1, 0]
    );
    assert_eq!(counts.count(PathId::default()), 0);
}

#[test]
fn a_configured_scheduler_is_told_all_that_the_one_behind_it_needs() {
    // A campaign talks to it, and the tests above to the scheduler itself.
    for (schedule, power) in [
        (Schedule::Explore, Power::Explore),
        (Schedule::Fast, Power::Fast),
    ] {
        let mut config = executions(1, 1);
        config.schedule = schedule;
        let mut configured = Configured::new(&config);
        let mut direct = Cycles::new(power, config.favored);
        configured.begin(MAP);
        direct.begin(MAP);
        let mut draws = Rng::from_seed(9);
        let mut selections = [(); 2].map(|()| Rng::from_seed(4));
        let mut unstable = Positions::new(MAP);
        let mut favored = Vec::new();
        for turn in 0..300 {
            if turn % 10 == 0 {
                let (cost, reached) = entry(&mut draws);
                let (candidate, trace) = (candidate(cost + 1), trace(reached));
                for scheduler in [&mut configured as &mut dyn Scheduler, &mut direct] {
                    scheduler.add(&candidate, &trace, &unstable).unwrap();
                }
            }
            if turn % 50 == 49 {
                let noisy = trace((0..5).map(|_| draw(&mut draws, MAP)));
                let mut changed = Positions::new(MAP);
                changed.add_differences(&noisy, &trace([])).unwrap();
                unstable.add_all(&changed).unwrap();
                configured.mark_unstable(&changed).unwrap();
                direct.mark_unstable(&changed).unwrap();
            }
            let seen = trace([draw(&mut draws, 3)]);
            configured.observe(&seen, &unstable).unwrap();
            direct.observe(&seen, &unstable).unwrap();
            let entries = NonZeroUsize::new(turn / 10 + 1).unwrap();
            let [one, other] = &mut selections;
            assert_eq!(
                configured.choose(entries, one),
                direct.choose(entries, other),
                "{schedule:?} in turn {turn}"
            );
            assert_eq!(configured.state(), direct.state());
            favored.push(direct.state().favored);
        }
        assert!(!favored.is_sorted(), "some entry stopped being the best");
    }
}

#[test]
fn a_place_in_the_cycle_that_is_not_in_the_queue_is_refused() {
    // What a checkpoint says after its only entry: the cycle, the two places and the
    // entry that catches up. A place can be the one after the last entry.
    let restore = |favored: usize, other: usize, behind: Option<u64>| {
        let mut writer = Writer::default();
        for number in [1; 7] {
            writer.number(number);
        }
        writer.number(1);
        writer.size(favored);
        writer.size(other);
        writer.option(behind);
        let bytes = writer.into_bytes();
        let mut cycles = Cycles::new(Power::Explore, false);
        let expected = Expected {
            map_len: MAP,
            parents: 1,
        };
        cycles.restore(&mut Reader::new(&bytes, "scheduler"), &expected)
    };
    for good in [(0, 0, None), (1, 1, None), (1, 0, Some(0))] {
        assert_eq!(restore(good.0, good.1, good.2), Ok(()), "{good:?}");
    }
    for wrong in [(2, 0, None), (0, 2, None), (0, 0, Some(1)), (0, 0, Some(2))] {
        let refused = Err(MementoError::Invalid { part: "scheduler" });
        assert_eq!(restore(wrong.0, wrong.1, wrong.2), refused, "{wrong:?}");
    }
}

#[test]
fn each_schedule_repeats_and_is_another_campaign() {
    let run = |config, step| {
        let clock = ManualClock::default();
        let target = SyntheticTarget::new()
            .stages(6, "FUZZ")
            .loops(b'/')
            .flickers(2)
            .times_out(|input| input.len() == 60)
            .takes(&clock, Duration::from_millis(step));
        let mut ports = Ports {
            clock,
            ..scheduled(ports(target, SEEDS, havoc()), &config)
        };
        campaign(&mut ports, &config).unwrap();
        let events = without_times(&ports.events.events);
        (events, ports.corpus.added, ports.findings.saved)
    };
    let mut stories = Vec::new();
    for schedule in [Schedule::Explore, Schedule::Fast, Schedule::Uniform] {
        for favored in [true, false] {
            for trim in [None, NonZeroU32::new(200)] {
                let mut config = executions(8, 20_000);
                config.schedule = schedule;
                config.favored = favored;
                config.trim = trim;
                assert!(config.is_deterministic());
                let story = run(config, 0);
                assert_eq!(story, run(config, 7), "the clock changes nothing");
                if favored || schedule != Schedule::Uniform {
                    assert!(!stories.contains(&story.0[1..].to_vec()));
                    stories.push(story.0[1..].to_vec());
                }
            }
        }
    }
    assert_eq!(stories.len(), 10);
}

/// @brief A target that needs 90 ms for an input of two bytes, and 1 ms for any
/// other.
struct SlowIfShort(SyntheticTarget);

impl Executor for SlowIfShort {
    type Error = <SyntheticTarget as Executor>::Error;

    /// @brief Asks the target.
    ///
    /// @return How many positions it reports.
    fn map_len(&self) -> usize {
        self.0.map_len()
    }

    /// @brief Runs the target and says how long it took.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives what the target gives.
    ///
    /// @return What the target gives, with another time.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, Self::Error> {
        let execution = self.0.run(input, trace)?;
        Ok(Execution {
            elapsed: Duration::from_millis(if input.len() == 2 { 90 } else { 1 }),
            ..execution
        })
    }

    /// @brief Gives the diagnostics of the target.
    ///
    /// @return The bytes.
    fn diagnostics(&self) -> &[u8] {
        self.0.diagnostics()
    }
}

#[test]
fn the_clock_decides_only_if_the_cost_is_a_time() {
    let mut config = executions(1, 1);
    config.cost = Cost::Time;
    assert!(config.is_deterministic(), "a uniform choice does not ask");
    for schedule in [Schedule::Explore, Schedule::Fast] {
        config.schedule = schedule;
        assert!(!config.is_deterministic());
    }

    // Two entries reach the same in the same way, and the short one is slow.
    let favored = |cost| {
        let mut config = executions(1, 10);
        config.schedule = Schedule::Explore;
        config.cost = cost;
        let executor = SlowIfShort(SyntheticTarget::new().stages(6, [0; 4]));
        let mut ports = scheduled(ports(executor, ["ab", "abcd"], havoc()), &config);
        config.budget = splicefuzz_engine::Budget::Executions(11);
        campaign(&mut ports, &config).unwrap();
        let Configured::Cycles(cycles) = &ports.scheduler else {
            panic!("it goes in cycles");
        };
        cycles.favored().unwrap().best(0)
    };
    assert_eq!(favored(Cost::Work), Some(0));
    assert_eq!(favored(Cost::Time), Some(1));
}

#[test]
fn some_cycles_are_told_with_their_numbers() {
    let mut config = executions(4, 30_000);
    config.schedule = Schedule::Explore;
    let target = SyntheticTarget::new().stages(6, "FUZZ").loops(b'/');
    let mut ports = scheduled(ports(target, SEEDS, havoc()), &config);
    let summary = campaign(&mut ports, &config).unwrap();
    let told: Vec<_> = ports
        .events
        .events
        .iter()
        .filter_map(|event| match event {
            Event::CycleStarted {
                cycle,
                executions,
                entries,
                favored,
            } => Some((*cycle, *executions, *entries, *favored)),
            _ => None,
        })
        .collect();
    assert_eq!(told[0], (1, 15, 3, told[0].3));
    for (number, (cycle, _, entries, favored)) in told.iter().enumerate() {
        assert_eq!(*cycle, 1 << number);
        assert!((1..=*entries).contains(favored));
    }
    assert!(told.is_sorted_by_key(|(_, executions, ..)| *executions));
    let last = told.last().unwrap().0;
    assert!((last..last * 2).contains(&summary.queue.cycle));
    assert!(summary.queue.favored > 0);
}
