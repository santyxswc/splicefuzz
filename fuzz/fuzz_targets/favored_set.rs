/*
 * @file favored_set.rs
 * @brief Fuzzes the set of the cheapest entries, and the order of the cycles.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Fuzzes the set of the cheapest entries, and the order of the cycles.
//!
//! Any bytes are a case: the first is the length of the map, and the rest are
//! steps. One adds an entry with a cost and a trace, and another one says that
//! some positions are unstable. After each step the set that is kept up to date has
//! to be the one that is computed from nothing. The same entries go to a
//! scheduler, whose choices have to be inside the queue, with an energy within its
//! bounds, and with no entry that waits for ever.

#![no_main]

use core::num::NonZeroUsize;

use libfuzzer_sys::fuzz_target;
use splicefuzz_core::coverage::{Buckets, Classified, Positions, Trace};
use splicefuzz_core::rng::Rng;
use splicefuzz_engine::{Candidate, Cycles, Favored, Power, Scheduler as _};

/// @brief An entry as the slow model keeps it.
struct Entry {
    /// @brief Its cost.
    cost: u64,
    /// @brief The counts of its trace.
    counts: Vec<u8>,
}

/// @brief Classifies counts.
///
/// @param counts The counts.
///
/// @return The trace.
fn classify(counts: &[u8]) -> Trace<Classified> {
    let mut trace = Trace::new();
    trace.reset(counts.len());
    trace.counts_mut().copy_from_slice(counts);
    trace.classify(&Buckets::Classic)
}

/// @brief Compares the set with the one that is computed from nothing.
///
/// @param favored The set.
///
/// @param entries Every entry, in order.
///
/// @param unstable Whether each position is unstable.
fn compare(favored: &Favored, entries: &[Entry], unstable: &[bool]) {
    let mut wins = vec![0_usize; entries.len()];
    let mut positions = 0;
    for (position, left_out) in unstable.iter().enumerate() {
        let best = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| !left_out && entry.counts[position] != 0)
            .min_by_key(|(_, entry)| entry.cost)
            .map(|(number, _)| number);
        assert_eq!(favored.best(position), best);
        if let Some(best) = best {
            wins[best] += 1;
            positions += 1;
        }
    }
    for (number, wins) in wins.iter().enumerate() {
        assert_eq!(favored.is_favored(number), *wins > 0);
    }
    let count = wins.iter().filter(|wins| **wins > 0).count();
    assert_eq!((favored.count(), favored.positions()), (count, positions));
}

fuzz_target!(|data: &[u8]| {
    let [len, steps @ ..] = data else {
        return;
    };
    let len = usize::from(len % 40) + 1;
    let mut favored = Favored::new(len);
    let mut cycles = [Power::Explore, Power::Fast].map(|power| Cycles::new(power, true));
    for cycles in &mut cycles {
        cycles.begin(len);
    }
    let mut entries: Vec<Entry> = Vec::new();
    let mut left_out = vec![false; len];
    let mut unstable = Positions::new(len);
    for step in steps.chunks_exact(len + 2) {
        let [kind, cost, counts @ ..] = step else {
            return;
        };
        let trace = classify(counts);
        if *kind >= 0xe0 {
            let mut changed = Positions::new(len);
            changed
                .add_differences(&trace, &classify(&vec![0; len]))
                .unwrap();
            unstable.add_all(&changed).unwrap();
            for (left_out, count) in left_out.iter_mut().zip(counts) {
                *left_out |= *count != 0;
            }
            favored.forget(&changed).unwrap();
            for cycles in &mut cycles {
                cycles.mark_unstable(&changed).unwrap();
            }
        } else {
            let candidate = Candidate {
                len: 1,
                effort: u64::from(*cost) + 1,
                reached: usize::from(*kind),
                depth: u32::from(*kind),
            };
            favored.add(candidate.cost(), &trace, &unstable).unwrap();
            for cycles in &mut cycles {
                cycles.add(&candidate, &trace, &unstable).unwrap();
                cycles.observe(&trace, &unstable).unwrap();
            }
            entries.push(Entry {
                cost: candidate.cost(),
                counts: counts.to_vec(),
            });
        }
        compare(&favored, &entries, &left_out);
    }

    let Some(parents) = NonZeroUsize::new(entries.len()) else {
        return;
    };
    for cycles in &mut cycles {
        assert_eq!(cycles.favored(), Some(&favored));
        let mut rng = Rng::from_seed(1);
        let mut last = vec![0; entries.len()];
        for _ in 0..200 {
            let choice = cycles.choose(parents, &mut rng);
            let energy = choice.energy.get();
            assert!((Cycles::MIN_ENERGY..=Cycles::MAX_ENERGY).contains(&energy));
            let cycle = cycles.state().cycle;
            assert!(last[choice.position] < cycle, "one turn in a cycle");
            last[choice.position] = cycle;
            let limit = u64::from(Cycles::MAX_SKIPPED) + 1;
            assert!(last.iter().all(|last| cycle - last <= limit));
        }
    }
});
