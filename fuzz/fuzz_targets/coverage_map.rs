/*
 * @file coverage_map.rs
 * @brief Fuzzes the traces, the map of what was seen and the unstable positions.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Fuzzes the traces, the map of what was seen and the unstable positions.
//!
//! The target of a campaign can write any count, so any bytes are a case: the
//! first two are the table and the length of the map, and the rest are steps,
//! each with a trace. A slow model that looks at one byte at a time has to agree
//! with every answer. Besides that it asserts that nothing is new the second
//! time, that an unstable position is never new, and that a trace of another
//! length is refused and changes nothing.

#![no_main]

use libfuzzer_sys::fuzz_target;
use splicefuzz_core::coverage::{
    Buckets, Classified, LengthMismatch, Novelty, Positions, Raw, Seen, Trace,
};

/// @brief What the words have to agree with.
struct Model {
    /// @brief The bits that were seen at each position.
    seen: Vec<u8>,
    /// @brief Whether each position is unstable.
    unstable: Vec<bool>,
}

impl Model {
    /// @brief Judges a trace one byte at a time.
    ///
    /// @param trace The trace.
    ///
    /// @return How new it is.
    fn judge(&self, trace: &Trace<Classified>) -> Novelty {
        let mut novelty = Novelty::Nothing;
        for (position, bits) in trace.bits().iter().enumerate() {
            let seen = self.seen[position];
            if self.unstable[position] || bits & !seen == 0 {
                continue;
            }
            novelty = novelty.max(if seen == 0 {
                Novelty::NewPosition
            } else {
                Novelty::NewBucket
            });
        }
        novelty
    }

    /// @brief Adds a trace.
    ///
    /// @param trace The trace.
    fn merge(&mut self, trace: &Trace<Classified>) {
        for (position, bits) in trace.bits().iter().enumerate() {
            if !self.unstable[position] {
                self.seen[position] |= bits;
            }
        }
    }
}

/// @brief Classifies counts and checks each bit.
///
/// @param raw A buffer.
///
/// @param counts The counts.
///
/// @param buckets The table.
///
/// @return The trace.
fn classify(mut raw: Trace<Raw>, counts: &[u8], buckets: Buckets) -> Trace<Classified> {
    raw.reset(counts.len());
    assert_eq!(raw.reached(), 0);
    raw.counts_mut().copy_from_slice(counts);
    let trace = raw.classify(&buckets);
    assert_eq!(trace.len(), counts.len());
    for (bits, count) in trace.bits().iter().zip(counts) {
        assert_eq!(bits.count_ones(), u32::from(*count != 0));
        assert_eq!(*bits, buckets.bit(*count));
    }
    trace
}

/// @brief Checks that a trace of another length is refused.
///
/// @param seen The map.
///
/// @param unstable The unstable positions.
///
/// @param trace The trace.
fn refused(seen: &mut Seen, unstable: &mut Positions, trace: &Trace<Classified>) {
    let before = (seen.clone(), unstable.clone());
    let error = LengthMismatch {
        expected: seen.map_len(),
        found: trace.len(),
    };
    assert_eq!(seen.judge(trace, unstable), Err(error));
    assert_eq!(seen.merge(trace, unstable), Err(error));
    assert_eq!(unstable.add_differences(trace, trace), Err(error));
    assert_eq!(unstable.count_with(trace), Err(error));
    assert_eq!((&*seen, &*unstable), (&before.0, &before.1));
}

fuzz_target!(|data: &[u8]| {
    let [table, len, steps @ ..] = data else {
        return;
    };
    let buckets = Buckets::ALL[usize::from(table % 2)];
    let len = usize::from(*len);
    let mut seen = Seen::new(len);
    let mut unstable = Positions::new(len);
    let mut model = Model {
        seen: vec![0; len],
        unstable: vec![false; len],
    };
    let mut raw = Trace::new();
    let mut last = Trace::new().classify(&buckets);

    // A step is a byte that says what to do, and a trace. The end can be short.
    for step in steps.chunks(len + 1) {
        let (action, counts) = (step[0], &step[1..]);
        let trace = classify(raw, counts, buckets);
        if trace.len() != len {
            refused(&mut seen, &mut unstable, &trace);
            raw = trace.recycle();
            continue;
        }
        if action % 4 == 0 && last.len() == len {
            // The two are runs of one input.
            unstable.add_differences(&last, &trace).unwrap();
            for (position, mark) in model.unstable.iter_mut().enumerate() {
                *mark |= last.bits()[position] != trace.bits()[position];
                assert_eq!(unstable.contains(position), *mark);
            }
            let marked = model.unstable.iter().filter(|mark| **mark).count();
            assert_eq!(unstable.count(), marked);
        }
        let expected = model.judge(&trace);
        assert_eq!(seen.judge(&trace, &unstable), Ok(expected));
        if action % 4 != 1 {
            assert_eq!(seen.merge(&trace, &unstable), Ok(expected));
            model.merge(&trace);
            assert_eq!(seen.judge(&trace, &unstable), Ok(Novelty::Nothing));
        }
        let positions = model.seen.iter().filter(|bits| **bits != 0).count();
        assert_eq!(seen.positions(), positions);

        // The buffers change places, as in a campaign.
        raw = std::mem::replace(&mut last, trace).recycle();
        assert!(raw.is_empty());
    }
});
