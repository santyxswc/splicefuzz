/*
 * @file comparisons.rs
 * @brief What a campaign makes of what the target compares.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

//! @brief What a campaign makes of what the target compares.

use splicefuzz_core::comparison::{
    Comparison, Comparisons, Kind, LogError, OPERAND_LEN, Operand, Site, Width,
};
use splicefuzz_core::coverage::Trace;
use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_core::mutation::{CarriedBytes, MutationOp};
use splicefuzz_engine::{
    CampaignConfig, CampaignError, ComparisonLog, Executor as _, Mutations, Stage, campaign,
};
use splicefuzz_mutators::{ComparisonLimits, ComparisonWork, InputToState};
use splicefuzz_synthetic::SyntheticTarget;

use crate::mutations::{Bench, all_rebuild, defaults, dictionary, shipped, turn};

/// @brief A number that no random change writes.
const MAGIC: u64 = 0x5afe_c0de_1234_fedc;

/// @brief An integer whose first operand may be a constant.
///
/// @param width Its size.
///
/// @param is_first_constant Whether it is.
///
/// @return The kind.
const fn integer(width: Width, is_first_constant: bool) -> Kind {
    Kind::Integer {
        width,
        is_first_constant,
    }
}

/// @brief A string without a limit.
const TEXT: Kind = Kind::Text {
    limit: None,
    ignores_case: false,
};

/// @brief Makes a comparison. An operand that is too long is cut.
///
/// @param kind Its kind.
///
/// @param first The first operand.
///
/// @param second The second one.
///
/// @return The comparison.
fn compared(kind: Kind, first: &[u8], second: &[u8]) -> Comparison {
    let operand = |bytes: &[u8]| {
        let kept = &bytes[..bytes.len().min(OPERAND_LEN)];
        Operand::new(kept, kept.len() < bytes.len()).unwrap()
    };
    let site = Site {
        module: 0,
        offset: 1,
    };
    Comparison {
        site,
        kind,
        first: operand(first),
        second: operand(second),
    }
}

/// @brief Makes a log.
///
/// @param list The comparisons.
///
/// @return The log, with nothing dropped.
fn log(list: Vec<Comparison>) -> ComparisonLog {
    ComparisonLog::Read(Comparisons {
        list,
        ..Comparisons::default()
    })
}

/// @brief A target that compares its input with a word and a number.
///
/// @param input The input.
///
/// @return What it compares.
pub fn words(input: &[u8]) -> ComparisonLog {
    let mut list = vec![compared(TEXT, input, b"FUZZ/key")];
    if let Some(start) = input.first_chunk::<4>() {
        list.push(compared(
            integer(Width::Four, true),
            &0x1122_3344_u32.to_ne_bytes(),
            start,
        ));
    }
    log(list)
}

/// @brief A target that takes eight bytes from the fourth one on as a number.
///
/// @param input The input.
///
/// @return What it compares: nothing if the input is too short.
fn magic(input: &[u8]) -> ComparisonLog {
    let field = input.get(4..12).map(|field| {
        compared(
            integer(Width::Eight, true),
            &MAGIC.to_ne_bytes(),
            &u64::from_be_bytes(field.try_into().unwrap()).to_ne_bytes(),
        )
    });
    log(field.into_iter().collect())
}

/// @brief The target of [`magic`], which crashes with the right number. That one
/// starts with a `Z`, so the crash reaches something new.
///
/// @return The target.
fn magic_target() -> SyntheticTarget {
    SyntheticTarget::new()
        .loops(b'/')
        .loops(b'Z')
        .crashes(11, |input| input.get(4..12) == Some(&MAGIC.to_be_bytes()))
        .compares(magic)
}

/// @brief A configuration with one use of the comparisons, or both, that leaves the
/// seeds as they are.
///
/// @param budget How many executions it has.
///
/// @param comparisons Whether the values are replaced.
///
/// @param auto_dictionary Whether words are learned.
///
/// @return The configuration.
fn using(budget: u64, comparisons: bool, auto_dictionary: bool) -> CampaignConfig {
    let mut config = defaults(1, budget);
    config.trim = None;
    config.mutations = Mutations {
        comparisons,
        auto_dictionary,
        ..config.mutations
    };
    config
}

/// @brief Gives a stage one log about an entry.
///
/// @param stage The stage.
///
/// @param entry The entry.
///
/// @param log The log.
///
/// @return Where each input that it makes was written, and what.
fn made(stage: &mut InputToState, entry: &[u8], log: &ComparisonLog) -> Vec<(u32, Vec<u8>)> {
    let mut bench = Bench::new(stage.clone(), &[entry]);
    bench.stage.begin(&turn(0, false), entry);
    assert!(bench.stage.wants_comparisons());
    bench.stage.compared(entry, log);
    assert!(!bench.stage.wants_comparisons());
    let inputs = bench.rest(entry);
    *stage = bench.stage;
    inputs
        .into_iter()
        .map(|(input, ops)| {
            let [MutationOp::OverwriteBytes { offset, bytes }] = &ops[..] else {
                panic!("{ops:?}");
            };
            assert_eq!(input.len(), entry.len());
            (*offset, bytes.as_slice().to_vec())
        })
        .collect()
}

/// @brief A stage that only replaces values, with the usual limits.
///
/// @return The stage.
fn replacing() -> InputToState {
    let limits = ComparisonLimits::default();
    InputToState::new(limits, true, false, &dictionary(&[]))
}

/// @brief A stage that only learns.
///
/// @param words Most words.
///
/// @return The stage.
fn learning(words: usize) -> InputToState {
    let limits = ComparisonLimits {
        words,
        ..ComparisonLimits::default()
    };
    InputToState::new(limits, false, true, &dictionary(&[b"known"]))
}

/// @brief Gives the words of a stage.
///
/// @param stage The stage.
///
/// @return They, in their order.
fn learned(stage: &InputToState) -> Vec<&[u8]> {
    stage.learned().iter().map(CarriedBytes::as_slice).collect()
}

#[test]
fn a_number_that_is_compared_at_once_is_found_by_its_first_turn() {
    let config = using(20_000, true, false);
    let nothing = dictionary(&[]);
    let mut ports = shipped(magic_target(), &["GET /index.html"], &config, &nothing);
    campaign(&mut ports, &config).unwrap();
    let found = &ports.findings.saved[0];
    // The run with the log, and then the first input of the stage.
    let armed = ports.executor.armed_calls();
    assert_eq!(found.execution, armed[0] + 1);
    assert_eq!(found.input, b"GET Z\xfe\xc0\xde\x12\x34\xfe\xdctml");
    let Lineage::Derived { parent, ops } = &found.lineage else {
        panic!("it is made from the seed");
    };
    assert_eq!(*parent, EntryId::new(0));
    assert!(
        matches!(&ops[..], [MutationOp::OverwriteBytes { offset: 4, .. }]),
        "{ops:?}"
    );
    all_rebuild(&ports, 1);
    // Once for each entry that had a turn, and never for another input.
    let entries = ports.corpus.added.len() + 1;
    assert!((2..=entries).contains(&armed.len()), "{armed:?}");
    let work = ports.stages.comparing().unwrap().work();
    assert_eq!(work.entries, u64::try_from(armed.len()).unwrap());
    assert!(work.inputs > 0);

    // Nothing else finds it, and then nothing is asked.
    let config = using(20_000, false, false);
    let mut ports = shipped(magic_target(), &["GET /index.html"], &config, &nothing);
    campaign(&mut ports, &config).unwrap();
    assert_eq!(ports.findings.saved.len(), 0);
    assert_eq!(ports.executor.armed_calls(), []);
    assert!(ports.stages.comparing().is_none());
}

#[test]
fn a_word_of_the_target_is_learned_for_the_random_mutations() {
    // It is not in the place where the target looks for it, so only a mutation that
    // writes the word somewhere else finds it.
    let target = || {
        SyntheticTarget::new()
            .loops(b'/')
            .crashes(6, |input| input.ends_with(b"sesame"))
            .compares(|_| log(vec![compared(TEXT, b"nowhere", b"sesame")]))
    };
    let nothing = dictionary(&[]);
    for (learns, found) in [(true, true), (false, false)] {
        let config = using(20_000, false, learns);
        let mut ports = shipped(target(), &["open"], &config, &nothing);
        campaign(&mut ports, &config).unwrap();
        assert_eq!(!ports.findings.saved.is_empty(), found);
        all_rebuild(&ports, 1);
    }
}

#[test]
fn a_target_that_cannot_tell_has_the_same_campaign_as_before() {
    let target = || SyntheticTarget::new().stages(6, "FUZZ").loops(b'/');
    let run = |config: CampaignConfig| {
        let mut ports = shipped(target(), &["GET /"], &config, &dictionary(&[]));
        campaign(&mut ports, &config).unwrap();
        assert_eq!(ports.executor.armed_calls(), []);
        (ports.corpus.added, ports.findings.saved)
    };
    let same = run(using(5000, true, true)) == run(using(5000, false, false));
    assert!(same);
}

#[test]
fn a_target_that_says_later_that_it_cannot_tell_is_asked_once() {
    let target = SyntheticTarget::new()
        .loops(b'/')
        .compares(|_| ComparisonLog::Unsupported);
    let config = using(3000, true, true);
    let mut ports = shipped(target, &["GET /"], &config, &dictionary(&[]));
    campaign(&mut ports, &config).unwrap();
    assert_ne!(ports.corpus.added.len(), 0);
    assert_eq!(ports.executor.armed_calls().len(), 1);
}

#[test]
fn the_run_with_the_log_is_an_execution_of_the_budget() {
    let config = using(100, true, true);
    let mut ports = shipped(magic_target(), &["GET /"], &config, &dictionary(&[]));
    campaign(&mut ports, &config).unwrap();
    let armed = ports.executor.armed_calls()[0];
    // A campaign that ends with that run, and one that ends before.
    for (budget, asked) in [(armed, 1), (armed - 1, 0)] {
        let config = using(budget, true, true);
        let mut ports = shipped(magic_target(), &["GET /"], &config, &dictionary(&[]));
        let summary = campaign(&mut ports, &config).unwrap();
        assert_eq!(summary.executions, budget);
        assert_eq!(ports.executor.calls(), budget);
        assert_eq!(ports.executor.armed_calls().len(), asked);
    }
}

#[test]
fn an_entry_that_crashes_when_it_is_asked_is_a_finding() {
    use std::cell::Cell;
    thread_local! {
        /// @brief Whether the log was wanted once.
        static ASKED: Cell<bool> = const { Cell::new(false) };
    }
    // It crashes from the first question on.
    let target = SyntheticTarget::new()
        .loops(b'/')
        .crashes(11, |_| ASKED.get())
        .compares(|_| {
            ASKED.set(true);
            log(vec![compared(TEXT, b"GET", b"sesame")])
        });
    let config = using(200, true, true);
    let mut ports = shipped(target, &["GET /"], &config, &dictionary(&[]));
    campaign(&mut ports, &config).unwrap();
    let found = &ports.findings.saved[0];
    assert_eq!(found.input, ports.corpus.bytes(EntryId::new(0)));
    assert_eq!(
        found.lineage,
        Lineage::Derived {
            parent: EntryId::new(0),
            ops: Vec::new()
        }
    );
    // What it compared before it died is not used.
    let comparing = ports.stages.comparing().unwrap();
    assert_eq!(comparing.work(), ComparisonWork::default());
    assert_eq!(learned(comparing), [b""; 0]);
}

#[test]
fn an_executor_that_fails_is_not_asked_any_more() {
    let config = using(3000, true, true);
    let mut ports = shipped(magic_target(), &["GET /"], &config, &dictionary(&[]));
    campaign(&mut ports, &config).unwrap();
    let armed = ports.executor.armed_calls()[0];
    let target = magic_target().fails_at(armed);
    let mut ports = shipped(target, &["GET /"], &config, &dictionary(&[]));
    let error = campaign(&mut ports, &config).unwrap_err();
    assert!(
        matches!(error, CampaignError::Executor { execution, .. } if execution == armed),
        "{error}"
    );
    ports.executor.run(b"", &mut Trace::new()).unwrap();
    assert_eq!(ports.executor.armed_calls().len(), 0);
}

#[test]
fn a_number_is_looked_for_in_both_orders_and_directions() {
    let (one, other) = (0x0102_0304_u32, 0xa1a2_a3a4_u32);
    let pair = compared(
        integer(Width::Four, false),
        &one.to_ne_bytes(),
        &other.to_ne_bytes(),
    );
    for (found, written) in [(one, other), (other, one)] {
        let entry = [&b"--"[..], &found.to_be_bytes()].concat();
        let inputs = made(&mut replacing(), &entry, &log(vec![pair]));
        assert_eq!(inputs, [(2, written.to_be_bytes().to_vec())]);
        let entry = [&found.to_le_bytes()[..], b"--"].concat();
        let inputs = made(&mut replacing(), &entry, &log(vec![pair]));
        assert_eq!(inputs, [(0, written.to_le_bytes().to_vec())]);
    }
    // Only with its size, and only as it is.
    let entry = [&0x0304_u16.to_be_bytes()[..], &(one + 1).to_be_bytes()].concat();
    assert_eq!(made(&mut replacing(), &entry, &log(vec![pair])), []);
    // Equal operands have nothing to replace.
    let equal = compared(TEXT, b"abc", b"abc");
    assert_eq!(made(&mut replacing(), b"abc", &log(vec![equal])), []);
}

#[test]
fn a_case_of_a_switch_replaces_the_number_that_was_compared() {
    let case = |case: u16| {
        let width = Width::Two;
        let kind = Kind::Case { width };
        compared(kind, &case.to_ne_bytes(), &0x4142_u16.to_ne_bytes())
    };
    let inputs = made(
        &mut replacing(),
        b"..AB..",
        &log(vec![case(0x5859), case(0x5a5b)]),
    );
    assert_eq!(inputs, [(2, b"XY".to_vec()), (2, b"Z[".to_vec())]);
}

#[test]
fn a_string_is_written_with_an_end() {
    let limited = |limit| Kind::Text {
        limit: Some(limit),
        ignores_case: false,
    };
    for (kind, entry, inside, expected) in [
        // The byte after the old one comes after the new one too, or a zero does.
        (
            TEXT,
            &b"name=xx;y"[..],
            &b"xx"[..],
            &[&b"abc;"[..], b"abc\0"][..],
        ),
        (TEXT, b"name=xxxxxx\n", b"xxxxxx", &[b"abc\n", b"abc\0"]),
        // An input that ended there gets a zero, or nothing if it is as long.
        (TEXT, b"name=xxxxxx", b"xxxxxx", &[b"abc\0"]),
        (TEXT, b"name=xxx", b"xxx", &[b"abc"]),
        // As much as is compared needs no end.
        (limited(3), b"name=pqrstu", b"pqr", &[b"abc"]),
        (limited(4), b"name=pqrstu", b"pqrs", &[b"abct", b"abc\0"]),
        // One that does not fit is left to the words.
        (TEXT, b"name=xx", b"xx", &[]),
        (TEXT, b"name=", b"", &[]),
    ] {
        let pair = compared(kind, inside, b"abc");
        let inputs = made(&mut replacing(), entry, &log(vec![pair]));
        let expected: Vec<_> = expected.iter().map(|bytes| (5, bytes.to_vec())).collect();
        assert_eq!(inputs, expected, "{entry:?}");
    }
    // Of a long one, what the log has is written.
    let pair = compared(TEXT, b"xxxxxxxx", &[b'y'; 40]);
    let entry = [b'x'; 8].into_iter().chain([b'.'; 40]);
    let inputs = made(
        &mut replacing(),
        &entry.collect::<Vec<_>>(),
        &log(vec![pair]),
    );
    assert_eq!(inputs, [(0, vec![b'y'; 32])]);
}

#[test]
fn a_block_is_replaced_by_one_of_the_same_length() {
    let kind = Kind::Memory { len: 6 };
    let pair = compared(kind, b"secret", b"abcdef");
    let inputs = made(&mut replacing(), b"[abcdef]", &log(vec![pair]));
    assert_eq!(inputs, [(1, b"secret".to_vec())]);
}

#[test]
fn what_is_everywhere_does_not_push_out_the_rest() {
    let limits = ComparisonLimits {
        inputs: 8,
        trivial_inputs: 3,
        places: 3,
        ..ComparisonLimits::default()
    };
    let mut stage = InputToState::new(limits, true, false, &dictionary(&[]));
    let byte = |value| compared(integer(Width::One, false), &[value], &[0]);
    let small = compared(
        integer(Width::Four, false),
        &7_u32.to_ne_bytes(),
        &9_u32.to_ne_bytes(),
    );
    let block = Kind::Memory { len: 2 };
    let telling = |first: &[u8], second: &[u8]| compared(block, first, second);
    let mut list: Vec<_> = (1..100).map(byte).collect();
    list.push(small);
    list.push(telling(b"ab", b"xy"));
    list.push(telling(b"cd", b"zt"));
    let mut entry = b"ababab.cd.".to_vec();
    entry.extend_from_slice(&7_u32.to_le_bytes());
    entry.extend_from_slice(&[0; 9]);
    let inputs = made(&mut stage, &entry, &log(list));
    let offsets: Vec<_> = inputs.iter().map(|(offset, _)| *offset).collect();
    // Each of the two gets its first place, then the other ones of the first: the last
    // and the second. The number comes after them, and then three of the bytes.
    assert_eq!(&offsets[..5], [0, 7, 4, 2, 10]);
    assert_eq!(inputs.len(), 8);
    assert!(inputs[5..].iter().all(|(_, bytes)| bytes.len() == 1));
    // An input is made once, however many comparisons ask for it.
    let twice = vec![telling(b"ab", b"xy"), telling(b"ab", b"xy")];
    let inputs = made(&mut replacing(), b"ab.", &log(twice));
    assert_eq!(inputs.len(), 1);
}

#[test]
fn an_entry_that_is_long_or_had_its_turn_is_not_asked() {
    let mut stage = replacing();
    let longest = ComparisonLimits::default().entry_len;
    for (len, earlier, wants) in [
        (longest, 0, true),
        (longest + 1, 0, false),
        (longest, 1, false),
        (0, 0, false),
    ] {
        stage.begin(&turn(earlier, false), &vec![b'a'; len]);
        assert_eq!(stage.wants_comparisons(), wants, "{len} {earlier}");
    }
}

#[test]
fn a_target_that_lies_wastes_the_inputs_of_the_stage_and_nothing_else() {
    // As many records as a log has, of what is in the input in most places, with
    // operands that are never the same.
    let list = (0..4096_u32).map(|number| {
        let other = number.wrapping_mul(0x9e37_79b1).to_ne_bytes();
        match number % 4 {
            0 => compared(integer(Width::Four, true), &other, b"AAAA"),
            1 => compared(integer(Width::One, false), &other[..1], b"A"),
            2 => compared(TEXT, &[&other[..], &[b'A'; 40]].concat(), b"A"),
            _ => compared(Kind::Memory { len: u64::MAX }, &other, b"AAAA"),
        }
    });
    let lies = log(list.collect());
    let limits = ComparisonLimits::default();
    let mut stage = InputToState::new(limits, true, true, &dictionary(&[]));
    for entries in 1..=3 {
        let inputs = made(&mut stage, &[b'A'; 8192], &lies);
        assert_eq!(inputs.len(), limits.inputs);
        assert_eq!(stage.learned().len(), limits.words);
        assert_eq!(stage.work().entries, entries);
    }
    assert!(learned(&stage).iter().all(|word| word.len() <= OPERAND_LEN));

    // And what is no log at all gives nothing.
    let refused = ComparisonLog::Refused(LogError::Magic);
    assert_eq!(made(&mut stage, b"AAAA", &refused), []);
    assert_eq!(stage.work().refused, 1);
}

#[test]
fn an_address_is_not_written() {
    let address = 0x5555_5555_4000_u64;
    let pair = |is_first_constant| {
        compared(
            integer(Width::Eight, is_first_constant),
            &address.to_ne_bytes(),
            b"ABCDEFGH",
        )
    };
    assert_eq!(
        made(&mut replacing(), b"ABCDEFGH", &log(vec![pair(false)])),
        []
    );
    // A constant is none, whatever it looks like.
    let inputs = made(&mut replacing(), b"ABCDEFGH", &log(vec![pair(true)]));
    assert_eq!(inputs, [(0, address.to_ne_bytes().to_vec())]);
    // What is compared with a constant can be one.
    let variable = compared(
        integer(Width::Eight, true),
        b"ABCDEFGH",
        &address.to_ne_bytes(),
    );
    assert_eq!(
        made(&mut replacing(), b"ABCDEFGH", &log(vec![variable])),
        []
    );
}

#[test]
fn constants_and_what_is_not_in_the_input_become_words() {
    let mut stage = learning(256);
    let number = 0x1122_3344_u32;
    let list = vec![
        compared(integer(Width::Four, true), &number.to_be_bytes(), b"abcd"),
        // Nobody says which one is the constant.
        compared(integer(Width::Four, false), b"WXYZ", b"abcd"),
        // A limit, and what is one byte.
        compared(
            integer(Width::Four, true),
            &0x0fa1_u32.to_ne_bytes(),
            b"abcd",
        ),
        compared(integer(Width::One, true), b"x", b"a"),
        compared(Kind::Case { width: Width::Two }, b"OK", b"ab"),
        compared(Kind::Memory { len: 6 }, b"secret", b"abcdef"),
        compared(TEXT, b"abcdef", b"known"),
        compared(TEXT, b"secret", b"sesame"),
        // What the log does not have whole is not a word.
        compared(TEXT, &[b'y'; 33], b"abcdef"),
        compared(TEXT, b"", b"abcdef"),
    ];
    assert_eq!(made(&mut stage, b"abcdef", &log(list.clone())), []);
    let expected: [&[u8]; 6] = [
        b"\x44\x33\x22\x11",
        b"\x11\x22\x33\x44",
        b"KO",
        b"OK",
        b"secret",
        b"sesame",
    ];
    assert_eq!(learned(&stage), expected);
    // The same ones are not learned again.
    made(&mut stage, b"abcdef", &log(list));
    assert_eq!(stage.learned().len(), 6);
}

#[test]
fn a_target_is_not_asked_for_words_when_there_are_enough() {
    let mut stage = learning(2);
    let list = [&b"first"[..], b"second", b"third"];
    let list = list.map(|word| compared(TEXT, b"abcdef", word)).to_vec();
    made(&mut stage, b"abcdef", &log(list));
    assert_eq!(learned(&stage), [&b"first"[..], b"second"]);
    stage.begin(&turn(0, false), b"another");
    assert!(!stage.wants_comparisons());
}
