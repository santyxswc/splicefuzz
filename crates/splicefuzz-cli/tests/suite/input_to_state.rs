/*
 * @file input_to_state.rs
 * @brief Campaigns that use what the target compares.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

//! @brief Campaigns that use what the target compares.

use std::fs;
use std::process::Output;

use serde_json::{Value, json};

use crate::campaign::{Place, all_rebuild, finish, send, start};
use crate::executors::tree;
use crate::support::{parse, stdout};

/// @brief One seed that is wrong for every roadblock.
const SEED: [(&str, &[u8]); 1] = [("a", b"AAAAAAAAAAAAAAAAAAAAAAAA")];

/// @brief Both switches.
const BOTH: &str = "--cmp --auto-dictionary";

/// @brief Most inputs of the stage for one entry, and most words.
const MOST_INPUTS: u64 = 128;

/// @brief Most words that a campaign learns.
const MOST_WORDS: u64 = 256;

/// @brief Runs a campaign on a program that reads its standard input.
///
/// @param place The directories.
///
/// @param options The options, separated by spaces.
///
/// @param program The test program.
///
/// @return What `splicefuzz` did.
fn run(place: &Place, options: &str, program: &str) -> Output {
    let mut command = place.guided(&format!("--max-len 48 {options}"));
    command.arg("--").arg(splicefuzz_e2e::program(program));
    finish(start(&mut command))
}

/// @brief Reads the words that a campaign saved.
///
/// @param place The campaign.
///
/// @return The text of the file, if there is one.
fn words(place: &Place) -> Option<String> {
    fs::read_to_string(place.out.join("splicefuzz/auto-dictionary")).ok()
}

/// @brief Finds the line of a summary that says what the comparisons were for.
///
/// @param text The summary.
///
/// @return What follows the name of the line.
fn compared(text: &str) -> Option<&str> {
    let mut lines = text.lines();
    lines.find_map(|line| line.strip_prefix("compared   "))
}

#[test]
fn a_campaign_with_comparisons_is_the_same_through_every_executor() {
    let alive = &["forkserver", "persistent"][..];
    for (program, options, code, others) in [
        (
            "magic-64-cmp",
            "--deterministic --cmp --auto-dictionary",
            1,
            &alive[..1],
        ),
        (
            "many-cases-cmp",
            "--deterministic --walk --cmp --auto-dictionary",
            1,
            &alive[..1],
        ),
        (
            "string-cmp",
            "--cost work --auto-dictionary",
            1,
            &alive[..1],
        ),
        (
            "fields-cmp",
            "--deterministic --cmp --auto-dictionary",
            1,
            alive,
        ),
        (
            "fields-cmp",
            "--cost work --trim --cmp --auto-dictionary",
            1,
            alive,
        ),
        (
            "fields-cmp",
            "--schedule uniform --cmp --auto-dictionary",
            1,
            alive,
        ),
        ("fields-cmp", "--deterministic --cmp", 1, alive),
        ("fields-cmp", "--deterministic --auto-dictionary", 0, alive),
    ] {
        let campaign = |executor: &str| {
            let place = Place::new(&format!("cmp-executors-{program}-{executor}"), &SEED);
            // Without the sandbox it starts thousands of processes faster.
            let options = format!(
                "{options} --quiet --seed 5 --budget 2000x --executor {executor} --sandbox off"
            );
            stdout(&run(&place, &options, program), code);
            assert!(all_rebuild(&place) > 1);
            tree(&place)
        };
        let expected = campaign("forkexec");
        for executor in ["forkexec"].iter().chain(others) {
            // The whole of it is too much to print.
            assert!(
                campaign(executor) == expected,
                "{program} {options} {executor}"
            );
        }
    }
}

#[test]
fn a_switch_is_told_everywhere() {
    for (given, comparisons, words) in [
        (BOTH, true, true),
        ("--auto-dictionary", false, true),
        ("--cmp", true, false),
        ("", false, false),
    ] {
        let place = Place::new("cmp-switches", &SEED);
        let options = format!("--quiet --seed 1 --budget 300x --deterministic {given}");
        let code = i32::from(!given.is_empty());
        let text = stdout(&run(&place, &options, "whole-word-cmp"), code);
        let line = compared(&text).unwrap();
        if given.is_empty() {
            assert_eq!(
                line,
                "nothing: neither --cmp nor --auto-dictionary was given"
            );
        } else {
            let learned = if words { "2 words" } else { "0 words" };
            assert!(
                line.ends_with(&format!(" from comparisons, {learned} learned")),
                "{text}"
            );
            assert_eq!(line.contains(": 0 inputs from "), !comparisons, "{text}");
        }
        let given = if given.is_empty() {
            String::new()
        } else {
            format!(" {given}")
        };
        let repeat = format!(
            "\nrepeat     --seed 1 --budget 300x --deterministic --schedule explore{given} --executor "
        );
        assert!(text.contains(&repeat), "{text}");
        let started = &place.events()[0]["mutations"];
        assert_eq!(started["comparisons"], comparisons);
        assert_eq!(started["auto_dictionary"], words);
        let name = |on| if on { "on" } else { "off" };
        let lines = format!(
            "\ncomparisons {}\nauto-dictionary {}\n",
            name(comparisons),
            name(words)
        );
        let parameters = fs::read_to_string(place.out.join("splicefuzz/parameters")).unwrap();
        assert!(parameters.contains(&lines), "{parameters}");
        assert_eq!(self::words(&place).is_some(), words);
    }
}

#[test]
fn of_a_switch_and_its_opposite_the_last_one_counts() {
    for (given, comparisons, words) in [
        (
            "--no-cmp --cmp --auto-dictionary --no-auto-dictionary",
            true,
            false,
        ),
        (
            "--cmp --no-cmp --no-auto-dictionary --auto-dictionary",
            false,
            true,
        ),
    ] {
        let place = Place::new("cmp-last", &SEED);
        let options = format!("--quiet --seed 1 --budget 20x --deterministic {given}");
        run(&place, &options, "whole-word-cmp");
        let started = &place.events()[0]["mutations"];
        assert_eq!(started["comparisons"], comparisons);
        assert_eq!(started["auto_dictionary"], words);
    }
}

#[test]
fn a_target_without_the_log_has_one_line_and_no_warning() {
    let options = "--seed 1 --budget 300x --deterministic --quiet";
    let place = Place::new("cmp-without", &SEED);
    let output = run(&place, options, "string");
    assert_eq!(output.stderr, b"");
    let text = stdout(&output, 0);
    assert_eq!(
        compared(&text),
        Some("nothing: the target was built without --cmp")
    );
    assert!(
        !text.contains(" --cmp ") && !text.contains("--auto"),
        "{text}"
    );
    assert_eq!(words(&place), None);
    let without = tree(&place);
    // The switches change nothing.
    let place = Place::new("cmp-without-switches", &SEED);
    stdout(&run(&place, &format!("{options} {BOTH}"), "string"), 0);
    let same = tree(&place) == without;
    assert!(same);

    let place = Place::new("cmp-without-json", &SEED);
    let summary = parse(&stdout(
        &run(&place, &format!("{options} {BOTH} --format json"), "string"),
        0,
    ));
    assert_eq!(summary.get("comparisons"), None);
    assert_eq!(summary["mutations"]["comparisons"], false);
    // A blind campaign does not ask, and says nothing.
    let place = Place::new("cmp-blind", &SEED);
    let text = stdout(
        &run(&place, &format!("{options} {BOTH} --blind"), "string-cmp"),
        0,
    );
    assert_eq!(compared(&text), None);
}

#[test]
fn the_words_of_a_target_can_be_given_to_another_campaign() {
    let place = Place::new("cmp-words", &SEED);
    let options = "--seed 1 --budget 100x --deterministic --quiet --auto-dictionary";
    run(&place, options, "whole-word-cmp");
    let text = words(&place).unwrap();
    assert_eq!(
        text,
        "# What the target compared its input with. The target chose it.\n\
         \"!DECILPS\"\n\"SPLICED!\"\n"
    );
    // The other one cannot tell anything, and needs the word.
    let other = Place::new("cmp-words-given", &SEED);
    let mut command = other.guided("--max-len 48 --seed 1 --budget 20000x --deterministic --quiet");
    command
        .arg("-x")
        .arg(place.out.join("splicefuzz/auto-dictionary"))
        .arg("--")
        .arg(splicefuzz_e2e::program("whole-word"));
    let text = stdout(&finish(start(&mut command)), 1);
    assert!(text.contains("\ndictionary 2 words\n"), "{text}");
}

#[test]
fn a_target_that_lies_about_its_comparisons_only_wastes_inputs() {
    // The harness fills the log with garbage, with a header that is wrong or that
    // promises too much, and writes in it from a thread that never ends.
    let seeds = [
        ("a", &b"g"[..]),
        ("b", b"f"),
        ("c", b"h"),
        ("d", b"v"),
        ("e", b"c"),
        ("f", b"z"),
        ("g", b"a"),
        ("h", b"r"),
        ("i", b"w"),
        ("j", b"n"),
    ];
    for executor in ["persistent", "forkserver", "forkexec"] {
        let place = Place::new(&format!("cmp-lies-{executor}"), &seeds);
        let options = format!(
            "--seed 1 --budget 2000x --deterministic --quiet --format json {BOTH} --executor {executor}"
        );
        let output = run(&place, &options, "hostile-log");
        let summary = parse(&stdout(&output, 0));
        assert_eq!(summary["executions"], 2000, "{summary}");
        assert_eq!(summary["findings"], json!([]), "{summary}");
        let number = |name: &str| summary["comparisons"][name].as_u64().unwrap();
        assert!(number("entries") > 0 && number("refused") > 0, "{summary}");
        assert!(number("inputs") <= number("entries") * MOST_INPUTS);
        assert!((1..=MOST_WORDS).contains(&number("words")), "{summary}");
        assert!(all_rebuild(&place) >= seeds.len());

        // What it chose is only text for a person, and for `-x`.
        let errors = String::from_utf8(output.stderr).unwrap();
        assert!(
            errors.contains("something that is no list of comparisons"),
            "{errors}"
        );
        let text = words(&place).unwrap();
        assert!(
            text.bytes()
                .all(|byte| byte == b'\n' || (b' '..=b'~').contains(&byte))
        );
        let again = Place::new(&format!("cmp-lies-again-{executor}"), &seeds);
        let options = "--seed 1 --budget 20x --deterministic --quiet --format json";
        let mut command = again.guided(options);
        command
            .arg("-x")
            .arg(place.out.join("splicefuzz/auto-dictionary"))
            .arg("--")
            .arg(splicefuzz_e2e::program("hostile-log"));
        let again = parse(&stdout(&finish(start(&mut command)), 0));
        let given = &again["mutations"]["dictionary_tokens"];
        assert_eq!(given.as_u64(), Some(number("words")));
    }
}

#[test]
fn a_campaign_that_is_stopped_saves_its_words_and_one_that_is_killed_has_no_part_of_them() {
    for (signal, saved) in [("INT", true), ("KILL", false)] {
        let place = Place::new(&format!("cmp-stopped-{signal}"), &SEED);
        let mut command = place.guided(&format!(
            "--max-len 48 --seed 1 --deterministic --quiet {BOTH}"
        ));
        command
            .arg("--")
            .arg(splicefuzz_e2e::program("whole-word-cmp"));
        let mut child = start(&mut command);
        // The word is learned before the entry is changed at random.
        place.wait_for("finding_saved", &mut child);
        send(&child, signal);
        let output = finish(child);
        assert_eq!(output.status.code(), saved.then_some(1));
        assert_eq!(words(&place).is_some(), saved);
        let own = fs::read_dir(place.out.join("splicefuzz")).unwrap();
        let left = own.filter(|entry| {
            let name = entry.as_ref().unwrap().file_name();
            name.as_encoded_bytes().starts_with(b".")
        });
        assert_eq!(left.count(), 0);
    }
}

#[test]
fn the_first_input_from_a_comparison_gets_through() {
    // Five runs of the seed, the one with the log, and then the input. A number is
    // tried in both byte orders.
    for (program, most) in [
        ("whole-word-cmp", 7),
        ("magic-32-cmp", 7),
        ("magic-64-cmp", 8),
        ("long-block-cmp", 7),
        ("string-cmp", 7),
        ("checksum-cmp", 9),
        // Each case is a new edge, so its input is run five times.
        ("many-cases-cmp", 6 + 5 * 2 * 40),
    ] {
        let place = Place::new(&format!("cmp-first-{program}"), &SEED);
        let options = "--seed 1 --budget 500x --deterministic --quiet --cmp";
        stdout(&run(&place, options, program), 1);
        let events = place.events();
        let found: Vec<&Value> = events
            .iter()
            .filter(|event| event["event"] == "finding_saved")
            .collect();
        let execution = found[0]["execution"].as_u64().unwrap();
        assert!(execution <= most, "{program} {execution}");
        let saved = place.saved();
        let crash = saved
            .iter()
            .find(|path| path.to_str().unwrap().contains("/crashes/"));
        let record = place.out.join("splicefuzz/lineage/crashes/000000");
        assert!(crash.is_some());
        let text = fs::read_to_string(record).unwrap();
        assert_eq!(text.matches("\noverwrite-bytes ").count(), 1, "{text}");
        assert_eq!(text.lines().count(), 3, "{text}");
    }
}
