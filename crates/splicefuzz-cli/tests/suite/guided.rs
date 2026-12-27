/*
 * @file guided.rs
 * @brief Campaigns that look at what the target reaches.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Campaigns that look at what the target reaches.

use std::fs;

use serde_json::json;

use crate::campaign::{Place, all_rebuild, finish, list, on, start};
use crate::support::{complaint, parse, stdout};

/// @brief One seed that keeps the programs from ending with a signal.
const SEED: [(&str, &[u8]); 1] = [("a", b"AAAAAAAA")];

/// @brief A campaign on a program that reads its standard input.
///
/// @param place The directories.
///
/// @param options The options, separated by spaces.
///
/// @param program The test program and its arguments.
///
/// @param code The exit code it must have.
///
/// @return The standard output and the standard error.
fn run(place: &Place, options: &str, program: &[&str], code: i32) -> (String, String) {
    let mut command = place.guided(options);
    command.arg("--").arg(splicefuzz_e2e::program(program[0]));
    command.args(&program[1..]);
    let output = finish(start(&mut command));
    let text = stdout(&output, code);
    (text, String::from_utf8(output.stderr).unwrap())
}

#[test]
fn an_input_that_reaches_a_new_edge_is_kept_and_can_be_rebuilt() {
    let place = Place::new("guided-entries", &SEED);
    let options = "--seed 9 --budget 1500x --deterministic --max-len 48 --format json";
    let (text, errors) = run(&place, options, &["magic-bytes"], 0);
    let summary = parse(&text);
    let entries = list(&place.out.join("queue")).len();
    assert!(entries > 1, "{text}");
    assert_eq!(summary["coverage"]["entries"], entries);
    let guards = summary["guards"]["announced"].as_u64().unwrap();
    assert_eq!(summary["coverage"]["map_len"], guards + 1);
    assert_eq!(
        summary["guards"],
        json!({"announced": guards, "late": 0, "all_placed": true})
    );
    assert_eq!(summary["warnings"], json!([]));
    assert_eq!(summary["coverage"]["stability_permille"], 1000);
    let line = format!(
        "1 seed in the queue, {} positions in the map, forkserver executor\n",
        guards + 1
    );
    assert!(errors.contains(&line), "{errors}");
    assert_eq!(all_rebuild(&place), entries);

    let events = place.events();
    let added = events
        .iter()
        .filter(|event| event["event"] == "entry_added");
    assert_eq!(added.count(), entries - 1);
    let parameters = fs::read_to_string(place.out.join("splicefuzz/parameters")).unwrap();
    assert!(
        parameters.contains("\ncoverage edges\nmax-edges 1048576\nbuckets classic\n"),
        "{parameters}"
    );
}

#[test]
fn the_same_seed_leaves_the_same_tree_with_coverage() {
    // The first program has entries that come from other entries, and the second
    // one has crashes of two kinds and no other entry than the trimmed seed.
    for (program, options, code) in [
        ("magic-bytes", "--budget 1500x --max-len 48", 0),
        (
            "planted-coverage",
            "--budget 600x --max-findings 20 --trim",
            1,
        ),
    ] {
        let tree = |name: &str, seed: u32| {
            let place = Place::new(&format!("guided-same-{program}-{name}"), &SEED);
            let mut command =
                place.guided(&format!("--deterministic --quiet --seed {seed} {options}"));
            if program == "magic-bytes" {
                command.arg("--").arg(splicefuzz_e2e::program(program));
            } else {
                on(&mut command, program);
            }
            stdout(&finish(start(&mut command)), code);
            let grows = list(&place.out.join("queue")).len() > 1;
            assert!(grows, "{program}");
            place.tree()
        };
        let first = tree("first", 9);
        assert_eq!(first, tree("second", 9), "{program}");
        assert_ne!(first, tree("other", 10), "{program}");
    }
}

#[test]
fn a_target_without_instrumentation_is_refused_and_both_ways_out_are_named() {
    let place = Place::new("guided-plain", &SEED);
    let mut command = place.guided("--budget 10x");
    let line = complaint(&finish(start(on(&mut command, "echo-input"))), 3);
    assert!(line.contains("splicefuzz cc"), "{line}");
    assert!(line.ends_with("--blind"), "{line}");
    assert!(!place.out.exists());

    // The same one that never ends is told in another way.
    let mut command = place.guided("--budget 10x --timeout 200ms");
    command.arg("--").arg(splicefuzz_e2e::program("busy-loop"));
    let line = complaint(&finish(start(&mut command)), 3);
    assert!(line.contains("did not answer in 200 ms"), "{line}");
    assert!(line.ends_with("--blind"), "{line}");
    assert!(!place.out.exists());
}

#[test]
fn a_target_with_more_edges_than_the_maximum_is_refused() {
    let place = Place::new("guided-maximum", &SEED);
    let mut command = place.guided("--budget 10x --max-edges 3");
    let line = complaint(&finish(start(on(&mut command, "planted-coverage"))), 3);
    assert!(line.ends_with("and the maximum is 3"), "{line}");
    assert!(!place.out.exists());
}

#[test]
fn a_blind_campaign_does_not_greet_and_has_no_maximum() {
    let place = Place::new("guided-blind", &SEED);
    let mut command = place.guided("--blind --max-edges 10 --budget 10x");
    let line = complaint(&finish(start(on(&mut command, "magic-bytes"))), 2);
    assert!(
        line.contains("--blind") && line.contains("--max-edges"),
        "{line}"
    );

    // An instrumented target can be fuzzed blindly.
    let (text, _) = run(&place, "--blind --budget 10x", &["magic-bytes"], 0);
    assert!(
        !text.contains("\nguards ") && !text.contains("\ncoverage "),
        "{text}"
    );
    let parameters = fs::read_to_string(place.out.join("splicefuzz/parameters")).unwrap();
    assert!(
        parameters.contains("\ncoverage blind\nmax-edges none\n"),
        "{parameters}"
    );
}

#[test]
fn a_library_that_comes_late_has_one_warning() {
    let place = Place::new("guided-late", &SEED);
    let library = splicefuzz_e2e::program("libcoverage-library.so");
    let program = ["coverage-late", library.to_str().unwrap()];
    let (text, errors) = run(&place, "--budget 20x", &program, 0);
    assert!(text.contains(" in the target\n"), "{text}");
    let warnings = errors.matches("splicefuzz: warning: ").count();
    assert_eq!(warnings, 1, "{errors}");
    assert!(errors.contains("loaded an instrumented library after its start"));
}

#[test]
fn the_variables_of_the_protocol_are_not_for_the_user() {
    let place = Place::new("guided-variable", &SEED);
    for mode in ["", "--blind"] {
        let options = format!("--budget 10x --env SPLICEFUZZ_MAP_FD=3 {mode}");
        let mut command = place.guided(&options);
        let line = complaint(&finish(start(on(&mut command, "magic-bytes"))), 2);
        assert!(
            line.contains("SPLICEFUZZ_MAP_FD is only for splicefuzz"),
            "{line}"
        );
    }
}
