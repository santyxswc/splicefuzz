/*
 * @file endings.rs
 * @brief How a campaign ends when somebody ends it, and what its targets leave.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief How a campaign ends when somebody ends it, and what its targets leave.

use std::fs;
use std::os::unix::process::ExitStatusExt as _;
use std::thread::sleep;
use std::time::Duration;

use splicefuzz_contract::marked;

use crate::campaign::{Place, SEEDS, all_rebuild, finish, list, on, send, start};
use crate::support::{parse, stdout};

/// @brief Seeds on which `hang-and-leave` ends. More than one, so that a slow
/// machine that makes one time out does not end the campaign.
const QUIET: [(&str, &[u8]); 4] = [
    ("a", b"ok, this one ends"),
    ("b", b"ok, and so does this"),
    ("c", b"ok, three of them now"),
    ("d", b"ok"),
];

#[test]
fn a_signal_ends_the_campaign_cleanly() {
    for signal in ["INT", "TERM"] {
        let place = Place::new(&format!("end-{signal}"), &SEEDS);
        let mark = format!("end-mark-{signal}");
        let mut command = place.fuzz("--quiet --format json");
        on(&mut command, "planted-signal").arg(&mark);
        let mut child = start(&mut command);
        place.wait_for("finding_saved", &mut child);
        send(&child, signal);
        let summary = parse(&stdout(&finish(child), 1));
        assert_eq!(summary["stop"], "stop_requested");

        let log = fs::read(place.out.join("events.jsonl")).unwrap();
        assert!(log.ends_with(b"\n"));
        let events = place.events();
        let last = events.last().unwrap();
        assert_eq!(last["event"], "finished");
        assert_eq!(last["stop"], "stop_requested");
        assert_eq!(last["executions"], summary["executions"]);
        assert_eq!(marked(&mark), [0; 0]);
        all_rebuild(&place);
    }
}

#[test]
fn a_signal_without_findings_ends_with_zero() {
    let place = Place::new("end-clean", &SEEDS);
    let mut command = place.fuzz("--quiet");
    let mut child = start(on(&mut command, "echo-input"));
    place.wait_for("progress", &mut child);
    send(&child, "INT");
    let text = stdout(&finish(child), 0);
    assert!(
        text.contains("\nended      a signal asked for it\n"),
        "{text}"
    );
}

#[test]
fn a_second_signal_does_not_wait_for_the_target() {
    let place = Place::new("end-twice", &QUIET[..1]);
    // It ends by itself long after the test, if the campaign waits for it.
    let mut command = place.fuzz("--quiet --timeout 20s");
    command.args(["--", "sleep", "15"]);
    let mut child = start(&mut command);
    place.wait_for("started", &mut child);
    send(&child, "INT");
    sleep(Duration::from_millis(200));
    assert_eq!(child.try_wait().unwrap(), None, "the first one ended it");
    send(&child, "INT");
    let output = finish(child);
    assert_eq!(output.status.signal(), Some(2), "{output:?}");
    assert_eq!(output.stdout, b"");
}

#[test]
fn no_descendant_survives() {
    let place = Place::new("end-descendants", &QUIET);
    let mark = "end-mark-descendants";
    let mut command = place.fuzz("--seed 1 --budget 40x --timeout 300ms --format json --quiet");
    on(&mut command, "hang-and-leave").arg(mark);
    let mut child = start(&mut command);

    // In the middle of the campaign: when a timeout is reported, the target
    // and the child that left its session are already gone.
    place.wait_for("finding_saved", &mut child);
    let report = fs::read_to_string(place.out.join("splicefuzz/diagnostics/hangs/000000")).unwrap();
    let alive = marked(mark);
    let pids: Vec<u32> = report
        .split_whitespace()
        .map(|pid| pid.parse().unwrap())
        .collect();
    assert_eq!(pids.len(), 2, "{report}");
    assert!(
        pids.iter().all(|pid| !alive.contains(pid)),
        "{pids:?} {alive:?}"
    );

    let summary = parse(&stdout(&finish(child), 1));
    assert_eq!(marked(mark), [0; 0]);
    assert_eq!(summary["cleanup_complete"], true);
    assert_eq!(summary["findings"][0]["kind"], "timed_out");
    assert!(
        summary["findings"][0]["saved"].as_u64().unwrap() > 1,
        "{summary}"
    );
    let first = summary["first_timeout"].as_u64().unwrap();
    let events = place.events();
    let lost = events
        .iter()
        .find(|event| event["event"] == "reproducibility_lost")
        .unwrap();
    assert_eq!(lost["execution"], first);
    all_rebuild(&place);
}

#[test]
fn a_killed_campaign_leaves_a_consistent_directory() {
    const ROUNDS: u64 = 8;
    let mut saved = 0;
    for round in 0..ROUNDS {
        let place = Place::new(&format!("end-killed-{round}"), &SEEDS);
        let mut command = place.fuzz("--quiet --max-findings 100000");
        let mut child = start(on(&mut command, "planted-signal"));
        place.wait_for("started", &mut child);
        if round + 1 == ROUNDS {
            // How soon a campaign finds something depends on the machine. The
            // last one is killed after it did, so that not all of them were
            // killed too early on a slow one.
            place.wait_for("finding_saved", &mut child);
        } else {
            sleep(Duration::from_millis(round * 23));
        }
        child.kill().unwrap();
        assert_eq!(finish(child).status.signal(), Some(9));

        // `events` checks that every whole line is an object. What is left is
        // the start of one more.
        let log = fs::read(place.out.join("events.jsonl")).unwrap();
        let events = place.events();
        let whole = log.iter().rposition(|byte| *byte == b'\n').unwrap() + 1;
        assert!(log.len() == whole || log[whole..].starts_with(b"{\""));
        assert!(events.iter().all(|event| event["event"] != "finished"));

        let crashes = list(&place.out.join("crashes")).len();
        let logged = events
            .iter()
            .filter(|event| event["event"] == "finding_saved")
            .count();
        // A finding is saved before it is reported.
        assert!(
            crashes == logged || crashes == logged + 1,
            "{crashes} {logged}"
        );
        saved += all_rebuild(&place) - SEEDS.len();
    }
    assert!(
        saved > 0,
        "every campaign was killed before it found something"
    );
}
