/*
 * @file tmin.rs
 * @brief Makes the inputs of the planted bugs smaller, and checks which bug they show.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Makes the inputs of the planted bugs smaller, and checks which bug they show.
//!
//! The marks of `targets/bugs/mark.h` say which bug happened, whatever its signature is.

use std::path::PathBuf;

use splicefuzz::{CoreDumps, Kept, ReproOptions, TminEnd, TminOptions, TminReport, repro, tmin};
use splicefuzz_e2e::{Bug, program};
use splicefuzz_engine::{Oracle, Run, SameSignature, TminConfig};
use splicefuzz_exec::{ForkExec, SanitizerPolicy, Settings, sanitizer_options::Symbolize};

use crate::support::{command, crashed, patient};

/// @brief The oracle that a tool has if it does not look at what happened: the smaller
/// input still crashes. It exists only here, to show what it does.
struct StillCrashes;

impl Oracle for StillCrashes {
    type Kept = ();

    fn learn(&self, run: &Run<'_>) -> Option<()> {
        run.verdict.is_finding().then_some(())
    }

    fn check(&self, kept: &mut (), run: &Run<'_>) -> bool {
        self.holds(kept, run)
    }

    fn holds(&self, (): &(), run: &Run<'_>) -> bool {
        run.verdict.is_finding()
    }
}

/// @brief Gives a path of this process.
///
/// @param name A name that is unique among the tests.
///
/// @return The path. Nothing is there.
fn vacant(name: &str) -> PathBuf {
    let name = format!("tmin-{}-{name}", std::process::id());
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_file(&path);
    path
}

/// @brief Says which bug an input shows.
///
/// @param name A name that is unique among the tests.
///
/// @param target The program.
///
/// @param input The input.
///
/// @return What follows the mark.
fn bug_of(name: &str, target: &str, input: &[u8]) -> Option<String> {
    let path = vacant(name);
    std::fs::write(&path, input).unwrap();
    let report = repro(ReproOptions {
        timeout: patient().timeout,
        core_dumps: CoreDumps::Suppress,
        ..ReproOptions::new(&path, program(target))
    });
    std::fs::remove_file(path).unwrap();
    let text = String::from_utf8(report.unwrap().result.diagnostics).unwrap();
    let mut marks = text
        .lines()
        .filter_map(|line| line.strip_prefix("bug-mark triggered "));
    marks.next().map(str::to_owned)
}

/// @brief Makes an input of a planted bug smaller.
///
/// @param name A name that is unique among the tests.
///
/// @param bug The bug.
///
/// @param input The input.
///
/// @return What became of it.
fn minimal(name: &str, bug: &Bug, input: &str) -> TminReport {
    let (from, to) = (vacant(name), vacant(&format!("{name}-small")));
    std::fs::write(&from, input).unwrap();
    let run = ReproOptions {
        timeout: patient().timeout,
        ..ReproOptions::new(&from, program(&bug.program("")))
    };
    let report = tmin(TminOptions::new(run, &to)).unwrap();
    assert_eq!(std::fs::read(&to).unwrap(), report.result.bytes);
    std::fs::remove_file(from).unwrap();
    std::fs::remove_file(to).unwrap();
    report
}

#[test]
fn a_smaller_input_shows_the_same_planted_bug() {
    for bug in Bug::all() {
        let name = bug.get("name");
        for key in ["input-1", "input-2"] {
            let input = bug.get(key);
            let report = minimal(&format!("{name}-{key}"), &bug, input);
            let result = &report.result;
            assert!(result.bytes.len() <= input.len());
            assert_eq!(result.verdict, crashed(6));
            assert_eq!(result.end, TminEnd::FixedPoint, "{name}");
            assert_eq!(report.warnings(), [""; 0], "{name}");
            let Kept::Signature { signature, .. } = &result.kept else {
                panic!("the signature is the default");
            };
            assert_eq!(signature.kind(), bug.get("kind"));
            println!(
                "{name} {key}: {} -> {} bytes ({:?} -> {:?}), {} executions",
                input.len(),
                result.bytes.len(),
                input,
                result.bytes.escape_ascii().to_string(),
                u64::from(result.checks) + result.candidates
            );
            // The truth does not come from the signature.
            let shown = bug_of(
                &format!("{name}-{key}-again"),
                &bug.program(""),
                &result.bytes,
            );
            assert_eq!(shown.as_deref(), Some(name));
        }
    }
}

/// @brief Makes an input of the neighbours smaller with an oracle, and says which bug the
/// result shows.
///
/// @param name A name that is unique among the tests.
///
/// @param input The input.
///
/// @param oracle The oracle.
///
/// @return The bug.
fn neighbour(name: &str, input: &[u8], oracle: &impl Oracle) -> String {
    let settings = Settings {
        sanitizers: SanitizerPolicy::Enforce(Symbolize::External(
            splicefuzz_e2e::SYMBOLIZER.into(),
        )),
        ..patient()
    };
    let mut executor = ForkExec::new(command("bug-neighbours", &[]), settings).unwrap();
    let config = TminConfig::default();
    let result = splicefuzz_engine::tmin(&mut executor, input, oracle, config)
        .ok()
        .unwrap();
    bug_of(name, "bug-neighbours", &result.bytes).unwrap()
}

#[test]
fn an_oracle_that_only_wants_a_crash_slides_to_the_neighbour() {
    // With another letter, the numbers change their places.
    for (input, bug, other) in [
        (b"<09", "neighbour-read", "neighbour-write"),
        (b"<90", "neighbour-write", "neighbour-read"),
    ] {
        let name = |what: &str| format!("slide-{bug}-{what}");
        assert_eq!(
            bug_of(&name("first"), "bug-neighbours", input).unwrap(),
            bug
        );
        let signature = SameSignature::default();
        assert_eq!(neighbour(&name("same"), input, &signature), bug);
        assert_eq!(neighbour(&name("any"), input, &StillCrashes), other);
    }
}
