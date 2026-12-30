/*
 * @file doctor.rs
 * @brief What `doctor` says here, and about a compiler that is not one.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief What `doctor` says here, and about a compiler that is not one.

use serde_json::Value;
use splicefuzz::Denial;

use crate::support::{parse, splicefuzz, stdout};

/// @brief Runs `splicefuzz doctor --format json`.
///
/// @param path The variable `PATH`, or `None` for the one of the tests.
///
/// @return The object.
fn doctor(path: Option<&str>) -> Value {
    let mut command = splicefuzz();
    command.args(["doctor", "--format", "json"]);
    if let Some(path) = path {
        command.env("PATH", path);
    }
    parse(&stdout(&command.output().unwrap(), 0))
}

/// @brief Finds a check by its name.
///
/// @param report The output of `doctor`.
///
/// @param name The name.
///
/// @return The check.
fn check<'a>(report: &'a Value, name: &str) -> &'a Value {
    let checks = report["checks"].as_array().unwrap();
    checks.iter().find(|check| check["name"] == name).unwrap()
}

#[test]
fn every_check_has_a_known_status_and_says_what_it_means() {
    let report = doctor(None);
    assert_eq!(report["schema"], "splicefuzz.doctor/1");
    let checks = report["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 25);
    for check in checks {
        let status = check["status"].as_str().unwrap();
        assert!(["ok", "warning", "missing", "unknown"].contains(&status));
        assert!(!check["value"].as_str().unwrap().is_empty(), "{check}");
        assert!(check["note"].as_str().unwrap().ends_with('.'), "{check}");
        assert_eq!(check.as_object().unwrap().len(), 4);
    }
    // The tests could not have run a target without these.
    for name in ["kernel", "pidfd", "child_subreaper", "cpus"] {
        assert_eq!(check(&report, name)["status"], "ok", "{name}");
    }
}

#[test]
fn the_compiler_of_the_tests_is_found_with_its_runtimes() {
    // The build script of the test programs has used clang and both runtimes,
    // but maybe not from PATH.
    let path = std::env::var_os("PATH").unwrap();
    if !std::env::split_paths(&path).any(|directory| directory.join("clang").is_file()) {
        return;
    }
    let report = doctor(None);
    let value = |name| check(&report, name)["value"].as_str().unwrap();
    assert!(value("clang").contains("clang version"), "{report}");
    assert_eq!(value("coverage_options"), "accepted");
    assert!(
        value("asan_runtime").contains("libclang_rt.asan"),
        "{report}"
    );
    assert!(
        value("ubsan_runtime").contains("libclang_rt.ubsan"),
        "{report}"
    );
}

#[test]
fn a_host_without_tools_is_described_and_not_an_error() {
    let report = doctor(Some("/nonexistent"));
    for name in [
        "clang",
        "coverage_options",
        "asan_runtime",
        "ubsan_runtime",
        "llvm_symbolizer",
    ] {
        assert_eq!(check(&report, name)["status"], "missing", "{name}");
    }
}

#[test]
fn what_a_compiler_prints_is_not_trusted() {
    let directory = |name: &str| splicefuzz_e2e::program(name).to_str().unwrap().to_owned();
    let hostile = directory("clang-hostile");
    let report = doctor(Some(&hostile));
    let clang = check(&report, "clang")["value"].as_str().unwrap();
    assert!(
        clang.starts_with(r"\x1b[31mclang\x0d\xe2\x80\xae 99 in /"),
        "{clang}"
    );
    // Its answer is not the path of a file.
    assert_eq!(check(&report, "asan_runtime")["status"], "missing");

    let report = doctor(Some(&directory("clang-broken")));
    assert_eq!(check(&report, "coverage_options")["status"], "missing");
    for name in ["clang", "asan_runtime", "ubsan_runtime"] {
        let check = check(&report, name);
        assert_eq!(check["status"], "unknown");
        let value = check["value"].as_str().unwrap();
        assert!(value.ends_with(": it exited with 7"), "{value}");
    }
}

#[test]
fn namespaces_are_reported_as_the_environment_promises() {
    // `./dev.sh` denies them and `./dev.sh userns` allows them. Whoever knows
    // where the test runs says so in this variable, as CI does.
    let expected_status = match std::env::var("SPLICEFUZZ_TEST_NAMESPACES").as_deref() {
        Ok("available") => "ok",
        Ok("denied") => "missing",
        Ok(other) => panic!("SPLICEFUZZ_TEST_NAMESPACES is {other}"),
        Err(_) => return,
    };
    let report = doctor(None);
    for name in [
        "namespace_user",
        "namespace_user_pid",
        "namespace_user_net",
        "namespace_user_mount",
        "namespace_proc",
        "process_limit",
        "namespace_user_ipc",
    ] {
        let check = check(&report, name);
        assert_eq!(check["status"], expected_status, "{check}");
        let value = check["value"].as_str().unwrap();
        let expected = if expected_status == "ok" {
            value == "works"
        } else {
            // The first step fails, and the others need it.
            value.starts_with("cannot create the namespaces: ")
        };
        assert!(expected, "{value}");
        let note = check["note"].as_str().unwrap();
        assert!(note.contains("unless `--sandbox off` is given"), "{note}");
        // The first one says what to do, and the others that they need it.
        let needs = note.ends_with("It needs `namespace_user`.");
        assert_eq!(
            needs,
            expected_status == "missing" && name != "namespace_user"
        );
    }
}

#[test]
fn it_says_whether_the_engine_could_confine_itself() {
    let report = doctor(None);
    let check = check(&report, "engine_confinement");
    let value = check["value"].as_str().unwrap();
    if splicefuzz_e2e::landlock().is_some() {
        assert_eq!((&check["status"], value), (&"ok".into(), "possible"));
    } else {
        assert_eq!(check["status"], "missing");
        assert!(value.starts_with("not possible: "), "{value}");
    }
}

#[test]
fn it_says_whether_a_campaign_could_go_on_here_and_leaves_nothing() {
    let place = crate::support::vacant("doctor-resume");
    std::fs::create_dir(&place).unwrap();
    let mut command = splicefuzz();
    command
        .args(["doctor", "--format", "json"])
        .current_dir(&place);
    let report = parse(&stdout(&command.output().unwrap(), 0));
    let found = check(&report, "resume");
    assert_eq!(found["status"], "ok", "{found}");
    assert_eq!(found["value"], "possible");
    assert_eq!(std::fs::read_dir(&place).unwrap().count(), 0);
    // `/proc` stands for a directory that is not writable, for root too.
    command.current_dir("/proc");
    let report = parse(&stdout(&command.output().unwrap(), 0));
    assert_eq!(check(&report, "resume")["status"], "unknown");
}

#[test]
fn landlock_is_tried_and_what_it_denies_is_said() {
    let report = doctor(None);
    let check = check(&report, "landlock");
    let value = check["value"].as_str().unwrap();
    let Some(landlock) = splicefuzz_e2e::landlock() else {
        assert_eq!(check["status"], "missing");
        assert!(value.starts_with("cannot find Landlock with ABI 3"));
        return;
    };
    assert_eq!(check["status"], "ok", "{value}");
    let names = |denials: Vec<Denial>| {
        let names: Vec<_> = denials.into_iter().map(Denial::name).collect();
        names.join(", ")
    };
    let mut expected = format!(
        "works, ABI {}: denies {}",
        landlock.version(),
        names(landlock.denials().collect())
    );
    // An older kernel leaves something open, and that is said next to it.
    let open = names(landlock.lacks().collect());
    if !open.is_empty() {
        expected = format!("{expected}; too old to deny: {open}");
    }
    assert!(expected.starts_with("works, ABI ") && expected.contains(": denies writes"));
    assert_eq!(value, expected);
    let note = check["note"].as_str().unwrap();
    assert_eq!(
        note.contains("A newer kernel denies more: "),
        !open.is_empty()
    );
}

#[test]
fn the_text_has_two_lines_for_each_check() {
    let output = splicefuzz().arg("doctor").output().unwrap();
    let text = stdout(&output, 0);
    assert_eq!(text.lines().count(), 50, "{text}");
    assert!(text.starts_with("ok       kernel: "), "{text}");
}
