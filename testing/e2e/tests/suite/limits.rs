/*
 * @file limits.rs
 * @brief How much a real target may use, and which sanitizers it is said to have.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief How much a real target may use, and which sanitizers it is said to have.

use std::fs;
use std::num::NonZeroU32;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::PathBuf;
use std::time::Duration;

use splicefuzz_core::coverage::Trace;
use splicefuzz_core::{Resource, Signal, Verdict};
use splicefuzz_e2e::program;
use splicefuzz_engine::Executor;
use splicefuzz_exec::{
    Arg, CoverageMode, ExecError, ForkExec, Forkserver, GreetingError, MemoryLimit, Persistent,
    ResourceLimits, Runtimes, SessionError, SessionSettings, Settings, TargetCommand,
};

/// @brief A deadline that no input here reaches.
const LONG: Duration = Duration::from_secs(120);

/// @brief Bytes that are kept of the standard error.
const CAPTURE: u64 = 4096;

/// @brief The end of a target that writes too much.
const OVER: Verdict = Verdict::LimitReached {
    resource: Resource::FileSize,
};

/// @brief Names a target without arguments.
///
/// @param name The test program.
///
/// @return The command.
fn command(name: &str) -> TargetCommand {
    TargetCommand {
        program: program(name),
        args: Vec::new(),
    }
}

/// @brief Prepares a target that has a process for each input.
///
/// @param command The target.
///
/// @param coverage Whether it says what an input reaches.
///
/// @param limits How much it may use.
///
/// @return The executor.
///
/// @retval `Err(_)` It does not answer.
fn prepare(
    command: TargetCommand,
    coverage: bool,
    limits: ResourceLimits,
) -> Result<ForkExec, ExecError> {
    let settings = Settings {
        timeout: LONG,
        capture_capacity: CAPTURE,
        coverage: if coverage {
            CoverageMode::Guards { maximum: 1 << 20 }
        } else {
            CoverageMode::Off
        },
        limits,
        ..Settings::default()
    };
    ForkExec::new(command, settings)
}

/// @brief Limits the size of a file.
///
/// @param bytes The limit.
///
/// @return The limits.
fn files(bytes: u64) -> ResourceLimits {
    ResourceLimits {
        file_size: Some(bytes),
        ..ResourceLimits::default()
    }
}

/// @brief Limits the memory as the program allows it.
///
/// @param name The test program.
///
/// @return The limits.
fn memory(name: &str) -> ResourceLimits {
    let runtimes = Runtimes::find(&program(name)).unwrap();
    ResourceLimits {
        memory: MemoryLimit::new(2 << 30, runtimes),
        runtimes,
        ..ResourceLimits::default()
    }
}

/// @brief Runs an input.
///
/// @param executor The executor.
///
/// @param input The input.
///
/// @return How it ended.
fn end<X: Executor>(executor: &mut X, input: &[u8]) -> Verdict
where
    X::Error: std::fmt::Debug,
{
    executor.run(input, &mut Trace::new()).unwrap().verdict
}

#[test]
fn a_target_that_writes_without_end_is_stopped_at_the_limit() {
    let file = std::env::temp_dir().join(format!("endless-{}", std::process::id()));
    let mut target = command("resources");
    target.args = vec![Arg::Literal(file.clone().into())];
    let limit = 100_000;
    let mut executor = prepare(target.clone(), false, files(limit)).unwrap();
    assert_eq!(end(&mut executor, b"w"), OVER);
    assert_eq!(fs::metadata(&file).unwrap().len(), limit);
    // It can refuse the signal, and then a write fails and nothing is made up.
    let completed = |exit_code| Verdict::Completed { exit_code };
    assert_eq!(end(&mut executor, b"i"), completed(3));
    assert_eq!(executor.diagnostics(), b"EFBIG\n");
    assert_eq!(fs::metadata(&file).unwrap().len(), limit);
    assert_eq!(end(&mut executor, b"x"), completed(0));

    // Without a limit, it ends at the total that it has by itself.
    let mut executor = prepare(target, false, ResourceLimits::default()).unwrap();
    assert_eq!(end(&mut executor, b"w"), completed(0));
    assert_eq!(fs::metadata(&file).unwrap().len(), 8 << 20);
    // And the signal is a crash like another one.
    let signal = Signal::new(25).unwrap();
    assert_eq!(end(&mut executor, b"s"), Verdict::Crashed { signal });
    fs::remove_file(file).unwrap();
}

#[test]
fn the_map_does_not_count_as_a_file_that_the_target_writes() {
    // The limit is far below the map of this target and its log of comparisons.
    let harness = command("contract-harness-cmp");
    let inputs: [&[u8]; 4] = [b"", b"Cabc", b"E\x01", b"W12"];
    let limits = files(CAPTURE + 1);
    let mut free = prepare(harness.clone(), true, ResourceLimits::default()).unwrap();
    let known = free.guards().unwrap();
    let settings = SessionSettings {
        startup: LONG,
        capture_capacity: CAPTURE,
        has_log: known.has_log,
        limits,
        ..SessionSettings::default()
    };
    let mut clean = prepare(harness.clone(), true, limits).unwrap();
    let mut forking = Forkserver::new(harness.clone(), known.guards, LONG, settings.clone());
    let iterations = NonZeroU32::new(100).unwrap();
    let mut many = Persistent::new(harness, known.guards, LONG, iterations, settings);
    free.log_comparisons(true);
    clean.log_comparisons(true);
    forking.log_comparisons(true);
    many.log_comparisons(true);
    for input in inputs {
        let mut expected = Trace::new();
        let execution = free.run(input, &mut expected).unwrap();
        assert!(expected.reached() > 0);
        let check = |found: Verdict, trace: &Trace<_>, log: &_| {
            assert_eq!(found, execution.verdict, "{input:?}");
            assert_eq!(trace.counts(), expected.counts(), "{input:?}");
            assert_eq!(log, free.comparisons(), "{input:?}");
        };
        let mut trace = Trace::new();
        let found = clean.run(input, &mut trace).unwrap().verdict;
        check(found, &trace, clean.comparisons());
        let found = forking.run(input, &mut trace).unwrap().verdict;
        check(found, &trace, forking.comparisons());
        let found = many.run(input, &mut trace).unwrap().verdict;
        check(found, &trace, many.comparisons());
    }
}

#[test]
fn a_terabyte_is_a_null_pointer_with_and_without_a_sanitizer() {
    let null = Verdict::Completed { exit_code: 4 };
    for (name, expected) in [
        ("resources", MemoryLimit::AddressSpace(2 << 30)),
        ("resources-coverage", MemoryLimit::AddressSpace(2 << 30)),
        ("resources-asan", MemoryLimit::Allocation(2048)),
    ] {
        let limits = memory(name);
        assert_eq!(limits.memory, expected, "{name}");
        let mut executor = prepare(command(name), false, limits).unwrap();
        assert_eq!(end(&mut executor, b"m"), null, "{name}");
        assert!(executor.diagnostics().ends_with(b"null\n"), "{name}");
        // Everything else works as without a limit.
        assert_eq!(
            end(&mut executor, b"x"),
            Verdict::Completed { exit_code: 0 }
        );
    }
    let strict = ResourceLimits {
        oom_is_bug: true,
        ..memory("resources-asan")
    };
    let mut executor = prepare(command("resources-asan"), false, strict).unwrap();
    let signal = Signal::new(6).unwrap();
    assert_eq!(end(&mut executor, b"m"), Verdict::Crashed { signal });
    let text = String::from_utf8_lossy(executor.diagnostics()).into_owned();
    assert!(text.contains("allocation-size-too-big"), "{text}");
}

#[test]
fn a_sanitizer_is_found_by_the_names_that_it_leaves() {
    let asan = Runtimes {
        address: true,
        ..Runtimes::default()
    };
    for (name, expected) in [
        ("resources", Runtimes::default()),
        ("coverage", Runtimes::default()),
        ("coverage-static", Runtimes::default()),
        // It does not reserve addresses, so it needs no other limit.
        ("coverage-ubsan", Runtimes::default()),
        ("resources-asan", asan),
        ("coverage-asan", asan),
        ("harness-asan", asan),
    ] {
        assert_eq!(Runtimes::find(&program(name)).unwrap(), expected, "{name}");
    }
    let root = std::env::temp_dir().join(format!("runtimes-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    // The file that is executed is the one at the end of the link.
    let link = root.join("link");
    symlink(program("resources-asan"), &link).unwrap();
    assert_eq!(Runtimes::find(&link).unwrap(), asan);
    // A text is enough. The limit is the weaker one then, and the target works.
    let text = root.join("text");
    fs::write(&text, "#!/bin/sh\n# __tsan_init\n").unwrap();
    let thread = Runtimes {
        thread: true,
        ..Runtimes::default()
    };
    assert_eq!(Runtimes::find(&text).unwrap(), thread);
    for other in ["/dev/zero", "/", "/nonexistent"] {
        assert!(Runtimes::find(other.as_ref()).is_err(), "{other}");
    }
    fs::remove_dir_all(root).unwrap();
}

/// @brief Writes a script that starts a program with a sanitizer, which its own
/// file does not show.
///
/// @param name The test program.
///
/// @return The script.
fn hiding(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("hides-{name}-{}", std::process::id()));
    let text = format!("#!/bin/sh\nexec '{}'\n", program(name).display());
    fs::write(&path, text).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

#[test]
fn a_sanitizer_that_nobody_knew_about_is_an_error_that_says_what_to_do() {
    let script = hiding("coverage-asan");
    let limits = ResourceLimits {
        memory: MemoryLimit::new(2 << 30, Runtimes::find(&script).unwrap()),
        ..ResourceLimits::default()
    };
    let target = TargetCommand {
        program: script.clone(),
        args: Vec::new(),
    };
    let error = prepare(target.clone(), true, limits).unwrap_err();
    let ExecError::Greeting { source, .. } = error else {
        panic!("{error:?}");
    };
    assert!(matches!(source, GreetingError::NoAddressSpace(bytes) if bytes == 2 << 30));
    assert!(source.to_string().contains("--memory-limit none"));
    assert!(prepare(target, true, ResourceLimits::default()).is_ok());
    fs::remove_file(script).unwrap();
}

#[test]
fn a_limit_below_the_standard_error_is_refused_before_anything_starts() {
    let limits = files(CAPTURE);
    let error = prepare(command("resources"), false, limits).unwrap_err();
    assert!(matches!(
        error,
        ExecError::FileSizeLimit {
            limit: CAPTURE,
            capacity: CAPTURE
        }
    ));
    let settings = SessionSettings {
        capture_capacity: CAPTURE,
        limits,
        ..SessionSettings::default()
    };
    let mut executor = Forkserver::new(command("contract-coverage"), 1, LONG, settings);
    let error = executor.run(b"", &mut Trace::new()).unwrap_err();
    assert!(
        matches!(error, SessionError::Start(ExecError::FileSizeLimit { .. })),
        "{error:?}"
    );
}
