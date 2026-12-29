/*
 * @file tests.rs
 * @brief What the options ask for and what is said about the result.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief What the options ask for and what is said about the result.
//!
//! Nothing here starts a target. What a target gets is tested with the command line.

use serde_json::json;

use super::*;
use crate::ErrorClass;

/// @brief Gives a sandbox with every layer, which nobody starts.
///
/// @return It.
fn confined() -> Confined {
    let layers = Layer::ALL.into_iter().fold(Layers::default(), Layers::with);
    let launcher = PathBuf::from(THIS_PROGRAM);
    Confined {
        sandbox: Some(Sandbox::new(launcher, layers, 1 << 20, Some(9))),
        report: report(|_| LayerState::InPlace),
    }
}

/// @brief Describes a sandbox.
///
/// @param state What became of each layer.
///
/// @return The report.
fn report(state: impl Fn(Layer) -> LayerState) -> SandboxReport {
    SandboxReport {
        options: SandboxOptions::default(),
        layers: Layer::ALL.map(|layer| (layer, state(layer))).to_vec(),
        landlock: Landlock::new(8),
        hiding: Some(Hiding::Mounts),
        hidden: Vec::new(),
        writable: Vec::new(),
        working_directory_hidden: false,
        symbolizer_hidden: None,
        engine: EngineReport::not_confined(LayerState::Off),
    }
}

#[test]
fn a_program_without_a_launcher_gets_no_sandbox_and_the_reason() {
    let mut options = SandboxOptions::default();
    let confined = options.resolve().unwrap();
    assert_eq!(confined.sandbox, None);
    let reason = "this program named no launcher";
    assert_eq!(confined.report.summary(), format!("none: {reason}"));
    assert!(!confined.report.has(Layer::User));

    options.mode = SandboxMode::Require;
    let error = options.resolve().unwrap_err();
    assert_eq!(error.class(), ErrorClass::Environment);
    assert!(error.to_string().contains(reason), "{error}");

    options.mode = SandboxMode::Off;
    let off = options.resolve().unwrap();
    assert_eq!(off.sandbox, None);
    assert_eq!(off.report.summary(), "none: it was turned off");
    assert_eq!(off.report.layers, report(|_| LayerState::Off).layers);
}

#[test]
fn a_launcher_that_does_not_work_is_no_sandbox() {
    // It is a program, and it does not call `enter`.
    for launcher in ["/bin/true", "/nonexistent/launcher"] {
        let options = SandboxOptions {
            launcher: Some(launcher.into()),
            ..SandboxOptions::default()
        };
        let confined = options.resolve().unwrap();
        assert_eq!(confined.sandbox, None);
        let summary = confined.report.summary();
        assert!(summary.starts_with("none: "), "{summary}");
        assert!(summary.contains("the launcher failed"), "{summary}");
    }
}

#[test]
fn the_options_can_be_written_again() {
    let mut options = SandboxOptions::default();
    assert_eq!(options.arguments(), "");
    options.mode = SandboxMode::Require;
    options.hide = vec!["/a b".into(), "/c".into()];
    options.show = vec!["/d".into()];
    options.write = vec!["/e".into(), "/f g".into()];
    options.temporary_size = 3 << 20;
    options.processes = None;
    assert_eq!(
        options.arguments(),
        " --sandbox require --sandbox-hide '/a b' --sandbox-hide /c --sandbox-show /d \
         --sandbox-write /e --sandbox-write '/f g' --sandbox-tmp-size 3MiB --process-limit none"
    );
    options.processes = Some(7);
    assert!(options.arguments().ends_with(" --process-limit 7"));
}

#[test]
fn a_layer_that_is_missing_is_named_with_its_reason() {
    let mut partial = report(|layer| match layer {
        Layer::Pid | Layer::Proc => LayerState::Missing("why".to_owned()),
        Layer::Processes => LayerState::Off,
        _ => LayerState::InPlace,
    });
    partial.landlock = None;
    assert_eq!(
        partial.summary(),
        "user, network, mount, ipc, landlock; no pid, proc: why; files hidden by mounts"
    );
    let all = report(|_| LayerState::InPlace);
    assert_eq!(
        all.summary(),
        "user, pid, network, mount, proc, process_limit, ipc, landlock; no process outlives it; \
         denied by Landlock (ABI 8): writes, tcp, device_ioctl, abstract_sockets, signals; \
         too old to deny: unix_sockets, udp; files hidden by mounts"
    );
    let json = serde_json::to_value(InPlace::from(&partial)).unwrap();
    assert_eq!(json["mode"], "auto");
    assert_eq!(
        json["layers"][1],
        json!({"name": "pid", "state": "missing", "reason": "why"})
    );
    assert_eq!(
        json["layers"][5],
        json!({"name": "process_limit", "state": "off", "reason": null})
    );
    assert_eq!(json["tmp_size"], TEMPORARY_SIZE);
    assert_eq!(json["process_limit"], json!(null));
    assert_eq!(json["landlock"], json!(null));
    assert_eq!(json["hidden_by"], "mounts");
}

#[test]
fn where_only_landlock_works_the_report_says_what_it_does() {
    let mut alone = report(|layer| match layer {
        Layer::Landlock => LayerState::InPlace,
        _ => LayerState::Missing("why".to_owned()),
    });
    alone.landlock = Landlock::new(3);
    alone.hiding = Some(Hiding::Landlock);
    alone.writable = vec!["/a\x1b".into()];
    assert_eq!(
        alone.summary(),
        "landlock; no user, pid, network, mount, proc, process_limit, ipc: why; \
         denied by Landlock (ABI 3): writes; too old to deny: tcp, device_ioctl, \
         abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock"
    );
    let json = serde_json::to_value(InPlace::from(&alone)).unwrap();
    let open = [
        "tcp",
        "device_ioctl",
        "abstract_sockets",
        "signals",
        "unix_sockets",
        "udp",
    ];
    assert_eq!(
        json["landlock"],
        json!({"abi": 3, "denied": ["writes"], "not_denied": open})
    );
    // A kernel that denies all of it says nothing about what is open.
    alone.landlock = Landlock::new(10);
    assert!(!alone.summary().contains("too old"));
    let json = serde_json::to_value(InPlace::from(&alone)).unwrap();
    assert_eq!(json["landlock"]["not_denied"], json!([]));
    assert_eq!(json["hidden_by"], "landlock");
    assert_eq!(json["writable"], json!([r"/a\x1b"]));
    // Nothing limits the directory that it gets.
    assert_eq!(json["tmp_size"], json!(null));
}

#[test]
fn a_target_never_writes_where_the_result_is() {
    let root = std::env::temp_dir().canonicalize().unwrap();
    let root = root.join(format!("sandbox-write-{}", std::process::id()));
    std::fs::create_dir_all(root.join("work/inner")).unwrap();
    std::os::unix::fs::symlink(root.join("work"), root.join("link")).unwrap();
    let keep = |write: &str, output: &str| {
        let options = SandboxOptions {
            // It is refused also where there is no sandbox.
            mode: SandboxMode::Off,
            write: vec![root.join(write)],
            ..SandboxOptions::default()
        };
        options.keep_from([&root.join(output)])
    };
    for (write, output) in [
        ("work", "work"),
        ("work", "work/new"),
        ("work", "work/new/deeper"),
        ("work/inner", "work"),
        ("link", "work/new"),
        ("work", "link/new"),
        ("work", "missing/../work/new"),
        ("work", "work/missing/../new"),
        (".", "work"),
        ("/", "new"),
    ] {
        let error = keep(write, output).unwrap_err();
        assert_eq!(error.class(), ErrorClass::Rejected);
        assert!(
            matches!(error, Error::WritableOutput { .. }),
            "{write} {output}"
        );
    }
    for (write, output) in [
        ("work", "works"),
        ("work/inner", "work/new"),
        ("gone", "gone"),
    ] {
        keep(write, output).unwrap();
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn what_cannot_be_hidden_or_shown_is_an_error_with_its_path() {
    let mut confined = confined();
    for path in ["/", "/proc", "/nonexistent/path"] {
        let error = confined.hide(Path::new(path)).unwrap_err();
        assert_eq!(error.class(), ErrorClass::Rejected);
        assert!(error.to_string().contains(path), "{error}");
    }
    assert_eq!(confined.report.hidden.len(), 0);
    confined.hide(Path::new("/usr")).unwrap();
    assert_eq!(confined.report.hidden, [PathBuf::from("/usr")]);
    // It contains something hidden, so not all of it could be written.
    confined.report.options.write.push("/".into());
    assert!(matches!(confined.fill(), Err(Error::SandboxPath { .. })));
    confined.report.options.write = vec!["/usr/share".into()];
    confined.fill().unwrap();
    assert_eq!(confined.report.writable, [PathBuf::from("/usr/share")]);
    confined
        .report
        .options
        .show
        .push("/nonexistent/path".into());
    assert!(matches!(confined.fill(), Err(Error::SandboxPath { .. })));
    // Without a sandbox nothing is hidden, and nothing is wrong.
    confined.sandbox = None;
    confined.fill().unwrap();
}

#[test]
fn what_a_target_will_miss_is_told_before_it_starts() {
    let word = |word: &str| [Arg::Literal(word.into())];
    let symbolizer = Symbolizer::Program("/usr/bin/env".into());
    let visible = confined()
        .about(&word("relative"), Some(&symbolizer))
        .report;
    assert_eq!(visible.warnings(), [""; 0]);

    let mut hidden = confined();
    hidden.hide(&std::env::current_dir().unwrap()).unwrap();
    hidden.hide(Path::new("/usr/bin/env")).unwrap();
    let told = hidden.clone().about(&word("relative"), Some(&symbolizer));
    let warnings = told.report.warnings();
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings[0].starts_with("the working directory is hidden"));
    assert!(warnings[1].ends_with("use `--sandbox-show /usr/bin/env`"));
    // An absolute path does not depend on the directory.
    let told = hidden.about(&word("/absolute"), None);
    assert_eq!(told.report.warnings(), [""; 0]);

    let mut without = confined();
    without.sandbox = None;
    let told = without.about(&word("relative"), Some(&symbolizer));
    assert_eq!(told.report.warnings(), [""; 0]);
}

#[test]
fn an_engine_that_could_not_be_confined_is_said_or_refused() {
    let denied = std::io::Error::from_raw_os_error(7);
    let step = splicefuzz_os::sandbox::Confinement::Restrict;
    let line = "the engine is not confined: cannot apply the rules of Landlock: Argument list too \
                long (os error 7)";
    let mut confined = confined();
    confined.report.options.confine_engine = true;
    confined.plan_engine();
    assert!(confined.encloses());
    confined.not_enclosed(step, &denied).unwrap();
    // The run goes on, with the sandbox of the target.
    assert!(!confined.encloses() && confined.sandbox.is_some());
    let text = confined.report.summary();
    assert!(text.contains(line), "{text}");

    confined.report.options.mode = SandboxMode::Require;
    let error = confined.not_enclosed(step, &denied).unwrap_err();
    assert_eq!(error.class(), ErrorClass::Environment);
    assert!(error.to_string().contains(line), "{error}");
}
