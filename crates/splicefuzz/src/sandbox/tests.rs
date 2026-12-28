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
        hidden: Vec::new(),
        working_directory_hidden: false,
        symbolizer_hidden: None,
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
    options.temporary_size = 3 << 20;
    options.processes = None;
    assert_eq!(
        options.arguments(),
        " --sandbox require --sandbox-hide '/a b' --sandbox-hide /c --sandbox-show /d \
         --sandbox-tmp-size 3MiB --process-limit none"
    );
    options.processes = Some(7);
    assert!(options.arguments().ends_with(" --process-limit 7"));
}

#[test]
fn a_layer_that_is_missing_is_named_with_its_reason() {
    let partial = report(|layer| match layer {
        Layer::Pid | Layer::Proc => LayerState::Missing("why".to_owned()),
        Layer::Processes => LayerState::Off,
        _ => LayerState::InPlace,
    });
    assert_eq!(partial.summary(), "user, network, mount; no pid, proc: why");
    let all = report(|_| LayerState::InPlace);
    assert_eq!(
        all.summary(),
        "user, pid, network, mount, proc, process_limit; no process outlives it"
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
