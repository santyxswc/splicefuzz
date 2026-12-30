/*
 * @file namespaces.rs
 * @brief A sandbox with some of its layers, and one that cannot be made.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief A sandbox with some of its layers, and one that cannot be made.
//!
//! What a target gets in a whole one is tested with the command line.

use std::error::Error as _;
use std::path::{Path, PathBuf};

use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::Trace;
use splicefuzz_e2e::{landlock, namespaces_are_promised as promised, program};
use splicefuzz_engine::Executor as _;
use splicefuzz_exec::{
    Arg, ExecError, ForkExec, Layer, Layers, Sandbox, Settings, SpawnError, TargetCommand,
};

use crate::support::{command, completed, crashed, patient};

/// @brief Describes a sandbox.
///
/// @param layers Its layers, besides the one that all need.
///
/// @return The sandbox. Its launcher is the program `runner`.
fn sandbox(layers: &[Layer]) -> Sandbox {
    let user = Layers::default().with(Layer::User);
    let layers = layers.iter().copied().fold(user, Layers::with);
    Sandbox::new(
        env!("CARGO_BIN_EXE_runner").into(),
        layers,
        1 << 20,
        Some(50),
    )
}

/// @brief Runs a target.
///
/// @param target The target.
///
/// @param sandbox Where.
///
/// @return How it ended and what it wrote.
///
/// @retval `Err(_)` It was not executed.
pub fn run(target: TargetCommand, sandbox: Sandbox) -> Result<(Verdict, String), ExecError> {
    let settings = Settings {
        sandbox: Some(sandbox),
        ..patient()
    };
    let mut executor = ForkExec::new(target, settings)?;
    let verdict = executor.run(b"", &mut Trace::new())?.verdict;
    let text = String::from_utf8(executor.diagnostics().to_vec()).unwrap();
    Ok((verdict, text))
}

/// @brief Describes a script.
///
/// @param text The script.
///
/// @return The target.
pub fn script(text: &str) -> TargetCommand {
    TargetCommand {
        program: "/bin/sh".into(),
        args: ["-c", text].map(|arg| Arg::Literal(arg.into())).to_vec(),
    }
}

/// @brief Gives the reason why a target was not started.
///
/// @param result What came instead.
///
/// @return The reason.
pub fn refused(result: Result<(Verdict, String), ExecError>) -> SpawnError {
    match result {
        Err(ExecError::Start { source, .. }) => source,
        other => panic!("{other:?}"),
    }
}

#[test]
fn each_layer_works_without_the_others_in_namespaces() {
    if !promised() {
        return;
    }
    let own = |name: &str| {
        let link = std::fs::read_link(Path::new("/proc/self/ns").join(name)).unwrap();
        link.into_os_string().into_string().unwrap()
    };
    // Each line says what one layer changes. Landlock is not among them, and it could do
    // the work of another one unseen.
    let look = format!(
        "exec >&2; [ \"$$\" -lt 9 ] && echo pid; \
         [ \"$(readlink /proc/self/ns/net)\" != '{}' ] && echo network; \
         [ \"$(readlink /proc/self/ns/ipc)\" != '{}' ] && echo ipc; \
         [ -z \"$(ls -A /run)\" ] && echo mount; \
         grep -q '^Max processes *5[0-9] ' /proc/self/limits && echo limit; exit 7",
        own("net"),
        own("ipc")
    );
    let all = [
        Layer::Pid,
        Layer::Network,
        Layer::Ipc,
        Layer::Mount,
        Layer::Processes,
    ];
    for wanted in [
        &[][..],
        &[Layer::Pid],
        &[Layer::Network],
        &[Layer::Ipc],
        &[Layer::Mount],
        &[Layer::Processes],
        &[Layer::Pid, Layer::Mount],
        &all,
    ] {
        let mut sandbox = sandbox(wanted);
        sandbox.hide(Path::new("/run")).unwrap();
        let (verdict, text) = run(script(&look), sandbox).unwrap();
        assert_eq!(verdict, completed(7), "{wanted:?}");
        let found: Vec<&str> = text.lines().collect();
        let names = [
            (Layer::Pid, "pid"),
            (Layer::Network, "network"),
            (Layer::Ipc, "ipc"),
            (Layer::Mount, "mount"),
            (Layer::Processes, "limit"),
        ];
        let expected = names.iter().filter(|(layer, _)| wanted.contains(layer));
        let expected: Vec<&str> = expected.map(|(_, name)| *name).collect();
        assert_eq!(found, expected, "{wanted:?}");
    }
}

#[test]
fn a_target_ends_the_same_with_any_layers_in_namespaces() {
    if !promised() {
        return;
    }
    for layers in [&[][..], &[Layer::Mount], &[Layer::Pid]] {
        for number in [6, 9, 11, 15] {
            let target = command("raise", &[&number.to_string()]);
            let (verdict, _) = run(target, sandbox(layers)).unwrap();
            assert_eq!(verdict, crashed(number), "{layers:?}");
        }
    }
}

#[test]
fn a_step_that_fails_stops_the_run_in_namespaces() {
    if !promised() {
        return;
    }
    for layers in [&[Layer::Mount][..], &[Layer::Pid, Layer::Mount]] {
        // It has another mount in it, which the kernel does not let a user copy alone.
        let mut sandbox = sandbox(layers);
        sandbox.hide(Path::new("/sys")).unwrap();
        sandbox.show(Path::new("/sys/fs")).unwrap();
        let error = refused(run(command("exit-code", &["0"]), sandbox));
        let text = error.to_string();
        assert!(matches!(error, SpawnError::Confine { .. }), "{error:?}");
        assert!(text.starts_with("the sandbox could not be prepared: cannot "));
        assert!(text.contains("(/sys/fs)"), "{text}");
        assert!(error.source().is_some());
    }
    // The rules are built by the last process, below the first one of the namespace.
    if landlock().is_some() {
        let place = std::env::temp_dir().join(format!("namespaces-gone-{}", std::process::id()));
        std::fs::create_dir(&place).unwrap();
        let mut sandbox = sandbox(&[Layer::Pid, Layer::Landlock]);
        sandbox.allow_writing(&place).unwrap();
        std::fs::remove_dir(&place).unwrap();
        let error = refused(run(command("exit-code", &["0"]), sandbox));
        assert!(matches!(error, SpawnError::Confine { .. }), "{error:?}");
        let text = error.to_string();
        assert!(text.contains(place.to_str().unwrap()), "{text}");
    }
}

#[test]
fn what_is_no_program_is_told_through_the_launcher_in_namespaces() {
    if !promised() {
        return;
    }
    for layers in [&[][..], &[Layer::Pid, Layer::Mount]] {
        for (name, number) in [("missing", 2), ("not-executable", 13), ("not-a-program", 8)] {
            let error = refused(run(command(name, &[]), sandbox(layers)));
            let SpawnError::Execute(source) = error else {
                panic!("{name}: {error:?}");
            };
            assert_eq!(source.raw_os_error(), Some(number), "{name}");
        }
        let error = refused(run(command("exit-code", &["1\0"]), sandbox(layers)));
        assert!(matches!(error, SpawnError::ZeroByte), "{error:?}");
    }
}

#[test]
fn a_launcher_that_is_not_one_starts_nothing_in_namespaces() {
    if !promised() {
        return;
    }
    let layers = Layers::default().with(Layer::User).with(Layer::Pid);
    for launcher in [PathBuf::from("/nonexistent/launcher"), program("exit-code")] {
        let sandbox = Sandbox::new(launcher.clone(), layers, 1 << 20, None);
        let error = refused(run(command("exit-code", &["0"]), sandbox));
        assert!(
            matches!(error, SpawnError::Launcher(_)),
            "{launcher:?}: {error:?}"
        );
        assert!(error.source().is_some());
    }
}
