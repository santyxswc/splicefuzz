/*
 * @file landlock.rs
 * @brief Rules of Landlock that cannot be made, and what a target gets with only them.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Rules of Landlock that cannot be made, and what a target gets with only them.
//!
//! What a hostile target can do with them is tested with the command line, and rules
//! that the kernel refuses in `tests/landlock_layers`.

use std::error::Error as _;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use splicefuzz_e2e::landlock;
use splicefuzz_exec::{Layer, Layers, Sandbox, SpawnError};

use crate::namespaces::{refused, run, script};
use crate::support::{command, completed, crashed};

/// @brief Names a place in a sandbox.
type Change = fn(&mut Sandbox, &Path);

/// @brief Describes a sandbox with one layer.
///
/// @return The sandbox. Its launcher is the program `runner`. `None` where this kernel
/// has no Landlock.
fn sandbox() -> Option<Sandbox> {
    landlock()?;
    let layers = Layers::default().with(Layer::Landlock);
    let launcher = env!("CARGO_BIN_EXE_runner").into();
    Some(Sandbox::new(launcher, layers, 1 << 20, None))
}

/// @brief Creates an empty directory.
///
/// @param name A name that is unique among the tests.
///
/// @return Its path.
fn directory(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("landlock-{name}"));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path.canonicalize().unwrap()
}

#[test]
fn a_target_ends_the_same_with_landlock_alone() {
    let Some(sandbox) = sandbox() else {
        return;
    };
    let (verdict, _) = run(command("exit-code", &["7"]), sandbox.clone()).unwrap();
    assert_eq!(verdict, completed(7));
    for number in [6, 9, 11, 15] {
        let target = command("raise", &[&number.to_string()]);
        let (verdict, _) = run(target, sandbox.clone()).unwrap();
        assert_eq!(verdict, crashed(number));
    }
    for (name, number) in [("missing", 2), ("not-executable", 13), ("not-a-program", 8)] {
        let error = refused(run(command(name, &[]), sandbox.clone()));
        let SpawnError::Execute(source) = error else {
            panic!("{name}: {error:?}");
        };
        assert_eq!(source.raw_os_error(), Some(number), "{name}");
    }
    let error = refused(run(command("exit-code", &["1\0"]), sandbox));
    assert!(matches!(error, SpawnError::ZeroByte), "{error:?}");
}

#[test]
fn a_place_that_changed_since_it_was_named_stops_the_run() {
    let Some(sandbox) = sandbox() else {
        return;
    };
    let root = directory("changed");
    let changes: [(&str, Change); 3] = [
        ("write", |sandbox, path| {
            sandbox.allow_writing(path).unwrap();
        }),
        ("hide", |sandbox, path| sandbox.hide(path).unwrap()),
        ("show", |sandbox, path| {
            sandbox.hide(path.parent().unwrap()).unwrap();
            sandbox.show(path).unwrap();
        }),
    ];
    for (name, change) in changes {
        let path = root.join(name).join("place");
        fs::create_dir_all(&path).unwrap();
        let mut sandbox = sandbox.clone();
        change(&mut sandbox, &path);
        let target = || script("exit 7");
        assert_eq!(run(target(), sandbox.clone()).unwrap().0, completed(7));
        fs::remove_dir(&path).unwrap();
        // A link there would lead a rule to a place that nobody named.
        for is_link in [false, true] {
            if is_link {
                symlink("/usr", &path).unwrap();
            }
            let error = refused(run(target(), sandbox.clone()));
            assert!(matches!(error, SpawnError::Confine { .. }), "{error:?}");
            let text = error.to_string();
            assert!(text.contains(path.to_str().unwrap()), "{text}");
            assert!(error.source().is_some());
        }
    }
    fs::remove_dir_all(root).unwrap();
}
