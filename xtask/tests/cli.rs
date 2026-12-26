/*
 * @file cli.rs
 * @brief Runs the xtask binary on small repositories.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Runs the xtask binary on small repositories.
//!
//! They are created outside this repository, so that git, where it is
//! installed, does not list the files of this one.

use std::path::{Path, PathBuf};
use std::process::Command;

/// @brief A directory that is removed at the end of the test.
struct Repository(PathBuf);

impl Repository {
    /// @brief Creates a directory with files.
    ///
    /// @param name Name that no other test uses.
    ///
    /// @param files Path and contents of each file.
    ///
    /// @return The directory.
    fn new(name: &str, files: &[(&str, &str)]) -> Self {
        let root = std::env::temp_dir().join(format!("xtask-{}-{name}", std::process::id()));
        for (path, text) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        Self(root)
    }

    /// @brief Runs the binary as cargo would from the root of the directory.
    ///
    /// @param args The arguments.
    ///
    /// @return Exit code, standard output and standard error.
    fn run(&self, args: &[&str]) -> (Option<i32>, String, String) {
        run(&self.0, args)
    }
}

impl Drop for Repository {
    /// @brief Removes the directory.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// @brief Runs the binary.
///
/// @param root Root of the repository to check.
///
/// @param args The arguments.
///
/// @return Exit code, standard output and standard error.
fn run(root: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        .env("CARGO_MANIFEST_DIR", root.join("xtask"))
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

/// @brief A header for a shell script.
const HEADER: &str = "# @file a.sh\n# @brief Text.\n# @author Somebody\n# @date 2026-12-25\n\
                      # @since 0.1.0\n# @copyright Apache-2.0\n";

#[test]
fn an_unknown_subcommand_prints_the_usage() {
    for args in [&[][..], &["other"]] {
        let (code, _, errors) = run(Path::new("/"), args);
        assert_eq!(code, Some(2));
        assert!(errors.starts_with("usage: cargo xtask <subcommand>"));
    }
}

#[test]
fn the_subcommands_refuse_other_arguments() {
    for (args, message) in [
        (&["doc-style", "x"][..], "doc-style takes no arguments"),
        (&["layers", "x"], "usage: cargo xtask layers [--list LAYER]"),
        (
            &["layers", "--list"],
            "usage: cargo xtask layers [--list LAYER]",
        ),
        (
            &["layers", "--list", "other"],
            "layers: there is no layer `other`",
        ),
        (
            &["unsafe-ledger", "x"],
            "usage: cargo xtask unsafe-ledger [--check]",
        ),
    ] {
        let (code, _, errors) = run(Path::new("/"), args);
        assert_eq!(code, Some(1));
        assert_eq!(errors, format!("xtask: {message}\n"));
    }
}

#[test]
fn doc_style_accepts_and_rejects() {
    let good = Repository::new("good", &[("a.sh", HEADER), ("README.md", "text")]);
    let (code, output, errors) = good.run(&["doc-style"]);
    assert_eq!((code, errors.as_str()), (Some(0), ""));
    assert_eq!(output, "doc-style: 1 files checked\n");

    let bad = Repository::new(
        "bad",
        &[
            ("dir/a.sh", "true\n"),
            (".gitignore", "/out/\n"),
            ("out/a.sh", "true\n"),
            ("target/a.sh", "true\n"),
            ("checkout/.git", "gitdir: x\n"),
            ("checkout/a.sh", "true\n"),
        ],
    );
    let (code, _, errors) = bad.run(&["doc-style"]);
    assert_eq!(code, Some(1));
    assert_eq!(
        errors,
        "dir/a.sh:1: does not start with a header comment\nxtask: doc-style: 1 violations\n"
    );
}

#[test]
fn doc_style_checks_workflows_and_not_other_configuration() {
    let workflow = HEADER.replace("a.sh", "a.yml");
    let good = Repository::new(
        "workflow",
        &[
            (".github/workflows/a.yml", &workflow),
            (".github/dependabot.yml", "version: 2\n"),
        ],
    );
    let (code, output, errors) = good.run(&["doc-style"]);
    assert_eq!((code, errors.as_str()), (Some(0), ""));
    assert_eq!(output, "doc-style: 1 files checked\n");

    let bad = Repository::new(
        "bad-workflow",
        &[
            (
                ".github/workflows/b.yaml",
                "# Says what it does.\nname: B\n",
            ),
            (".github/workflows/c.yml", &workflow),
        ],
    );
    let (code, _, errors) = bad.run(&["doc-style"]);
    assert_eq!(code, Some(1));
    let missing: String = ["author", "brief", "copyright", "date", "file", "since"]
        .map(|tag| format!(".github/workflows/b.yaml:1: the header has no `@{tag}`\n"))
        .concat();
    assert_eq!(
        errors,
        format!(
            "{missing}.github/workflows/c.yml:1: `@file` is `a.yml` and the file is `c.yml`\n\
             xtask: doc-style: 7 violations\n"
        )
    );
}

#[test]
fn doc_style_needs_files() {
    let empty = Repository::new("empty", &[("README.md", "text")]);
    let (code, _, errors) = empty.run(&["doc-style"]);
    assert_eq!(code, Some(1));
    assert_eq!(errors, "xtask: doc-style: found no code files\n");

    let (code, _, errors) = run(&empty.0.join("missing"), &["doc-style"]);
    assert_eq!(code, Some(1));
    assert!(errors.starts_with("xtask: "), "{errors}");
}

/// @brief Lock file of a repository with one crate.
const LOCK: &str = "version = 4\n\n[[package]]\nname = \"one\"\nversion = \"0.1.0\"\n";

/// @brief Writes the manifest of a repository with one crate.
///
/// @param layer Layer of the crate.
///
/// @param lints Tables with the lints of the crate.
///
/// @return The manifest.
fn manifest(layer: &str, lints: &str) -> String {
    format!(
        "[package]\nname = \"one\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
         {lints}\n[workspace]\n\n\
         [workspace.lints.rust]\nunsafe_code = \"forbid\"\n\n\
         [workspace.metadata.layers.one]\nlayer = \"{layer}\"\ndepends-on = []\nexternal = []\n"
    )
}

/// @brief Lints of a crate that inherits them.
const INHERITED: &str = "[lints]\nworkspace = true\n";

/// @brief Lints of the system crate.
const SYSTEM: &str = "[lints.rust]\nunsafe_code = \"allow\"\nunsafe_op_in_unsafe_fn = \"deny\"\n\
                      [lints.clippy]\nundocumented_unsafe_blocks = \"deny\"\n\
                      multiple_unsafe_ops_per_block = \"deny\"\n";

#[test]
fn layers_accepts_and_rejects() {
    for (layer, lints, expected, message) in [
        ("app", INHERITED, 0, ""),
        ("system", SYSTEM, 0, ""),
        (
            "pure",
            INHERITED,
            1,
            "one: is a pure crate and its library does not have `#![no_std]`\n\
             xtask: layers: 1 violations\n",
        ),
        (
            "tool",
            INHERITED,
            1,
            "one: is a tool crate and does not set `publish = false`\n\
             xtask: layers: 1 violations\n",
        ),
    ] {
        let repository = Repository::new(
            layer,
            &[
                ("Cargo.toml", &manifest(layer, lints)),
                ("Cargo.lock", LOCK),
                ("src/lib.rs", ""),
            ],
        );
        let (code, _, errors) = repository.run(&["layers"]);
        assert_eq!((code, errors.as_str()), (Some(expected), message));
        let (code, output, _) = repository.run(&["layers", "--list", layer]);
        assert_eq!((code, output.as_str()), (Some(0), "one\n"));
        let (code, output, _) = repository.run(&["layers", "--list", "adapter"]);
        assert_eq!((code, output.as_str()), (Some(0), ""));
    }
}

#[test]
fn unsafe_ledger_writes_and_checks() {
    let source = "/// @brief Text.\npub fn f(x: *const u8) -> u8 {\n    \
                  // SAFETY: The caller gives a valid pointer.\n    unsafe { *x }\n}\n";
    let repository = Repository::new(
        "ledger",
        &[
            ("Cargo.toml", &manifest("system", SYSTEM)),
            ("Cargo.lock", LOCK),
            ("src/lib.rs", source),
            ("docs/README.md", ""),
        ],
    );
    let stale = "xtask: unsafe-ledger: docs/unsafe.md is missing or out of date, \
                 run cargo xtask unsafe-ledger\n";
    let check = || repository.run(&["unsafe-ledger", "--check"]);
    let (code, _, errors) = check();
    assert_eq!((code, errors.as_str()), (Some(1), stale));

    let (code, output, _) = repository.run(&["unsafe-ledger"]);
    assert_eq!(code, Some(0));
    assert_eq!(
        output,
        "unsafe-ledger: 1 entries written to docs/unsafe.md\n"
    );
    let ledger = repository.0.join("docs/unsafe.md");
    let text = std::fs::read_to_string(&ledger).unwrap();
    assert!(text.contains("| 4 | unsafe block | `f` | The caller gives a valid pointer. |"));
    assert_eq!(check().0, Some(0));

    // The code moves, and the ledger does not follow.
    let path = repository.0.join("src/lib.rs");
    std::fs::write(&path, format!("\n{source}")).unwrap();
    let (code, _, errors) = check();
    assert_eq!((code, errors.as_str()), (Some(1), stale));

    // Without a justification nothing is written.
    std::fs::write(&path, source.replace("SAFETY", "NOTE")).unwrap();
    let (code, _, errors) = repository.run(&["unsafe-ledger"]);
    assert_eq!(code, Some(1));
    assert_eq!(
        errors,
        "src/lib.rs:4: unsafe block in `f` has no `// SAFETY:` comment above it\n\
         xtask: unsafe-ledger: 1 violations\n"
    );
    assert_eq!(std::fs::read_to_string(&ledger).unwrap(), text);
}

#[test]
fn unsafe_ledger_without_a_system_crate() {
    let repository = Repository::new(
        "no-ledger",
        &[
            ("Cargo.toml", &manifest("app", INHERITED)),
            ("Cargo.lock", LOCK),
            ("src/lib.rs", ""),
            ("docs/README.md", ""),
        ],
    );
    assert_eq!(repository.run(&["unsafe-ledger"]).0, Some(0));
    let text = std::fs::read_to_string(repository.0.join("docs/unsafe.md")).unwrap();
    assert!(text.contains("There is no `unsafe` code yet"));
    let (code, output, _) = repository.run(&["unsafe-ledger", "--check"]);
    assert_eq!(
        (code, output.as_str()),
        (Some(0), "unsafe-ledger: 0 entries, up to date\n")
    );
}

#[test]
fn layers_reports_a_failure_of_cargo() {
    let empty = Repository::new("no-manifest", &[("README.md", "text")]);
    let (code, _, errors) = empty.run(&["layers"]);
    assert_eq!(code, Some(1));
    assert!(
        errors.starts_with("xtask: cargo metadata failed: "),
        "{errors}"
    );
}

/// @brief Path of the C header of the protocol in a repository.
const PROTOCOL: &str = "crates/splicefuzz-proto/runtime/splicefuzz-protocol.h";

#[test]
fn proto_header_is_written_and_compared() {
    let repository = Repository::new(
        "proto-header",
        &[("crates/splicefuzz-proto/runtime/README.md", "")],
    );
    let stale = format!(
        "xtask: proto-header: {PROTOCOL} is missing or out of date, run cargo xtask proto-header\n"
    );
    let check = || repository.run(&["proto-header", "--check"]);
    let (code, _, errors) = check();
    assert_eq!((code, errors.as_str()), (Some(1), stale.as_str()));

    let (code, output, _) = repository.run(&["proto-header"]);
    assert_eq!(code, Some(0));
    assert_eq!(output, format!("proto-header: written to {PROTOCOL}\n"));
    let (code, output, _) = check();
    assert_eq!(
        (code, output.as_str()),
        (Some(0), "proto-header: up to date\n")
    );

    let path = repository.0.join(PROTOCOL);
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replacen("4096", "8192", 1)).unwrap();
    let (code, _, errors) = check();
    assert_eq!((code, errors.as_str()), (Some(1), stale.as_str()));

    let (code, _, errors) = repository.run(&["proto-header", "--force"]);
    assert_eq!(code, Some(1));
    assert!(errors.contains("usage: cargo xtask proto-header [--check]"));
}

#[test]
fn proto_header_needs_the_directory_of_the_runtime() {
    let repository = Repository::new("no-runtime", &[("README.md", "text")]);
    let (code, _, errors) = repository.run(&["proto-header"]);
    assert_eq!(code, Some(1));
    assert!(errors.contains(PROTOCOL), "{errors}");
}

#[test]
fn runtime_says_which_tool_failed() {
    let repository = Repository::new("bad-runtime", &[("README.md", "text")]);
    let run = |path: &Path| {
        let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg("runtime")
            .env("CARGO_MANIFEST_DIR", repository.0.join("xtask"))
            .env("PATH", path)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        String::from_utf8(output.stderr).unwrap()
    };
    let errors = run(Path::new("/nonexistent"));
    assert!(
        errors.starts_with("xtask: runtime: cannot run clang: "),
        "{errors}"
    );
    // Whatever clang is there, the file that it has to compile is not.
    let path = std::env::var_os("PATH").unwrap();
    if std::env::split_paths(&path).any(|directory| directory.join("clang").is_file()) {
        let errors = run(Path::new(&path));
        assert!(
            errors.contains("xtask: runtime: clang -std=c11"),
            "{errors}"
        );
    }
    let (code, _, errors) = repository.run(&["runtime", "fast"]);
    assert_eq!(
        (code, errors.as_str()),
        (Some(1), "xtask: runtime takes no arguments\n")
    );
}
