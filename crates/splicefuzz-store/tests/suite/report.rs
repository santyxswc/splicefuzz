/*
 * @file report.rs
 * @brief Tests of the directory with the report of a triage.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the directory with the report of a triage.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use splicefuzz_store::{ReportDirectory, ReportError, ReportFile, StoreError};

use crate::support::{Temporary, chain, tree};

#[test]
fn every_file_is_where_the_document_says_and_only_for_this_user() {
    let root = Temporary::new("report-tree");
    let path = root.path("report");
    let report = ReportDirectory::create(&path).unwrap();
    report.package("00ff", b"in", b"\x1b[2J", "page").unwrap();
    report.package("00ff-2", b"", b"", "").unwrap();
    report.write(ReportFile::Markdown, b"m").unwrap();
    report.write(ReportFile::Json, b"j").unwrap();
    report.write(ReportFile::Sarif, b"s").unwrap();
    let tree = tree(&path);
    let files: Vec<(&str, &[u8])> = tree
        .iter()
        .filter_map(|(path, (_, contents))| Some((path.to_str()?, contents.as_deref()?)))
        .collect();
    assert_eq!(
        files,
        [
            ("groups/00ff/README.md", &b"page"[..]),
            ("groups/00ff/input", b"in"),
            ("groups/00ff/stderr", b"\x1b[2J"),
            ("groups/00ff-2/README.md", b""),
            ("groups/00ff-2/input", b""),
            ("groups/00ff-2/stderr", b""),
            ("report.json", b"j"),
            ("report.md", b"m"),
            ("report.sarif", b"s"),
        ]
    );
    for (mode, contents) in tree.values() {
        let expected = if contents.is_some() { 0o600 } else { 0o700 };
        assert_eq!(*mode, expected);
    }
}

#[test]
fn nothing_is_written_over_or_outside() {
    let root = Temporary::new("report-names");
    let path = root.path("report");
    let report = ReportDirectory::create(&path).unwrap();
    for name in ["../out", "", "..", "a/b", "a\0"] {
        let error = report.package(name, b"", b"", "").unwrap_err();
        assert!(matches!(error, ReportError::Name { .. }), "{name}");
    }
    report.package("00ff", b"first", b"", "").unwrap();
    let error = report.package("00ff", b"second", b"", "").unwrap_err();
    assert!(chain(&error).starts_with("cannot write groups/00ff in "));
    assert!(chain(&error).ends_with(": the name already exists"));
    report.write(ReportFile::Json, b"1").unwrap();
    let error = report.write(ReportFile::Json, b"2").unwrap_err();
    assert!(matches!(error, ReportError::Write { file, .. } if file == "report.json"));
    let files = tree(&path);
    let contents = |name: &str| files[&PathBuf::from(name)].1.clone().unwrap();
    assert_eq!(contents("groups/00ff/input"), b"first");
    assert_eq!(contents("report.json"), b"1");
}

#[test]
fn only_a_new_or_an_empty_directory_is_used() {
    let root = Temporary::new("report-place");
    fs::create_dir(root.path("empty")).unwrap();
    ReportDirectory::create(&root.path("empty")).unwrap();
    let error = ReportDirectory::create(&root.path("empty")).unwrap_err();
    assert!(matches!(error, StoreError::NotEmpty { .. }));
    symlink("empty", root.path("link")).unwrap();
    let error = ReportDirectory::create(&root.path("link")).unwrap_err();
    assert!(matches!(error, StoreError::Directory { .. }));
}
