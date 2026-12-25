/*
 * @file lineage.rs
 * @brief Rebuilds what campaigns saved, and notices what was changed.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Rebuilds what campaigns saved, and notices what was changed.

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;
use std::process::Output;

use crate::campaign::{Place, SEEDS, all_rebuild, finish, list, start};
use crate::support::{complaint, parse, splicefuzz, stdout, vacant};

/// @brief Runs `splicefuzz lineage`.
///
/// @param path The input.
///
/// @param options The options after it.
///
/// @return What the program did.
fn lineage(path: &Path, options: &[&str]) -> Output {
    let mut command = splicefuzz();
    command.arg("lineage").arg(path).args(options);
    finish(start(&mut command))
}

/// @brief Runs a campaign that saves crashes.
///
/// @param test A name that is unique among the tests.
///
/// @param options More options.
///
/// @return The campaign.
fn campaign(test: &str, options: &str) -> Place {
    let place = Place::new(test, &SEEDS);
    let options = format!("--seed 2 --budget 600x --quiet {options}");
    stdout(&place.run(&options, "planted-signal"), 1);
    place
}

#[test]
fn every_saved_input_is_rebuilt_from_its_seed() {
    let place = campaign("lineage-all", "--max-findings 30");
    assert!(all_rebuild(&place) > 30);
    // The maximum length is not stored for the reader, and is not needed.
    let place = campaign("lineage-short", "--max-findings 30 --max-len 12");
    assert!(all_rebuild(&place) > 30);
    let long = place
        .saved()
        .iter()
        .any(|path| fs::metadata(path).unwrap().len() == 12);
    assert!(long, "no input reached the limit");
}

#[test]
fn the_text_has_the_operations_of_the_record() {
    let place = campaign("lineage-text", "");
    let crash = &list(&place.out.join("crashes"))[0];
    let name = crash.file_name().unwrap().to_str().unwrap();
    let text = stdout(&lineage(crash, &[]), 0);
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[0].starts_with("seed       queue/id:00000"), "{text}");
    assert!(
        lines[1].starts_with(&format!("input      crashes/{name}, after ")),
        "{text}"
    );
    let size = fs::metadata(crash).unwrap().len();
    let last = lines.last().unwrap();
    assert!(
        last.starts_with(&format!("rebuilt    {size} byte")),
        "{text}"
    );
    assert!(last.ends_with(", equal to the stored file"), "{text}");

    let record = fs::read_to_string(place.out.join("splicefuzz/lineage/crashes/000000")).unwrap();
    let operations = &lines[2..lines.len() - 1];
    assert!(
        operations.len() == lines.len() - 3 && lines.len() > 3,
        "{text}"
    );
    for operation in operations {
        let operation = operation.strip_prefix("  ").unwrap();
        assert!(record.lines().any(|line| line == operation), "{operation}");
    }

    let json = parse(&stdout(&lineage(crash, &["--format", "json"]), 0));
    assert_eq!(json["schema"], "splicefuzz.lineage/1");
    assert_eq!(json["input"], format!("crashes/{name}"));
    assert_eq!(json["size"], size);
    let steps = json["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[0]["operations"].as_array().unwrap().len(), 0);
    assert_eq!(steps[1]["input"], json["input"]);
    assert_eq!(
        steps[1]["operations"].as_array().unwrap().len(),
        operations.len()
    );
    assert_eq!(json.as_object().unwrap().len(), 4);
}

#[test]
fn one_changed_byte_is_noticed() {
    let place = campaign("lineage-changed", "");
    let crash = &list(&place.out.join("crashes"))[0];
    let name = crash.file_name().unwrap().to_str().unwrap();
    let mut bytes = fs::read(crash).unwrap();
    bytes[0] ^= 1;
    fs::write(crash, bytes).unwrap();
    let copy = vacant("lineage-changed-copy");
    let output = lineage(crash, &["-o", copy.to_str().unwrap()]);
    let line = complaint(&output, 4);
    assert!(
        line.starts_with(&format!("splicefuzz: cannot rebuild crashes/{name}: ")),
        "{line}"
    );
    assert!(!copy.exists());

    let second = &list(&place.out.join("crashes"))[1];
    fs::remove_file(place.out.join("splicefuzz/lineage/crashes/000001")).unwrap();
    let line = complaint(&lineage(second, &[]), 4);
    assert!(line.contains("splicefuzz/lineage/crashes/000001"), "{line}");
}

#[test]
fn a_path_that_is_not_a_saved_input_is_refused() {
    let place = campaign("lineage-refused", "");
    let queue = place.out.join("queue");
    symlink("id:000000", queue.join("id:000007")).unwrap();
    for path in [
        place.seeds.join("a"),
        place.seeds.join("id:000000"),
        place.out.join("events.jsonl"),
        queue.clone(),
        queue.join("id:0"),
        queue.join("id:000006"),
        queue.join("id:000007"),
        "/".into(),
        "".into(),
    ] {
        complaint(&lineage(&path, &[]), 2);
    }
    let line = complaint(&lineage(Path::new("a\x1b[2J\r\u{202e}"), &[]), 2);
    assert!(line.contains(r"a\x1b[2J\x0d\xe2\x80\xae"), "{line}");
}

#[test]
fn the_rebuilt_bytes_never_replace_a_file() {
    let place = campaign("lineage-output", "");
    let input = &list(&place.out.join("crashes"))[0];
    let save = |path: &Path| lineage(input, &["-o", path.to_str().unwrap()]);

    let copy = vacant("lineage-copy");
    stdout(&save(&copy), 0);
    assert_eq!(fs::read(&copy).unwrap(), fs::read(input).unwrap());
    assert_eq!(
        fs::metadata(&copy).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let elsewhere = vacant("lineage-elsewhere");
    let symbolic = vacant("lineage-link");
    symlink(&elsewhere, &symbolic).unwrap();
    fs::write(&copy, "mine").unwrap();
    for path in [&copy, &symbolic, &place.out] {
        let line = complaint(&save(path), 2);
        assert!(
            line.contains("cannot write ") && line.contains("exists"),
            "{line}"
        );
    }
    assert_eq!(fs::read(&copy).unwrap(), b"mine");
    assert!(!elsewhere.exists());

    let line = complaint(&save(&elsewhere.join("file")), 4);
    assert!(line.contains("No such file or directory"), "{line}");
    // A name alone is in the current directory.
    let root = vacant("lineage-current");
    fs::create_dir(&root).unwrap();
    let mut command = splicefuzz();
    command
        .current_dir(&root)
        .arg("lineage")
        .arg(input)
        .args(["-o", "copy"]);
    stdout(&finish(start(&mut command)), 0);
    assert_eq!(
        fs::read(root.join("copy")).unwrap(),
        fs::read(input).unwrap()
    );
}
