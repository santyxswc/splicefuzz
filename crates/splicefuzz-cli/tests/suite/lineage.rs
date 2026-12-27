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
fn a_chain_of_entries_is_listed_from_the_seed_down() {
    let place = campaign("lineage-chain", "");
    // Two entries, as a campaign with coverage adds them, and a crash that
    // comes from the last one.
    let plant = |folder: &str, name: &str, number: &str, bytes: &str, record: &str| {
        fs::write(place.out.join(folder).join(name), bytes).unwrap();
        let path = format!("splicefuzz/lineage/{folder}/{number}");
        let record = format!("splicefuzz-lineage 1\n{record}\n");
        fs::write(place.out.join(path), record).unwrap();
    };
    let byte = |offset: u32, value: &str| format!("set-byte {offset} {value}");
    let from = |parent, operations: &str| format!("parent {parent}\n{operations}");
    let (first, second) = (byte(0, "67"), byte(1, "6f"));
    plant("queue", "id:000003", "000003", "game\n", &from(0, &first));
    let both = format!("{second}\n{}", byte(2, "6e"));
    plant("queue", "id:000004", "000004", "gone\n", &from(3, &both));
    let crash = "id:000099,sig:06";
    plant("crashes", crash, "000099", "gone\n", "parent 4");

    let path = place.out.join("crashes").join(crash);
    let text = stdout(&lineage(&path, &[]), 0);
    assert_eq!(
        text,
        format!(
            "seed       queue/id:000000\n\
             input      queue/id:000003, after 1 operation\n  {first}\n\
             input      queue/id:000004, after 2 operations\n  {second}\n  {}\n\
             input      crashes/{crash}, after 0 operations\n\
             rebuilt    5 bytes, equal to the stored file\n",
            byte(2, "6e")
        )
    );
    let json = parse(&stdout(&lineage(&path, &["--format", "json"]), 0));
    let steps: Vec<_> = json["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| step["input"].as_str().unwrap())
        .collect();
    let crash = format!("crashes/{crash}");
    let expected = ["queue/id:000000", "queue/id:000003", "queue/id:000004"];
    assert_eq!(steps[..3], expected);
    assert_eq!(steps[3], crash);

    // The entry in the middle is not what its record says.
    fs::write(place.out.join("queue/id:000003"), "gate\n").unwrap();
    let line = complaint(&lineage(&path, &[]), 4);
    assert!(
        line.contains("queue/id:000003 is not what its lineage gives"),
        "{line}"
    );
    fs::remove_file(place.out.join("splicefuzz/lineage/queue/000003")).unwrap();
    let line = complaint(&lineage(&path, &[]), 4);
    assert!(
        line.contains("queue/id:000004 comes from entry 3 of the queue, which is not there"),
        "{line}"
    );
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

#[test]
fn bytes_that_an_operation_carries_are_safe_and_cut_and_rebuild_the_input() {
    let place = campaign("lineage-carried", "");
    let long = "ff".repeat(40);
    let record = format!(
        "splicefuzz-lineage 1\nparent 0\n\
         insert-bytes 1 1b5b33316d\noverwrite-bytes 0 22\ninsert-bytes 10 {long}\n"
    );
    // The first seed is "name" and a line feed.
    let mut bytes = b"\"\x1b[31mame\n".to_vec();
    bytes.extend([0xff; 40]);
    let name = "id:000099,sig:06";
    let path = place.out.join("crashes").join(name);
    fs::write(&path, &bytes).unwrap();
    let place_of_record = place.out.join("splicefuzz/lineage/crashes/000099");
    fs::write(&place_of_record, record).unwrap();

    let start = r"\xff".repeat(32);
    let shown = [
        r"insert-bytes 1 (5 bytes) \x1b[31m".to_owned(),
        "overwrite-bytes 0 (1 byte) \"".to_owned(),
        format!("insert-bytes 10 (40 bytes) {start}"),
    ];
    let output = lineage(&path, &[]);
    let text = stdout(&output, 0);
    for line in &shown {
        assert!(text.contains(&format!("\n  {line}")), "{text}");
    }
    assert!(!text.contains(&r"\xff".repeat(33)), "{text}");
    assert!(
        text.bytes()
            .all(|byte| byte == b'\n' || (b' '..=b'~').contains(&byte))
    );

    let json = parse(&stdout(&lineage(&path, &["--format", "json"]), 0));
    let operations = json["steps"][1]["operations"].as_array().unwrap();
    assert_eq!(operations.len(), 3);
    for (operation, line) in operations.iter().zip(&shown) {
        assert!(operation.as_str().unwrap().starts_with(line), "{operation}");
    }

    // Capital digits are another text for the same bytes, so they are refused.
    let record = fs::read_to_string(&place_of_record).unwrap();
    fs::write(&place_of_record, record.replace("1b5b", "1B5B")).unwrap();
    assert!(complaint(&lineage(&path, &[]), 4).contains("line 3"));
}
