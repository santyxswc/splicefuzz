/*
 * @file dictionary.rs
 * @brief Campaigns with dictionaries and with the other switches of the mutations.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Campaigns with dictionaries and with the other switches of the mutations.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::campaign::{Place, all_rebuild, finish, start};
use crate::support::{complaint, harmless, parse, stdout};

/// @brief The word of `targets/roadblocks/whole-word.c`, a quote, a backslash and
/// bytes that are not text.
const WORDS: &str = "# comment\nword=\"SPLICED!\"\nmarks=\"\\\"\\\\\\x1b\\xff\"\n";

/// @brief The seed of the campaigns.
const SEED: [(&str, &[u8]); 1] = [("a", b"AAAAAAAA")];

/// @brief Writes a dictionary next to the seeds.
///
/// @param place The campaign.
///
/// @param name The name of the file.
///
/// @param text Its bytes.
///
/// @return The file.
fn write(place: &Place, name: &str, text: impl AsRef<[u8]>) -> PathBuf {
    let path = place.seeds.with_file_name(name);
    fs::write(&path, text).unwrap();
    path
}

/// @brief Runs a campaign on the target with the word.
///
/// @param place The directories.
///
/// @param options The options, separated by spaces.
///
/// @param dictionaries The dictionaries.
///
/// @return What the program did.
fn run(place: &Place, options: &str, dictionaries: &[&Path]) -> Output {
    let mut command = place.guided(options);
    for dictionary in dictionaries {
        command.arg("-x").arg(dictionary);
    }
    command.arg("--").arg(splicefuzz_e2e::program("whole-word"));
    finish(start(&mut command))
}

/// @brief Reads the parameters of a campaign.
///
/// @param place The campaign.
///
/// @return Their text.
fn parameters(place: &Place) -> String {
    let bytes = fs::read(place.out.join("splicefuzz/parameters")).unwrap();
    harmless(&bytes);
    String::from_utf8(bytes).unwrap()
}

#[test]
fn a_campaign_repeats_with_the_words_of_its_own_parameters() {
    let place = Place::new("words-first", &SEED);
    let file = write(&place, "words", WORDS);
    // The second one only repeats a word.
    let other = write(&place, "other", "\"SPLICED!\"\n");
    let options = "--deterministic --seed 3 --budget 6000x --max-len 48 --walk";
    let text = stdout(&run(&place, options, &[&file, &other]), 1);
    assert!(text.contains("\ndictionary 2 words\n"), "{text}");
    let repeat = text
        .lines()
        .find(|line| line.starts_with("repeat "))
        .unwrap();
    assert!(repeat.contains(" --walk -x /"), "{repeat}");
    assert!(repeat.contains("/words -x /"), "{repeat}");
    assert!(repeat.contains("/other --executor "), "{repeat}");
    all_rebuild(&place);
    let started = &place.events()[0];
    assert_eq!(started["event"], "started");
    assert_eq!(started["mutations"]["dictionary_tokens"], 2);
    assert_eq!(started["mutations"]["walk_inputs"], 65536);

    let written = parameters(&place);
    assert!(written.contains("\ndictionary-tokens 2\n"), "{written}");
    assert!(
        written.ends_with("\ntoken \"SPLICED!\"\ntoken \"\\\"\\\\\\x1b\\xff\"\n")
            || written.ends_with("\ntoken \"\\\"\\\\\\x1b\\xff\"\ntoken \"SPLICED!\"\n"),
        "{written}"
    );
    // As the documentation says how to get them.
    let output = Command::new("sed")
        .args(["-n", "s/^token //p"])
        .arg(place.out.join("splicefuzz/parameters"))
        .output();
    let again = Place::new("words-again", &SEED);
    let file = write(&again, "from-parameters", output.unwrap().stdout);
    stdout(&run(&again, &format!("{options} --quiet"), &[&file]), 1);
    assert_eq!(again.tree(), place.tree());

    // Without them it is another campaign, and it does not find the word.
    let without = Place::new("words-without", &SEED);
    stdout(&run(&without, &format!("{options} --quiet"), &[]), 0);
}

#[test]
fn a_blind_campaign_has_words_and_walks_too() {
    let place = Place::new("words-blind", &SEED);
    let file = write(&place, "words", WORDS);
    let options = "--blind --deterministic --seed 1 --budget 3000x --max-len 48 --walk";
    let text = stdout(&run(&place, options, &[&file]), 1);
    assert!(text.contains("\ncrashed with SIGSEGV") || text.contains("SIGSEGV"));
    assert!(text.contains("x --deterministic --walk -x /"), "{text}");
    assert!(parameters(&place).contains("\nsplice off\nwalk-inputs 65536\n"));
    all_rebuild(&place);
}

#[test]
fn a_file_that_is_no_dictionary_is_refused_and_nothing_starts() {
    let place = Place::new("words-refused", &SEED);
    let refused = |file: &Path| {
        let line = complaint(&run(&place, "--budget 10x", &[file]), 2);
        assert!(!place.out.exists(), "{line}");
        line
    };
    for (name, text, reason) in [
        ("open", &b"good=\"yes\"\nbad=\"no"[..], "line 2"),
        ("binary", b"\x7fELF\x02\x01\x01\0\0", "line 1"),
        ("escape", b"a=\"\\x1\"\n", "line 1"),
        ("raw", b"\n\na=\"\x1b[2J\"\n", "line 3"),
        ("empty-word", b"a=\"\"\n", "line 1"),
        (
            "line\x1b[2J",
            b"\x1b[31m\n",
            r"line\x1b[2J is not a dictionary",
        ),
    ] {
        let line = refused(&write(&place, name, text));
        assert!(line.contains(reason), "{line}");
    }
    // Larger than any dictionary, and what is not a file. Nothing waits for them.
    let large = write(&place, "large", "");
    let file = fs::OpenOptions::new().write(true).open(&large).unwrap();
    file.set_len(10_000_000_000).unwrap();
    let link = large.with_file_name("link");
    symlink(write(&place, "words", WORDS), &link).unwrap();
    let fifo = large.with_file_name("fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let missing = large.with_file_name("missing");
    for path in [
        &large,
        &link,
        &fifo,
        &missing,
        &place.seeds,
        Path::new("/dev/zero"),
    ] {
        let reason = refused(path);
        assert!(reason.contains("cannot read the dictionary /"), "{reason}");
    }
    // It takes no room on the disk, but whoever measures the directory sees its size.
    file.set_len(0).unwrap();
}

#[test]
fn the_limit_of_the_words_is_for_all_the_files_together() {
    let place = Place::new("words-limit", &SEED);
    let words = |numbers: std::ops::Range<u32>| {
        let lines: Vec<String> = numbers.map(|number| format!("\"w{number}\"")).collect();
        lines.join("\n")
    };
    let limit = 1 << 14;
    let half = write(&place, "half", words(0..limit / 2));
    let rest = write(&place, "rest", words(limit / 2..limit));
    let more = write(&place, "more", "\"one more\"\n");
    let line = complaint(&run(&place, "--budget 10x", &[&half, &rest, &more]), 2);
    assert!(line.contains("/more is not a dictionary: "), "{line}");
    assert!(!place.out.exists());
    let options = "--budget 10x --quiet --format json";
    let summary = parse(&stdout(&run(&place, options, &[&half, &rest]), 0));
    assert_eq!(summary["mutations"]["dictionary_tokens"], limit);
}

#[test]
fn words_above_the_level_are_counted_and_not_used() {
    let place = Place::new("words-level", &SEED);
    let file = write(&place, "words", "a=\"x\"\nb@1=\"y\"\nc@2=\"z\"\n");
    let output = run(&place, "--budget 10x --quiet", &[&file]);
    stdout(&output, 0);
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(
        errors.contains(
            "warning: 2 words of the dictionaries are not used, because their level is above 0"
        ),
        "{errors}"
    );
    let written = parameters(&place);
    assert!(written.contains("\ndictionary-tokens 1\n"), "{written}");
    assert!(written.ends_with("\ntoken \"x\"\n"), "{written}");
}

#[test]
fn the_cost_of_an_entry_can_be_chosen_and_does_not_contradict_the_rest() {
    let place = Place::new("cost", &SEED);
    let options = "--deterministic --cost time --budget 10x";
    let line = complaint(&run(&place, options, &[]), 2);
    assert_eq!(
        line,
        "splicefuzz: a deterministic campaign cannot have the time of an entry as its cost"
    );
    assert!(!place.out.exists());

    // With the work as its cost no clock decides, so there is a line to repeat it.
    let options = "--seed 2 --cost work --budget 400x --quiet";
    let text = stdout(&run(&place, options, &[]), 0);
    assert!(text.contains("\nrepeat     --seed 2 "), "{text}");
    assert!(
        text.contains(" --schedule explore --cost work --executor"),
        "{text}"
    );
    assert!(parameters(&place).contains("\ncost work\n"));
    let place = Place::new("cost-time", &SEED);
    let text = stdout(&run(&place, "--cost time --budget 400x --quiet", &[]), 0);
    assert!(text.contains("\nrepeat     not exactly"), "{text}");
    assert!(parameters(&place).contains("\ncost time\n"));
}

#[test]
fn entries_are_trimmed_only_if_it_is_asked_and_the_last_word_counts() {
    for (number, (options, line, repeated)) in [
        ("", "none", false),
        ("--trim", "512", true),
        ("--trim --no-trim", "none", false),
        ("--no-trim --trim", "512", true),
        ("--no-trim", "none", false),
    ]
    .into_iter()
    .enumerate()
    {
        let place = Place::new(&format!("trim-{number}"), &SEED);
        let options = format!("--deterministic --budget 100x --quiet {options}");
        let text = stdout(&run(&place, &options, &[]), 0);
        assert_eq!(text.contains("\ntrimming   "), repeated, "{text}");
        assert_eq!(text.contains(" --trim --executor "), repeated, "{text}");
        let line = format!("\ntrim-executions {line}\n");
        assert!(parameters(&place).contains(&line), "{options}");
    }
}

#[test]
fn every_switch_reaches_a_real_target_and_repeats() {
    let seeds: [(&str, &[u8]); 2] = [("a", b"key=value"), ("b", b"AAAAAAAA")];
    let mut trees = Vec::new();
    for (number, options) in [
        "",
        "--no-splice",
        "--walk",
        "--block-sizes even",
        "--trim",
        "--walk --no-splice --block-sizes even --schedule fast --trim",
        "--schedule uniform --walk --trim --no-trim",
    ]
    .iter()
    .enumerate()
    {
        let campaign = |round: u32| {
            let place = Place::new(&format!("switch-{number}-{round}"), &seeds);
            let file = write(&place, "words", WORDS);
            let mut command = place.guided(&format!(
                "--deterministic --quiet --seed 5 --budget 1500x --max-len 64 {options}"
            ));
            command.arg("-x").arg(file);
            command
                .arg("--")
                .arg(splicefuzz_e2e::program("planted-harness"));
            stdout(&finish(start(&mut command)), 1);
            place
        };
        let place = campaign(0);
        all_rebuild(&place);
        let tree = place.tree();
        assert!(tree == campaign(1).tree(), "{options}");
        trees.push(tree);
    }
    for (number, tree) in trees.iter().enumerate() {
        let inputs = |tree: &std::collections::BTreeMap<PathBuf, Vec<u8>>| {
            let mut tree = tree.clone();
            tree.remove(Path::new("splicefuzz/parameters"));
            tree
        };
        // Splicing waits for a cycle that gives nothing, which is later than this.
        for other in trees[..number].iter().skip(usize::from(number == 1)) {
            assert!(inputs(tree) != inputs(other), "{number} changes nothing");
        }
    }
}
