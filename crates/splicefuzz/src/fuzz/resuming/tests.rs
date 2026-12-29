/*
 * @file tests.rs
 * @brief Tests of what is read of a campaign before this process is confined.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Tests of what is read of a campaign before this process is confined.

use std::path::PathBuf;

use splicefuzz_core::mutation::CarriedBytes;
use splicefuzz_core::rng::Rng;
use splicefuzz_exec::ResourceLimits;
use splicefuzz_mutators::HavocConfig;

use super::*;
use crate::{Budget, SandboxOptions};

/// @brief Changes the options of a campaign.
type Change = fn(&mut FuzzOptions);

/// @brief Every setting.
const ALL: [Setting; 20] = [
    Setting::Seed,
    Setting::Deterministic,
    Setting::MaxLen,
    Setting::MaxFindings,
    Setting::Coverage,
    Setting::Buckets,
    Setting::Schedule,
    Setting::Favored,
    Setting::Cost,
    Setting::Trim,
    Setting::BlockSizes,
    Setting::Splice,
    Setting::Walk,
    Setting::Comparisons,
    Setting::AutoDictionary,
    Setting::Dictionaries,
    Setting::Executor,
    Setting::Iterations,
    Setting::Timeout,
    Setting::HangTimeout,
];

/// @brief The options that name the target of the tests, and nothing else.
///
/// @return The options.
fn bare() -> FuzzOptions {
    let mut options = FuzzOptions::new("", "out", "target");
    options.args = vec!["@@".into(), "a b".into()];
    options.env = vec![("NAME".into(), "secret".into()), ("B".into(), "".into())];
    options
}

/// @brief Options of which every one is not the default.
///
/// @return The options.
fn unusual() -> FuzzOptions {
    let mut options = bare();
    options.seed = Some(u64::MAX);
    options.deterministic = true;
    options.budget = Some(Budget::Executions(2000));
    options.max_len = 99;
    options.max_findings = NonZeroUsize::new(3).unwrap();
    options.coverage = CoverageMode::Guards { maximum: 77 };
    options.buckets = Buckets::V5;
    options.schedule = Schedule::Fast;
    options.favored = false;
    options.cost = Some(Cost::Work);
    options.trim = true;
    options.mutations = Mutations {
        blocks: BlockSizes::Even,
        splice: false,
        walk: Some(Mutations::WALK_INPUTS),
        tokens: 0,
        comparisons: true,
        auto_dictionary: true,
    };
    options.executor = Some(ExecutorKind::Persistent);
    options.iterations = NonZeroU32::new(5).unwrap();
    options.timeout = Some(Duration::from_millis(1500));
    options.hang_timeout = Some(Duration::from_secs(9));
    options
}

/// @brief Writes the parameters of a campaign.
///
/// @param options Its options.
///
/// @param words The words of its dictionaries.
///
/// @return The text.
fn text(options: &FuzzOptions, words: &Dictionary) -> String {
    let mut config = options.config(options.seed.unwrap_or(7)).unwrap();
    config.mutations.tokens = words.tokens().len();
    let havoc = HavocConfig {
        max_len: options.max_len,
        ..HavocConfig::default()
    };
    let sandbox = SandboxOptions::default().resolve().unwrap().report;
    parameters::describe(
        options,
        &config,
        &havoc,
        words,
        options.executor.unwrap_or(ExecutorKind::ForkExec),
        &ResourceLimits::default(),
        &sandbox,
    )
}

/// @brief No words.
///
/// @return The dictionary.
fn nothing() -> Dictionary {
    Dictionary::new(Vec::new())
}

#[test]
fn what_nobody_names_is_as_it_was() {
    let words = [&b"GET"[..], b"\"\\\n", b"\xff"];
    let words = Dictionary::new(words.into_iter().filter_map(CarriedBytes::new).collect());
    let mut blind = bare();
    blind.coverage = CoverageMode::Off;
    let mut plain = bare();
    plain.seed = Some(7);
    for began in [unusual(), blind, plain] {
        let written = text(&began, &words);
        let recorded = Recorded::new(&written);
        let mut options = bare();
        options.budget = began.budget;
        let (options, found) = recorded.complete(options, &[]).unwrap();
        assert_eq!(found.as_ref(), Some(&words));
        assert_eq!(text(&options, &words), written);
        recorded.check_target(&options).unwrap();
        assert_eq!(recorded.check(&written).unwrap(), Vec::<String>::new());
        assert_eq!(recorded.hash, Fnv::of(written.as_bytes()));
    }
}

#[test]
fn what_somebody_names_stays_and_has_to_agree() {
    let recorded = Recorded::new(&text(&unusual(), &nothing()));
    let mut agreed = bare();
    agreed.max_len = 99;
    let (options, words) = recorded.complete(agreed.clone(), &ALL).unwrap();
    assert_eq!((options, words), (agreed, None));

    let names = [
        (Setting::Seed, "--seed"),
        (Setting::Deterministic, "--deterministic"),
        (Setting::MaxFindings, "--max-findings"),
        (Setting::Coverage, "--max-edges"),
        (Setting::Buckets, "--buckets"),
        (Setting::Schedule, "--schedule"),
        (Setting::Favored, "--no-favored"),
        (Setting::Trim, "--trim"),
        (Setting::BlockSizes, "--block-sizes"),
        (Setting::Splice, "--no-splice"),
        (Setting::Walk, "--walk"),
        (Setting::Comparisons, "--cmp"),
        (Setting::AutoDictionary, "--auto-dictionary"),
        (Setting::Executor, "--executor"),
        (Setting::Iterations, "--iterations"),
        (Setting::Timeout, "--timeout"),
        (Setting::HangTimeout, "--hang-timeout"),
    ];
    for (setting, expected) in names {
        let mut options = bare();
        options.budget = Some(Budget::Executions(2000));
        // Another value than the one of the campaign, and one that can be used with the
        // others.
        options.timeout = Some(Duration::from_secs(3));
        options.hang_timeout = Some(Duration::from_secs(8));
        let (options, _) = recorded.complete(options, &[setting]).unwrap();
        let error = recorded.check(&text(&options, &nothing())).unwrap_err();
        let ResumeError::Contradiction { option, .. } = &error else {
            panic!("{error:?}");
        };
        assert_eq!(*option, expected);
    }
    // These two are compared before anything else is looked at.
    let mut options = bare();
    options.coverage = CoverageMode::Off;
    for (setting, expected) in [
        (Setting::MaxLen, "`--max-len` cannot"),
        (Setting::Coverage, "`--blind` cannot"),
    ] {
        let error = recorded.complete(options.clone(), &[setting]).unwrap_err();
        assert!(error.to_string().starts_with(expected), "{error}");
    }
    let mut options = bare();
    options.cost = Some(Cost::Time);
    options.deterministic = false;
    let given = [Setting::Cost, Setting::Deterministic];
    let (options, _) = recorded.complete(options, &given).unwrap();
    let error = recorded.check(&text(&options, &nothing())).unwrap_err();
    let message = "`--cost` cannot change when a campaign goes on: it began with `cost work`, \
                   and the options say `cost time`";
    assert_eq!(error.to_string(), message);
}

#[test]
fn the_target_has_to_be_given_again_and_no_value_of_a_variable_is_shown() {
    let recorded = Recorded::new(&text(&bare(), &nothing()));
    recorded.check_target(&bare()).unwrap();
    let refused = |change: Change| {
        let mut options = bare();
        change(&mut options);
        recorded.check_target(&options).unwrap_err().to_string()
    };
    let message = refused(|options| options.target = "other\x1b".into());
    let expected = "`TARGET` cannot change when a campaign goes on: it began with \
                    `target target`, and the options say `target other\\x1b`";
    assert_eq!(message, expected);
    for message in [
        refused(|options| drop(options.args.pop())),
        refused(|options| options.args.push("more".into())),
        refused(|options| options.args.swap(0, 1)),
        refused(|options| options.args.clear()),
    ] {
        assert!(message.starts_with("`TARGET` cannot change"), "{message}");
    }
    let changes: [(Change, &str); 4] = [
        (|options| options.env[0].1 = "hidden".into(), "NAME"),
        (|options| drop(options.env.pop()), "B"),
        (|options| options.env.clear(), "NAME"),
        (
            |options| options.env.push(("C".into(), "hidden".into())),
            "C",
        ),
    ];
    for (change, name) in changes {
        let message = refused(change);
        let end = format!("the variable {name} is not as it was");
        assert!(message.ends_with(&end), "{message}");
        assert!(!message.contains("secret") && !message.contains("hidden"));
    }
}

#[test]
fn how_much_the_target_may_use_and_where_it_runs_can_change() {
    let before = text(&bare(), &nothing());
    let after = before
        .replace("budget-executions none", "budget-executions 9")
        .replace("file-size-limit none", "file-size-limit 5")
        .replace("sandbox none", "sandbox pid\nprocess-limit 3");
    assert_ne!(before, after);
    let changed = Recorded::new(&before).check(&after).unwrap();
    let expected = [
        ("file-size-limit none", "file-size-limit 5"),
        ("no process-limit", "process-limit 3"),
        ("sandbox none", "sandbox pid"),
    ]
    .map(|(one, other)| format!("the campaign began with `{one}`, and goes on with `{other}`"));
    assert_eq!(changed, expected);
    // Whether running out of memory is a bug decides what is saved.
    let after = before.replace("oom-is-bug off", "oom-is-bug on");
    let error = Recorded::new(&before).check(&after).unwrap_err();
    assert!(error.to_string().starts_with("`--oom-is-bug` cannot"));
}

#[test]
fn a_line_that_is_missing_wrong_or_there_twice_is_named() {
    let whole = text(&unusual(), &nothing());
    let named = |text: &str| match Recorded::new(text).complete(bare(), &[]) {
        Ok(_) => None,
        Err(ResumeError::Parameters { line }) => Some(line),
        Err(error) => panic!("{error}"),
    };
    assert_eq!(named(&whole), None);
    // These say nothing that has to be read, and are only compared.
    let compared = [
        "max-block",
        "max-stack",
        "coverage",
        "calibration-runs",
        "dictionary-tokens",
        "budget-executions",
        "file-size-limit",
        "memory-limit",
        "memory-limit-kind",
        "oom-is-bug",
        "sandbox",
        "target",
        "argument",
        "env",
    ];
    let mut read = 0;
    for line in whole.lines() {
        let (name, _) = line.split_once(' ').unwrap();
        if compared.contains(&name) || name == "version" {
            continue;
        }
        read += 1;
        for other in [
            "",
            &format!("{line}\n{line}\n"),
            &format!("{name} \u{e9}\n"),
        ] {
            let text = whole.replace(&format!("{line}\n"), other);
            assert_eq!(named(&text), Some(name), "{other}");
        }
    }
    assert_eq!(read, 20);
    let text = format!("{whole}token \"\\x4\"\n");
    assert_eq!(named(&text), Some("token"));
    let text = format!("{whole}token \"more\"\nunknown 1\n");
    let error = Recorded::new(&text).check(&whole).unwrap_err();
    assert!(error.to_string().starts_with("`--dictionary` cannot"));
    let error = Recorded::new(&format!("{whole}unknown 1\n")).check(&whole);
    let message = error.unwrap_err().to_string();
    assert!(message.ends_with("see its line `another one`"), "{message}");
    let error = Recorded::new(&whole.replace("max-stack 64", "max-stack 9")).check(&whole);
    let message = error.unwrap_err().to_string();
    assert!(message.ends_with("see its line `max-stack`"), "{message}");

    let version = format!("version {}", env!("CARGO_PKG_VERSION"));
    let text = whole.replace(&version, "version 9.9.9\x1b[2J\u{202e}");
    let error = Recorded::new(&text).complete(bare(), &[]).unwrap_err();
    let message = "version 9.9.9\\x1b[2J\\xe2\\x80\\xae began the campaign, and only the same one \
                   can go on with it";
    assert_eq!(error.to_string(), message);
}

#[test]
fn a_text_that_somebody_made_up_does_nothing_but_be_refused() {
    let whole = text(&unusual(), &nothing()).into_bytes();
    let pieces: [&[u8]; 12] = [
        b"\n",
        b" ",
        b"none",
        b"-1",
        b"0",
        b"18446744073709551616",
        b"18446744073709551615",
        b"token \"\\",
        b"env =",
        b"target /bin/sh\n",
        b"\xf0\x9f\x92\xa5",
        b"\0\x1b[2J",
    ];
    let mut rng = Rng::from_seed(1);
    let mut below = |limit: usize| {
        let limit = u64::try_from(limit.max(1)).unwrap();
        usize::try_from(rng.next_u64() % limit).unwrap()
    };
    let (mut accepted, mut refused) = (0, 0);
    for round in 0..20_000 {
        let mut bytes = whole.clone();
        for _ in 0..=below(3) {
            let at = below(bytes.len());
            match below(5) {
                0 => bytes.truncate(at),
                1 => bytes[at] ^= 1 << below(8),
                2 => drop(bytes.drain(at..(at + below(40)).min(bytes.len()))),
                3 => {
                    let line = bytes[at..].to_vec();
                    bytes.extend(line);
                }
                _ => drop(bytes.splice(at..at, pieces[below(pieces.len())].iter().copied())),
            }
            if bytes.is_empty() {
                break;
            }
        }
        // What is no text is refused where it is read.
        let text = String::from_utf8_lossy(&bytes);
        let recorded = Recorded::new(&text);
        match recorded.complete(bare(), &[]) {
            Ok((options, _)) => {
                accepted += 1;
                // Nothing of it chooses what runs, where, or what it may do.
                let own = bare();
                assert_eq!(
                    (&options.target, &options.args, &options.env),
                    (&own.target, &own.args, &own.env)
                );
                assert_eq!(options.output, PathBuf::from("out"));
                assert_eq!(options.seeds, PathBuf::new());
                assert_eq!(options.dictionaries, Vec::<PathBuf>::new());
                assert_eq!((options.limits, options.sandbox), (own.limits, own.sandbox));
                assert_eq!(options.budget, None);
            }
            Err(error) => {
                refused += 1;
                let message = error.to_string();
                assert!(message.is_ascii() && !message.contains('\x1b'), "{round}");
            }
        }
        for outcome in [
            recorded.check_target(&bare()),
            recorded.check(&String::from_utf8_lossy(&whole)).map(drop),
        ] {
            if let Err(error) = outcome {
                let message = error.to_string();
                let is_plain = message.bytes().all(|byte| (b' '..=b'~').contains(&byte));
                assert!(is_plain && message.len() < 900, "{round}: {message}");
            }
        }
    }
    assert!(accepted > 1000 && refused > 1000, "{accepted} {refused}");
}

#[test]
fn a_program_is_known_by_its_size_and_its_bytes() {
    let path = std::env::temp_dir().join(format!("splicefuzz-subject-{}", std::process::id()));
    let bytes = vec![7; CHUNK * 2 + 5];
    std::fs::write(&path, &bytes).unwrap();
    let found = subject(&path, 9);
    let expected = Subject {
        program_len: u64::try_from(bytes.len()).unwrap(),
        program: Fnv::of(&bytes),
        parameters: 9,
    };
    assert_eq!(found, expected);
    std::fs::remove_file(&path).unwrap();
    // What cannot be read has no hash.
    let found = subject(&path, 9);
    assert_eq!((found.program_len, found.program), (0, 0));
    let found = subject(&std::env::temp_dir(), 9);
    assert_eq!(found.program, 0);
}
