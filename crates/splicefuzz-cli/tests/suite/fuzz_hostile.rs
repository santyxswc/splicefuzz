/*
 * @file fuzz_hostile.rs
 * @brief Seeds and targets that try to control the terminal during a campaign.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Seeds and targets that try to control the terminal during a campaign.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;

use crate::campaign::{Place, all_rebuild, finish, list, on, start};
use crate::support::{complaint, harmless, parse, stdout};

/// @brief A name with an escape sequence, a carriage return, a line feed, the
/// character that turns the direction of the text, and a byte that is not text.
const NAME: &[u8] = b"a\x1b[2J\r\n\xe2\x80\xae\xff";

/// @brief The same name, as it is shown.
const SHOWN: &str = r"a\x1b[2J\x0d\x0a\xe2\x80\xae\xff";

#[test]
fn the_name_of_a_seed_is_always_escaped() {
    for format in ["text", "json"] {
        let place = Place::new(&format!("hostile-seed-{format}"), &[("b", b"seed")]);
        // One that is used, and one that is not.
        let name = OsStr::from_bytes(NAME);
        fs::write(place.seeds.join(name), "other").unwrap();
        let mut trap = NAME.to_vec();
        trap.push(b'2');
        fs::create_dir(place.seeds.join(OsStr::from_bytes(&trap))).unwrap();

        let output = place.run(&format!("--budget 20x --format {format}"), "echo-input");
        // It checks both outputs.
        let text = stdout(&output, 0);
        let warning = format!("the seed {SHOWN}2 is not used: it is not a regular file");
        let errors = String::from_utf8(output.stderr).unwrap();
        assert!(errors.contains(&warning), "{errors}");
        if format == "json" {
            assert_eq!(parse(&text)["warnings"][0], warning);
        }
        harmless(&fs::read(place.out.join("events.jsonl")).unwrap());
        assert_eq!(place.events()[1]["name"], format!("{SHOWN}2"));
        let seeds = fs::read(place.out.join("splicefuzz/seeds")).unwrap();
        harmless(&seeds);
        assert!(String::from_utf8(seeds).unwrap().contains(SHOWN));
    }
}

#[test]
fn what_the_target_writes_does_not_reach_the_terminal() {
    for format in ["text", "json"] {
        let seeds: [(&str, &[u8]); 2] = [("a", b"ok then"), ("b", b"ok, another")];
        let place = Place::new(&format!("hostile-target-{format}"), &seeds);
        let options = format!("--seed 1 --budget 200x --format {format}");
        let output = place.run(&options, "hostile-crash");
        let text = stdout(&output, 1);
        assert!(!text.contains("no findings"), "{text}");
        harmless(&fs::read(place.out.join("events.jsonl")).unwrap());
        // It is kept as it was, for whoever looks at it with care.
        let report = &list(&place.out.join("splicefuzz/diagnostics/crashes"))[0];
        assert!(fs::read(report).unwrap().starts_with(b"\x1b[2J"));
        all_rebuild(&place);
    }
}

#[test]
fn the_names_of_the_directories_and_of_the_target_are_escaped() {
    let mut place = Place::new("hostile-output", &[("b", b"seed")]);
    place.out = place.out.with_file_name(OsStr::from_bytes(NAME));
    let target = place.seeds.with_file_name(OsStr::from_bytes(b"t\x1b\r"));
    fs::copy(splicefuzz_e2e::program("echo-input"), &target).unwrap();
    let mut command = place.fuzz("--budget 10x");
    command.arg("--").arg(&target).arg("@@");
    let text = stdout(&finish(start(&mut command)), 0);
    assert!(text.contains(SHOWN), "{text}");
    assert!(text.contains(r"/t\x1b\x0d"), "{text}");
    harmless(&fs::read(place.out.join("splicefuzz/parameters")).unwrap());

    // The errors too: the directory is not empty any more.
    let mut command = place.fuzz("--budget 10x");
    let output = finish(start(on(&mut command, "echo-input")));
    assert!(complaint(&output, 2).contains(SHOWN));
}
