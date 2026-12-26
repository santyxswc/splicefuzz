/*
 * @file modules.rs
 * @brief From a position to a line of source, and programs of several modules.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief From a position to a line of source, and programs of several modules.

use std::fmt::Write as _;

use splicefuzz_e2e::program;
use splicefuzz_os::shared::SharedRegion;
use splicefuzz_os::spawn::Exit;
use splicefuzz_proto::layout::{
    MAP_FIELDS_LEN, MAP_HEADER_LEN, MAX_MODULES, MODULE_LEN, table_len,
};
use splicefuzz_proto::{AddressTable, ProtoError};

use crate::support::{LONG, bytes, target, tool, visit_position};

#[test]
fn a_position_is_the_same_line_wherever_the_program_is_loaded() {
    let coverage = target("coverage");
    let visit = visit_position(&coverage);
    let tables = [coverage.table(), coverage.table()];
    let [first, second] = tables.each_ref().map(|table| {
        (1..=coverage.guards())
            .map(|guard| {
                let location = table.locate(guard).unwrap();
                (location.offset, location.is_function)
            })
            .collect::<Vec<_>>()
    });
    assert_eq!(first, second);
    // The program was at another address each time, or this shows nothing.
    assert_ne!(tables[0].modules(), tables[1].modules());

    let guard = u32::try_from(visit).unwrap();
    let location = tables[0].locate(guard).unwrap();
    assert_eq!(location.module.path_bytes(), b"");
    let line = tool(
        "llvm-symbolizer",
        &[
            "--obj".into(),
            program("coverage").into(),
            format!("{:#x}", location.offset).into(),
        ],
    );
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testing/programs/coverage.c"
    ))
    .unwrap();
    let expected = 1 + source
        .lines()
        .position(|line| line.contains("static void visit(void)"))
        .unwrap();
    assert!(line.starts_with("visit\n"), "{line}");
    assert!(line.contains(&format!("coverage.c:{expected}:")), "{line}");
}

#[test]
fn a_library_is_counted_by_the_runtime_of_its_program() {
    let split = target("coverage-split");
    let table = split.table();
    let module = |guard| table.locate(guard).unwrap().module.path().to_string();
    // The constructors of the library run first, so its guards come first.
    assert!(module(1).ends_with("/libcoverage-library.so"));
    assert_eq!(module(split.guards()), "");

    let [large, small] = [b"9", b"1"].map(|input| split.observe(input));
    assert_eq!(
        (large.ended.stdout.as_str(), small.ended.stdout.as_str()),
        ("18\n", "0\n")
    );
    let differ = large.reached();
    let differ: Vec<_> = differ
        .symmetric_difference(&small.reached())
        .copied()
        .collect();
    assert_eq!(differ.len(), 2, "{differ:?}");
    for at in differ {
        assert!(module(u32::try_from(at).unwrap()).ends_with("/libcoverage-library.so"));
    }
    // An instrumented constructor ran before the runtime of the program did.
    let constructor = (1..=split.guards())
        .filter(|guard| {
            table.locate(*guard).unwrap().is_function
                && module(*guard).ends_with("/libcoverage-library.so")
        })
        .filter(|guard| small.counts[usize::try_from(*guard).unwrap()] == 1);
    assert_eq!(constructor.count(), 2);
}

#[test]
fn a_module_that_comes_late_counts_in_position_0() {
    let late = target("coverage-late").arg(program("libcoverage-library.so"));
    let seen = late.observe(b"");
    assert_eq!(seen.ended.exit, Exit::Code(0), "{}", seen.ended.stderr);
    assert_eq!(seen.ended.stdout, "69\n");
    assert!(seen.header.flags.is_fixed() && seen.header.flags.has_late_module());
    assert_eq!(seen.header.guards, late.guards());
    assert!(seen.header.late_guards > 2);
    // The constructor, and ten calls of a function with a branch.
    assert_eq!(seen.counts[0], 21);

    // Without the library nothing is late.
    let missing = target("coverage-late").observe(b"");
    assert_eq!(missing.ended.exit, Exit::Code(99));
    assert!(!missing.header.flags.has_late_module());
    assert_eq!((missing.header.late_guards, missing.counts[0]), (0, 0));
}

#[test]
fn a_region_that_is_too_small_loses_positions_and_nothing_else() {
    let coverage = target("coverage");
    let guards = coverage.guards();
    let full = coverage.observe(b"a");
    let mut map = SharedRegion::new(MAP_HEADER_LEN + 3).unwrap();
    let ended = coverage.start(b"a", Some(&map), None).wait(LONG);
    let seen = crate::support::observe(ended, &mut map);
    assert_eq!(seen.ended, full.ended);
    assert!(seen.header.flags.lacks_room() && seen.header.flags.is_fixed());
    assert_eq!(seen.header.guards, guards);
    assert_eq!(seen.counts[1..], full.counts[1..3]);
    let lost: usize = full.counts[3..]
        .iter()
        .map(|count| usize::from(*count))
        .sum();
    assert_eq!(usize::from(seen.counts[0]), lost);

    // A table that is too small says so, and has no entries to believe.
    let map = SharedRegion::new(MAP_HEADER_LEN).unwrap();
    let table = SharedRegion::new(table_len(guards - 1).unwrap()).unwrap();
    let ended = coverage.start(b"", Some(&map), Some(&table)).wait(LONG);
    assert_eq!((ended.exit, ended.stderr.as_str()), (Exit::Code(0), ""));
    assert_eq!(
        AddressTable::decode(&bytes(&table), guards),
        Err(ProtoError::TableTooSmall)
    );
    // One without room for the modules is not used at all.
    let map = SharedRegion::new(MAP_HEADER_LEN).unwrap();
    let table = SharedRegion::new(MAX_MODULES * MODULE_LEN).unwrap();
    let ended = coverage.start(b"", Some(&map), Some(&table)).wait(LONG);
    assert_eq!(
        ended.stderr,
        "splicefuzz: ignoring SPLICEFUZZ_TABLE_FD: the memory file has a wrong size\n"
    );
    assert_eq!(
        AddressTable::decode(&bytes(&table), guards),
        Err(ProtoError::NoMagic)
    );
}

/// @brief Writes bytes as lines of an offset and 16 bytes, without the lines
/// that are all zeros.
///
/// @param bytes The bytes.
///
/// @return The text.
fn dump(bytes: &[u8]) -> String {
    let mut text = format!("length {}\n", bytes.len());
    for (at, line) in bytes.chunks(16).enumerate() {
        if line.iter().any(|byte| *byte != 0) {
            write!(text, "{:06x} ", at * 16).unwrap();
            for byte in line {
                write!(text, "{byte:02x}").unwrap();
            }
            text.push('\n');
        }
    }
    text
}

#[test]
#[ignore = "it writes the fixtures of splicefuzz-proto again"]
fn record_the_fixtures() {
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../splicefuzz-proto/tests/fixtures");
    let coverage = target("coverage");
    let guards = coverage.guards();
    let map = SharedRegion::new(MAP_HEADER_LEN).unwrap();
    let table = SharedRegion::new(table_len(guards).unwrap()).unwrap();
    coverage.start(b"", Some(&map), Some(&table)).wait(LONG);
    let table = bytes(&table);
    let modules = AddressTable::decode(&table, guards)
        .unwrap()
        .modules()
        .len();
    let end = table.len() - (MAX_MODULES - modules) * MODULE_LEN;
    let map = &bytes(&map)[..MAP_FIELDS_LEN];
    std::fs::write(fixtures.join("greeting.txt"), dump(map)).unwrap();
    std::fs::write(fixtures.join("table.txt"), dump(&table[..end])).unwrap();
}
