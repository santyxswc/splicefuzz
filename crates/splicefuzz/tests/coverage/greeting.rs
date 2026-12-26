/*
 * @file greeting.rs
 * @brief A target says how many guards it has, without running.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief A target says how many guards it has, without running.

use splicefuzz_e2e::program;
use splicefuzz_os::spawn::Exit;
use splicefuzz_proto::layout::*;
use splicefuzz_proto::{AddressTable, MapHeader, ProtoError};

use crate::support::{target, tool};

#[test]
fn the_guards_are_announced_and_main_does_not_run() {
    for name in [
        "coverage",
        "coverage-asan",
        "coverage-ubsan",
        "coverage-static",
        "coverage-checked",
        "coverage-split",
        "coverage-late",
    ] {
        let (ended, guards) = target(name).greet();
        // The first thing that main of `coverage` does is to print a word.
        assert_eq!(ended.exit, Exit::Code(0), "{name}");
        assert_eq!((ended.stdout.as_str(), ended.stderr.as_str()), ("", ""));
        assert!(guards.unwrap() > 2, "{name}: {guards:?}");
    }
    assert_eq!(target("coverage").alone(b"").stdout, "main\n");
}

#[test]
fn a_sanitizer_can_change_the_number_of_guards() {
    let guards = ["coverage", "coverage-asan", "coverage-ubsan"].map(|name| target(name).guards());
    // Each build has its own map, so nothing may assume that they agree. The
    // checks of UndefinedBehaviorSanitizer are branches.
    assert!(guards[2] > guards[0], "{guards:?}");
}

#[test]
fn a_program_that_is_not_instrumented_is_refused() {
    let (ended, guards) = target("coverage-plain").greet();
    assert_eq!(ended.stdout, "main\n");
    assert_eq!(guards, Err(ProtoError::NoMagic));
}

/// @brief Writes fields at their positions, over zeros.
///
/// @param len How many bytes there are.
///
/// @param fields The position and the bytes of each field.
///
/// @return The bytes.
fn layout(len: usize, fields: &[(usize, &[u8])]) -> Vec<u8> {
    let mut bytes = vec![0; len];
    for (at, field) in fields {
        bytes[*at..at + field.len()].copy_from_slice(field);
    }
    bytes
}

#[test]
fn both_languages_agree_about_every_byte() {
    // The program fills the structures of the C header by the names of their
    // fields. Here the same values go to the positions that Rust reads.
    let map = target("protocol-bytes").arg("map").output(MAP_FIELDS_LEN);
    let expected = layout(
        MAP_FIELDS_LEN,
        &[
            (MAP_MAGIC_AT, &MAP_MAGIC.to_ne_bytes()),
            (MAP_VERSION_AT, &VERSION.to_ne_bytes()),
            (
                MAP_FLAGS_AT,
                &(MAP_FLAG_FIXED | MAP_FLAG_LATE_MODULE).to_ne_bytes(),
            ),
            (MAP_GUARDS_AT, &0x0102_0304_u32.to_ne_bytes()),
            (MAP_LATE_GUARDS_AT, &0x0506_0708_u32.to_ne_bytes()),
        ],
    );
    assert_eq!(map, expected);
    let header = MapHeader::decode(&map).unwrap();
    assert_eq!(
        (header.guards, header.late_guards),
        (0x0102_0304, 0x0506_0708)
    );

    let entry = |index: usize| TABLE_HEADER_LEN + index * ENTRY_LEN;
    let module = |index: usize| entry(3) + index * MODULE_LEN;
    let expected = layout(
        module(2),
        &[
            (TABLE_MAGIC_AT, &TABLE_MAGIC.to_ne_bytes()),
            (TABLE_VERSION_AT, &VERSION.to_ne_bytes()),
            (TABLE_GUARDS_AT, &3_u32.to_ne_bytes()),
            (TABLE_MODULES_AT, &2_u32.to_ne_bytes()),
            (entry(0) + ENTRY_ADDRESS_AT, &0x1010_u64.to_ne_bytes()),
            (
                entry(0) + ENTRY_FLAGS_AT,
                &ENTRY_FLAG_FUNCTION.to_ne_bytes(),
            ),
            (entry(2) + ENTRY_ADDRESS_AT, &0x70_0020_u64.to_ne_bytes()),
            (module(0) + MODULE_START_AT, &0x1000_u64.to_ne_bytes()),
            (module(0) + MODULE_END_AT, &0x2000_u64.to_ne_bytes()),
            (module(1) + MODULE_BIAS_AT, &0x70_0000_u64.to_ne_bytes()),
            (module(1) + MODULE_START_AT, &0x70_0000_u64.to_ne_bytes()),
            (module(1) + MODULE_END_AT, &0x70_1000_u64.to_ne_bytes()),
            (module(1) + MODULE_PATH_LEN_AT, &4_u32.to_ne_bytes()),
            (
                module(1) + MODULE_FLAGS_AT,
                &MODULE_FLAG_PATH_CUT.to_ne_bytes(),
            ),
            (module(1) + MODULE_PATH_AT, b"/lib"),
        ],
    );
    let table = target("protocol-bytes").arg("table").output(module(2));
    assert_eq!(table, expected);
    let table = AddressTable::decode(&table, 3).unwrap();
    let last = table.locate(3).unwrap();
    assert_eq!((last.offset, last.is_function), (0x20, false));
    assert_eq!(last.module.path_bytes(), b"/lib");
    assert!(table.locate(1).unwrap().is_function);
    assert_eq!(table.locate(2), None);
}

#[test]
fn the_runtime_defines_only_its_own_names() {
    let symbols = tool("llvm-nm", &[program("runtime.o").into()]);
    let mut visible = Vec::new();
    for line in symbols.lines() {
        let mut fields = line.split_whitespace().rev();
        let (name, kind) = (fields.next().unwrap(), fields.next().unwrap());
        if kind == "U" {
            continue;
        }
        if kind.chars().all(char::is_uppercase) {
            visible.push(name);
        } else {
            assert!(
                name.starts_with("splicefuzz_") || name.starts_with(".L"),
                "{line}"
            );
        }
    }
    visible.sort_unstable();
    assert_eq!(
        visible,
        [
            "__sanitizer_cov_pcs_init",
            "__sanitizer_cov_trace_pc_guard",
            "__sanitizer_cov_trace_pc_guard_init"
        ]
    );
}
