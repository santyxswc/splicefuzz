/*
 * @file protocol.rs
 * @brief Fuzzes the decoders of what the runtime writes in shared memory.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Fuzzes the decoders of what the runtime writes in shared memory.
//!
//! Both read the same bytes. Besides the absence of panics, it asserts that the
//! number of guards respects the maximum, that every offset is inside its
//! module, that the limits of the table hold, and that everything is displayed
//! as printable ASCII.

#![no_main]

use std::fmt::Display;

use libfuzzer_sys::fuzz_target;
use splicefuzz_proto::layout::{
    MAP_FLAGS_AT, MAP_GUARDS_AT, MAP_LATE_GUARDS_AT, MAX_MODULES, MODULE_PATH_LEN, TABLE_GUARDS_AT,
};
use splicefuzz_proto::{AddressTable, MapHeader, ProtoError, decode_greeting};

/// @brief Most guards that are accepted.
const MAXIMUM: u32 = 1000;

/// @brief Reads a number that is known to be there.
///
/// @param bytes Where to read.
///
/// @param at The position.
///
/// @return The number.
fn number(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("they are four"))
}

/// @brief Asserts that a value is displayed as printable ASCII.
///
/// @param value Anything that is printed.
fn check_shown(value: &impl Display) {
    let shown = value.to_string();
    assert!(
        shown.bytes().all(|byte| (0x20..=0x7e).contains(&byte)),
        "{shown:?}"
    );
}

/// @brief Asserts the properties of a table.
///
/// @param table The table.
///
/// @param guards How many guards it is for.
fn check_table(table: &AddressTable, guards: u32) {
    assert!(table.modules().len() <= MAX_MODULES);
    for module in table.modules() {
        assert!(module.path_bytes().len() <= MODULE_PATH_LEN);
        assert!(!module.path_bytes().contains(&0));
        check_shown(&module.path());
    }
    for guard in 1..=guards {
        if let Some(location) = table.locate(guard) {
            assert!(table.modules().contains(location.module));
        }
    }
    assert_eq!(table.locate(0), None);
    assert_eq!(table.locate(guards.saturating_add(1)), None);
}

fuzz_target!(|bytes: &[u8]| {
    let header = MapHeader::decode(bytes);
    match &header {
        Ok(header) => {
            assert_eq!(header.guards, number(bytes, MAP_GUARDS_AT));
            assert_eq!(header.late_guards, number(bytes, MAP_LATE_GUARDS_AT));
            assert_eq!(
                header.flags.is_fixed(),
                number(bytes, MAP_FLAGS_AT) & 1 == 1
            );
        }
        Err(error) => check_shown(error),
    }
    match decode_greeting(bytes, MAXIMUM) {
        Ok(guards) => {
            assert!((1..=MAXIMUM).contains(&guards));
            assert_eq!(header.map(|header| header.guards), Ok(guards));
        }
        Err(error) => check_shown(&error),
    }

    // The number that the table has, so that the rest of it is reached, and
    // another one.
    let own = bytes
        .get(TABLE_GUARDS_AT..TABLE_GUARDS_AT + 4)
        .map_or(0, |_| number(bytes, TABLE_GUARDS_AT));
    match AddressTable::decode(bytes, own) {
        Ok(table) => {
            check_table(&table, own);
            let other = own.wrapping_add(1);
            assert_eq!(
                AddressTable::decode(bytes, other),
                Err(ProtoError::OtherGuards {
                    found: own,
                    expected: other
                })
            );
        }
        Err(error) => check_shown(&error),
    }
});
