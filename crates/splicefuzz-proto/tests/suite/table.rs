/*
 * @file table.rs
 * @brief From a guard to a module, and the tables that are refused.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief From a guard to a module, and the tables that are refused.

use splicefuzz_proto::layout::*;
use splicefuzz_proto::{AddressTable, ProtoError};

use crate::support::{table, with};

/// @brief The number of guards of the fixture.
const GUARDS: u32 = 29;

/// @brief Position of an entry of the fixture, from 0.
///
/// @param index Its number, from 0.
///
/// @return The position of its first byte.
fn entry(index: usize) -> usize {
    TABLE_HEADER_LEN + index * ENTRY_LEN
}

/// @brief Position of a module of the fixture, from 0.
///
/// @param index Its number, from 0.
///
/// @return The position of its first byte.
fn module(index: usize) -> usize {
    entry(29) + index * MODULE_LEN
}

/// @brief Decodes the fixture after a change of a number of 32 bits.
///
/// @param at Position of the number.
///
/// @param value The value.
///
/// @return The table.
///
/// @retval `Err(_)` The table is refused.
fn changed(at: usize, value: u32) -> Result<AddressTable, ProtoError> {
    AddressTable::decode(&with(table(), at, &value.to_ne_bytes()), GUARDS)
}

/// @brief The same for a number of 64 bits.
///
/// @param at Position of the number.
///
/// @param value The value.
///
/// @return The table.
///
/// @retval `Err(_)` The table is refused.
fn changed_wide(at: usize, value: u64) -> Result<AddressTable, ProtoError> {
    AddressTable::decode(&with(table(), at, &value.to_ne_bytes()), GUARDS)
}

#[test]
fn a_real_table_gives_modules_and_offsets() {
    let table = AddressTable::decode(&table(), GUARDS).unwrap();
    let paths: Vec<String> = table
        .modules()
        .iter()
        .map(|module| module.path().to_string())
        .collect();
    assert_eq!(
        paths,
        [
            "",
            "linux-vdso.so.1",
            "/lib/x86_64-linux-gnu/libc.so.6",
            "/lib64/ld-linux-x86-64.so.2"
        ]
    );
    for guard in 1..=GUARDS {
        let location = table.locate(guard).unwrap();
        assert_eq!(location.module.path_bytes(), b"");
        assert!(!location.module.path_is_cut());
        // The program is small, and its code is not at the start of the file.
        assert!((0x100..0x10_0000).contains(&location.offset));
    }
    assert!(table.locate(1).unwrap().is_function);
    assert!(!table.locate(2).unwrap().is_function);
    for guard in [0, GUARDS + 1, u32::MAX] {
        assert_eq!(table.locate(guard), None);
    }
}

#[test]
fn a_header_that_is_wrong_is_refused() {
    let decode = |bytes: &[u8]| AddressTable::decode(bytes, GUARDS);
    assert_eq!(
        decode(&table()[..63]),
        Err(ProtoError::Short {
            len: 63,
            needed: 64
        })
    );
    assert_eq!(decode(&[0; 5000]), Err(ProtoError::NoMagic));
    assert_eq!(
        changed(TABLE_VERSION_AT, 1),
        Err(ProtoError::Version { found: 1 })
    );
    assert_eq!(
        changed(TABLE_FLAGS_AT, 4),
        Err(ProtoError::UnknownFlags { flags: 4 })
    );
    assert_eq!(
        changed(TABLE_FLAGS_AT, TABLE_FLAG_TOO_SMALL),
        Err(ProtoError::TableTooSmall)
    );
    assert_eq!(
        changed(TABLE_GUARDS_AT, 28),
        Err(ProtoError::OtherGuards {
            found: 28,
            expected: 29
        })
    );
    for modules in [257, u32::MAX] {
        assert_eq!(
            changed(TABLE_MODULES_AT, modules),
            Err(ProtoError::TooManyModules { modules })
        );
    }
}

#[test]
fn a_table_that_is_cut_short_is_refused_at_every_length() {
    let whole = table();
    for len in 0..whole.len() {
        // The header says how long the rest is, so with one the error knows.
        let needed = if len < TABLE_HEADER_LEN {
            TABLE_HEADER_LEN
        } else {
            whole.len()
        };
        assert_eq!(
            AddressTable::decode(&whole[..len], GUARDS),
            Err(ProtoError::Short { len, needed })
        );
    }
    // More modules than there are bytes for, within the limit.
    assert_eq!(
        changed(TABLE_MODULES_AT, 256),
        Err(ProtoError::Short {
            len: whole.len(),
            needed: module(256)
        })
    );
    // A count of guards that asks for 64 GiB takes no memory.
    let huge = with(whole.clone(), TABLE_GUARDS_AT, &u32::MAX.to_ne_bytes());
    assert!(matches!(
        AddressTable::decode(&huge, u32::MAX),
        Err(ProtoError::Short { .. })
    ));
    // What follows the last module is not looked at.
    let mut longer = whole.clone();
    longer.resize(whole.len() + 5000, 0xff);
    assert_eq!(
        AddressTable::decode(&longer, GUARDS),
        AddressTable::decode(&whole, GUARDS)
    );
}

#[test]
fn a_module_that_is_impossible_is_refused() {
    let range = Err(ProtoError::ModuleRange { module: 2 });
    assert_eq!(changed_wide(module(2) + MODULE_START_AT, u64::MAX), range);
    assert_eq!(changed_wide(module(2) + MODULE_END_AT, 0), range);
    assert_eq!(changed_wide(module(2) + MODULE_BIAS_AT, u64::MAX), range);

    let path = Err(ProtoError::ModulePath { module: 1 });
    let at = module(1) + MODULE_PATH_LEN_AT;
    // The path has 15 bytes, and a zero follows.
    assert_eq!(changed(at, 16), path);
    assert_eq!(changed(at, 993), path);
    assert_eq!(changed(at, u32::MAX), path);
    let shorter = changed(at, 5).unwrap();
    assert_eq!(shorter.modules()[1].path_bytes(), b"linux");

    let at = module(1) + MODULE_FLAGS_AT;
    assert!(changed(at, 1).unwrap().modules()[1].path_is_cut());
    assert_eq!(changed(at, 2), Err(ProtoError::UnknownFlags { flags: 2 }));

    let longest = with(table(), module(1) + MODULE_PATH_AT, &[b'\n'; 992]);
    let longest = with(
        longest,
        module(1) + MODULE_PATH_LEN_AT,
        &992_u32.to_ne_bytes(),
    );
    let longest = AddressTable::decode(&longest, GUARDS).unwrap();
    assert_eq!(longest.modules()[1].path().to_string(), r"\x0a".repeat(992));
}

#[test]
fn an_address_is_in_a_module_or_is_not_known() {
    // The compiler gave none.
    let table = changed_wide(entry(4) + ENTRY_ADDRESS_AT, 0).unwrap();
    assert_eq!(table.locate(5), None);
    assert!(table.locate(6).is_some());

    for address in [1, u64::MAX] {
        assert_eq!(
            changed_wide(entry(4) + ENTRY_ADDRESS_AT, address),
            Err(ProtoError::NoModule { guard: 5 })
        );
    }
    // If the table says that modules are missing, it can be in one of those.
    let bytes = with(
        self::table(),
        TABLE_FLAGS_AT,
        &TABLE_FLAG_MODULE_LIMIT.to_ne_bytes(),
    );
    let bytes = with(bytes, entry(4) + ENTRY_ADDRESS_AT, &1_u64.to_ne_bytes());
    let table = AddressTable::decode(&bytes, GUARDS).unwrap();
    assert_eq!(table.locate(5), None);
    assert!(table.locate(6).is_some());

    assert_eq!(
        changed(entry(4) + ENTRY_FLAGS_AT, 3),
        Err(ProtoError::UnknownFlags { flags: 3 })
    );
}

#[test]
fn the_sizes_have_room_for_everything() {
    assert_eq!(map_len(0), Some(4097));
    assert_eq!(map_len(29), Some(4126));
    assert_eq!(table_len(29), Some(module(256)));
    if usize::BITS == 64 {
        assert!(map_len(u32::MAX).is_some() && table_len(u32::MAX).is_some());
    }
}
