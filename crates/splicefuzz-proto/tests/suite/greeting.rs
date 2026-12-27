/*
 * @file greeting.rs
 * @brief What a target says about its guards, and what is refused.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief What a target says about its guards, and what is refused.

use splicefuzz_proto::layout::*;
use splicefuzz_proto::{MapHeader, ProtoError, decode_greeting};

use crate::support::{greeting, with};

/// @brief The number of guards of the fixture.
const GUARDS: u32 = 29;

#[test]
fn a_real_greeting_is_read() {
    let header = MapHeader::decode(&greeting()).unwrap();
    assert_eq!((header.guards, header.late_guards), (GUARDS, 0));
    assert!(header.flags.is_fixed());
    assert_eq!(decode_greeting(&greeting(), GUARDS), Ok(GUARDS));
    // The rest of the page has no meaning in this version.
    let mut page = greeting();
    page.resize(MAP_HEADER_LEN, 0xff);
    assert_eq!(MapHeader::decode(&page), Ok(header));
}

#[test]
fn each_flag_is_told_apart() {
    let read = |flags: u32| {
        let bytes = with(greeting(), MAP_FLAGS_AT, &flags.to_ne_bytes());
        let flags = MapHeader::decode(&bytes)?.flags;
        Ok([
            flags.is_fixed(),
            flags.has_late_module(),
            flags.lacks_room(),
            flags.exceeds_modules(),
            flags.has_log(),
        ])
    };
    for (index, flag) in [
        MAP_FLAG_FIXED,
        MAP_FLAG_LATE_MODULE,
        MAP_FLAG_NO_ROOM,
        MAP_FLAG_MODULE_LIMIT,
        MAP_FLAG_LOG,
    ]
    .into_iter()
    .enumerate()
    {
        let mut expected = [false; 5];
        expected[index] = true;
        assert_eq!(read(flag), Ok(expected));
    }
    assert_eq!(read(MAP_FLAGS), Ok([true; 5]));
    assert_eq!(read(33), Err(ProtoError::UnknownFlags { flags: 33 }));
}

#[test]
fn a_greeting_that_is_not_one_is_refused() {
    let number = |at: usize, value: u32| with(greeting(), at, &value.to_ne_bytes());
    for (bytes, expected) in [
        (
            greeting()[..31].to_vec(),
            ProtoError::Short {
                len: 31,
                needed: 32,
            },
        ),
        (Vec::new(), ProtoError::Short { len: 0, needed: 32 }),
        (vec![0; 4096], ProtoError::NoMagic),
        (vec![0xff; 4096], ProtoError::NoMagic),
        // The magic number of the other region.
        (
            with(greeting(), MAP_MAGIC_AT, &TABLE_MAGIC.to_ne_bytes()),
            ProtoError::NoMagic,
        ),
        (number(MAP_VERSION_AT, 1), ProtoError::Version { found: 1 }),
        (number(MAP_VERSION_AT, 3), ProtoError::Version { found: 3 }),
        (number(MAP_VERSION_AT, 0), ProtoError::Version { found: 0 }),
        (number(MAP_FLAGS_AT, 0), ProtoError::NotFixed),
        (number(MAP_GUARDS_AT, 0), ProtoError::NoGuards),
        (
            number(MAP_GUARDS_AT, 101),
            ProtoError::TooManyGuards {
                guards: 101,
                maximum: 100,
            },
        ),
        (
            number(MAP_GUARDS_AT, u32::MAX),
            ProtoError::TooManyGuards {
                guards: u32::MAX,
                maximum: 100,
            },
        ),
    ] {
        assert_eq!(decode_greeting(&bytes, 100), Err(expected));
    }
    assert_eq!(decode_greeting(&number(MAP_GUARDS_AT, 100), 100), Ok(100));
}

#[test]
fn every_error_says_what_to_do_or_which_number_is_wrong() {
    for (error, words) in [
        (
            ProtoError::Short { len: 3, needed: 32 },
            "there are 3 bytes, and 32 are needed",
        ),
        (
            ProtoError::NoMagic,
            "it was not linked with `splicefuzz cc`",
        ),
        (
            ProtoError::Version { found: 7 },
            "version 7 of the protocol, and this is version 2: build it again",
        ),
        (
            ProtoError::UnknownFlags { flags: 0x30 },
            "the flags 0x30 are not known",
        ),
        (ProtoError::NotFixed, "before its runtime had seen all"),
        (ProtoError::NoGuards, "no instrumented code"),
        (
            ProtoError::TooManyGuards {
                guards: 9,
                maximum: 8,
            },
            "announces 9 guards, and the maximum is 8",
        ),
        (
            ProtoError::OtherGuards {
                found: 4,
                expected: 5,
            },
            "for 4 guards, and the program announced 5",
        ),
        (ProtoError::TableTooSmall, "too small for the guards"),
        (
            ProtoError::TooManyModules { modules: 300 },
            "300 modules, and the maximum is 256",
        ),
        (
            ProtoError::ModuleRange { module: 2 },
            "the addresses of module 2 are impossible",
        ),
        (
            ProtoError::ModulePath { module: 3 },
            "the path of module 3 has a zero byte or more than 992 bytes",
        ),
        (
            ProtoError::NoModule { guard: 6 },
            "the address of guard 6 is in no module",
        ),
    ] {
        assert!(error.to_string().contains(words), "{error}");
    }
}
