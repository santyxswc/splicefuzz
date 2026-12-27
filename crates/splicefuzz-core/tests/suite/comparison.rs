/*
 * @file comparison.rs
 * @brief Tests of the comparisons.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the comparisons.

use splicefuzz_core::comparison::*;

#[test]
fn a_width_is_the_one_of_its_size() {
    for bytes in 0..=u8::MAX {
        let width = Width::new(bytes);
        assert_eq!(width.is_some(), [1, 2, 4, 8].contains(&bytes));
        assert!(width.is_none_or(|width| width.bytes() == bytes));
    }
}

#[test]
fn an_operand_has_its_bytes_and_no_more() {
    let long = [7; OPERAND_LEN + 1];
    for len in 0..=OPERAND_LEN {
        let operand = Operand::new(&long[..len], true).unwrap();
        assert_eq!(operand.bytes(), &long[..len]);
        assert!(operand.is_cut());
    }
    assert_eq!(Operand::new(&long, true), None);
    let shown = format!("{:?}", Operand::new(b"a\x1b", true).unwrap());
    assert_eq!(shown, r#""a\x1b".."#);
    assert_eq!(format!("{:?}", Operand::new(b"", false).unwrap()), "\"\"");
}

#[test]
fn a_number_is_read_only_from_as_many_bytes_as_one_has() {
    let number = |bytes: &[u8]| Operand::new(bytes, false).unwrap().number();
    assert_eq!(number(&[200]), Some(200));
    assert_eq!(number(&0xabcd_u16.to_ne_bytes()), Some(0xabcd));
    assert_eq!(number(&0x89ab_cdef_u32.to_ne_bytes()), Some(0x89ab_cdef));
    assert_eq!(number(&u64::MAX.to_ne_bytes()), Some(u64::MAX));
    for len in [0, 3, 5, 7, 9, 32] {
        assert_eq!(number(&[1; 32][..len]), None);
    }
}

#[test]
fn the_total_has_every_reason_and_never_wraps() {
    let dropped = Dropped {
        full_site: 1,
        full_sites: 10,
        full_log: 100,
        unplaced: 1000,
        contended: 10_000,
        malformed: 100_000,
    };
    assert_eq!(dropped.total(), 111_111);
    let most = Dropped {
        full_site: u64::MAX,
        ..dropped
    };
    assert_eq!(most.total(), u64::MAX);
}

#[test]
fn an_error_says_what_was_found() {
    for (error, text) in [
        (
            LogError::Size {
                found: 1,
                expected: 2,
            },
            "it has 1 bytes, and a log has 2",
        ),
        (LogError::NotWritten, "the target wrote none"),
        (LogError::Magic, "it does not start as a log does"),
        (
            LogError::Version { found: 9 },
            "it has version 9 of the protocol",
        ),
        (
            LogError::TooMany {
                found: 5,
                maximum: 4,
            },
            "it announces 5 records, and 4 fit",
        ),
    ] {
        assert_eq!(error.to_string(), text);
    }
}
