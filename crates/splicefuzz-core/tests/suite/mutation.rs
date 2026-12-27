/*
 * @file mutation.rs
 * @brief What each operation does to an input, and every refusal.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief What each operation does to an input, and every refusal.

use std::borrow::Borrow;
use std::error::Error as _;
use std::num::{NonZeroI8, NonZeroU8, NonZeroU32};

use splicefuzz_core::mutation::{
    ApplyAllError, ApplyError, Bit, CarriedBytes, IntegerLayout, IntegerValue, MutationOp, apply,
    apply_all,
};

/// @brief Makes a length.
///
/// @param value The length, not 0.
///
/// @return The length.
fn len(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).unwrap()
}

/// @brief Makes the bytes that an operation carries.
///
/// @param bytes The bytes, at least one.
///
/// @return The value.
fn carried(bytes: &[u8]) -> CarriedBytes {
    CarriedBytes::new(bytes).unwrap()
}

/// @brief Applies an operation that must be accepted.
///
/// @param input The input.
///
/// @param op The operation.
///
/// @return The result.
fn applied(input: &[u8], op: impl Borrow<MutationOp>) -> Vec<u8> {
    let mut bytes = input.to_vec();
    apply(&mut bytes, op.borrow(), 16).unwrap();
    bytes
}

/// @brief Applies an operation that must be refused, and checks that the input
/// is left as it was.
///
/// @param input The input.
///
/// @param op The operation.
///
/// @param max_len The maximum length.
///
/// @return The error.
fn refusal(input: &[u8], op: impl Borrow<MutationOp>, max_len: u32) -> ApplyError {
    let mut bytes = input.to_vec();
    let op = op.borrow();
    let error = apply(&mut bytes, op, max_len).unwrap_err();
    assert_eq!(bytes, input, "{op:?}");
    error
}

#[test]
fn changes_of_one_byte() {
    let bit = |number| Bit::new(number).unwrap();
    let flip = |offset, number| MutationOp::FlipBit {
        offset,
        bit: bit(number),
    };
    assert_eq!(applied(&[0, 0], flip(1, 0)), [0, 0x01]);
    assert_eq!(applied(&[0xff, 0], flip(0, 7)), [0x7f, 0]);

    let mask = NonZeroU8::new(0x0f).unwrap();
    assert_eq!(
        applied(&[0xaa, 1], MutationOp::XorByte { offset: 0, mask }),
        [0xa5, 1]
    );
    let set = MutationOp::SetByte {
        offset: 2,
        value: b'z',
    };
    assert_eq!(applied(b"abc", set), b"abz");
}

#[test]
fn additions_wrap_at_their_width() {
    let cases: [(IntegerLayout, i8, &[u8], &[u8]); 12] = [
        (IntegerLayout::U8, 1, &[0xff, 9], &[0x00, 9]),
        (IntegerLayout::U8, -128, &[0x01, 9], &[0x81, 9]),
        (IntegerLayout::U16Le, 1, &[0xff, 0x00, 9], &[0x00, 0x01, 9]),
        (IntegerLayout::U16Le, 1, &[0xff, 0xff, 9], &[0, 0, 9]),
        (IntegerLayout::U16Be, 1, &[0x00, 0xff, 9], &[0x01, 0x00, 9]),
        (IntegerLayout::U16Be, -1, &[0, 0, 9], &[0xff, 0xff, 9]),
        (IntegerLayout::U32Le, -1, &[0, 1, 0, 0], &[0xff, 0, 0, 0]),
        (IntegerLayout::U32Be, -1, &[0, 0, 1, 0], &[0, 0, 0, 0xff]),
        (IntegerLayout::U32Be, 127, &[0xff; 4], &[0, 0, 0, 126]),
        (
            IntegerLayout::U64Le,
            2,
            &[0xff; 8],
            &[1, 0, 0, 0, 0, 0, 0, 0],
        ),
        (
            IntegerLayout::U64Be,
            2,
            &[0xff; 8],
            &[0, 0, 0, 0, 0, 0, 0, 1],
        ),
        (IntegerLayout::U64Be, -1, &[0; 8], &[0xff; 8]),
    ];
    for (layout, delta, before, after) in cases {
        let delta = NonZeroI8::new(delta).unwrap();
        // One byte in front, to see that the offset is used.
        let op = MutationOp::AddInteger {
            offset: 1,
            layout,
            delta,
        };
        assert_eq!(
            applied(&[&[7], before].concat(), &op),
            [&[7], after].concat(),
            "{op:?}"
        );
    }
}

#[test]
fn integers_are_written_in_their_order() {
    let cases: [(IntegerValue, &[u8]); 5] = [
        (IntegerValue::U8(0x12), &[0, 0x12, 0, 0, 0, 0]),
        (IntegerValue::U16Le(0x1234), &[0, 0x34, 0x12, 0, 0, 0]),
        (IntegerValue::U16Be(0x1234), &[0, 0x12, 0x34, 0, 0, 0]),
        (
            IntegerValue::U32Le(0x1234_5678),
            &[0, 0x78, 0x56, 0x34, 0x12, 0],
        ),
        (
            IntegerValue::U32Be(0x1234_5678),
            &[0, 0x12, 0x34, 0x56, 0x78, 0],
        ),
    ];
    for (value, after) in cases {
        let op = MutationOp::SetInteger { offset: 1, value };
        assert_eq!(applied(&[0; 6], op), after, "{value:?}");
    }
}

#[test]
fn blocks() {
    let delete = |offset, count| MutationOp::Delete {
        offset,
        len: len(count),
    };
    assert_eq!(applied(b"abcdef", delete(1, 2)), b"adef");
    assert_eq!(applied(b"abcdef", delete(4, 2)), b"abcd");
    assert_eq!(applied(b"abcdef", delete(0, 6)), b"");

    let insert_copy = |offset, source, count| MutationOp::InsertCopy {
        offset,
        source,
        len: len(count),
    };
    assert_eq!(applied(b"abcdef", insert_copy(1, 3, 2)), b"adebcdef");
    // The source is counted before the insertion, also when it is split by it.
    assert_eq!(applied(b"abcdef", insert_copy(2, 1, 3)), b"abbcdcdef");
    assert_eq!(applied(b"abc", insert_copy(3, 0, 3)), b"abcabc");
    assert_eq!(applied(b"abc", insert_copy(0, 2, 1)), b"cabc");

    let insert_run = |offset, count| MutationOp::InsertRun {
        offset,
        len: len(count),
        value: b'-',
    };
    assert_eq!(applied(b"abc", insert_run(1, 2)), b"a--bc");
    assert_eq!(applied(b"abc", insert_run(3, 1)), b"abc-");
    assert_eq!(applied(b"", insert_run(0, 16)), [b'-'; 16]);

    let overwrite_copy = |offset, source, count| MutationOp::OverwriteCopy {
        offset,
        source,
        len: len(count),
    };
    assert_eq!(applied(b"abcdef", overwrite_copy(0, 4, 2)), b"efcdef");
    // Overlapping in both directions.
    assert_eq!(applied(b"abcdef", overwrite_copy(1, 0, 4)), b"aabcdf");
    assert_eq!(applied(b"abcdef", overwrite_copy(0, 1, 4)), b"bcdeef");
    assert_eq!(applied(b"abc", overwrite_copy(1, 1, 2)), b"abc");

    let overwrite_run = MutationOp::OverwriteRun {
        offset: 1,
        len: len(2),
        value: b'-',
    };
    assert_eq!(applied(b"abcd", overwrite_run), b"a--d");
}

/// @brief Asserts that operations are refused on five bytes.
///
/// @param cases Each operation, and the range that the error has to name.
fn assert_outside(cases: &[(MutationOp, u32, u32)]) {
    for (op, offset, len) in cases {
        let expected = ApplyError::OutOfBounds {
            offset: *offset,
            len: *len,
            input_len: 5,
        };
        assert_eq!(refusal(b"abcde", op, 16), expected, "{op:?}");
    }
}

#[test]
fn carried_bytes_are_inserted_and_written_over() {
    let insert = |offset, bytes| MutationOp::InsertBytes {
        offset,
        bytes: carried(bytes),
    };
    assert_eq!(applied(b"abc", insert(1, b"XY")), b"aXYbc");
    assert_eq!(applied(b"abc", insert(0, b"XY")), b"XYabc");
    assert_eq!(applied(b"abc", insert(3, b"XYZW")), b"abcXYZW");
    assert_eq!(applied(b"", insert(0, &[7; 16])), [7; 16]);

    let overwrite = |offset, bytes| MutationOp::OverwriteBytes {
        offset,
        bytes: carried(bytes),
    };
    assert_eq!(applied(b"abcd", overwrite(1, b"XY")), b"aXYd");
    assert_eq!(applied(b"abcd", overwrite(0, b"WXYZ")), b"WXYZ");

    assert_outside(&[
        (insert(6, b"X"), 6, 0),
        (overwrite(4, b"XY"), 4, 2),
        (overwrite(0, b"UVWXYZ"), 0, 6),
        (overwrite(u32::MAX, b"X"), u32::MAX, 1),
    ]);
    let too_long = ApplyError::TooLong {
        inserted: 2,
        input_len: 5,
        max_len: 6,
    };
    assert_eq!(refusal(b"abcde", insert(5, b"XY"), 6), too_long);
    // Writing over a range is not growing.
    let mut long = b"abcde".to_vec();
    apply(&mut long, &overwrite(3, b"XY"), 2).unwrap();
    assert_eq!(long, b"abcXY");
}

#[test]
fn the_end_of_an_input_is_replaced_by_a_removal_and_an_insertion() {
    let mut input = b"head-tail".to_vec();
    let ops = [
        MutationOp::Delete {
            offset: 4,
            len: len(5),
        },
        MutationOp::InsertBytes {
            offset: 4,
            bytes: carried(b"+other"),
        },
    ];
    apply_all(&mut input, &ops, 10).unwrap();
    assert_eq!(input, b"head+other");
}

#[test]
fn there_are_no_carried_bytes_without_a_byte() {
    assert_eq!(CarriedBytes::new(Vec::new()), None);
    let one = CarriedBytes::new(vec![9]).unwrap();
    assert_eq!((one.len(), one.as_slice()), (NonZeroU32::MIN, &[9][..]));
    // A clone is the same memory.
    assert!(std::ptr::eq(one.clone().as_slice(), one.as_slice()));
}

#[test]
fn bytes_and_integers_outside_the_input() {
    let bit = Bit::new(0).unwrap();
    let mask = NonZeroU8::MIN;
    let delta = NonZeroI8::MIN;
    let layout = IntegerLayout::U32Le;
    let offset = 5;
    assert_outside(&[
        (MutationOp::FlipBit { offset, bit }, 5, 1),
        (MutationOp::XorByte { offset, mask }, 5, 1),
        (MutationOp::SetByte { offset, value: 0 }, 5, 1),
    ]);
    let value = IntegerValue::U16Be(1);
    let add = MutationOp::AddInteger {
        offset: 2,
        layout,
        delta,
    };
    assert_outside(&[
        (add, 2, 4),
        (MutationOp::SetInteger { offset: 4, value }, 4, 2),
    ]);
}

#[test]
fn blocks_outside_the_input() {
    let delete = |offset, len| MutationOp::Delete { offset, len };
    let insert_copy = |offset, source, len| MutationOp::InsertCopy {
        offset,
        source,
        len,
    };
    let insert_run = |offset, len| MutationOp::InsertRun {
        offset,
        len,
        value: 0,
    };
    let overwrite_copy = |offset, source, len| MutationOp::OverwriteCopy {
        offset,
        source,
        len,
    };
    let overwrite_run = |offset, len| MutationOp::OverwriteRun {
        offset,
        len,
        value: 0,
    };
    assert_outside(&[
        (delete(3, len(3)), 3, 3),
        (insert_copy(6, 0, len(1)), 6, 0),
        (insert_copy(0, 4, len(2)), 4, 2),
        (insert_run(6, len(1)), 6, 0),
        (overwrite_copy(4, 0, len(2)), 4, 2),
        (overwrite_copy(0, 4, len(2)), 4, 2),
        (overwrite_run(4, len(2)), 4, 2),
        (overwrite_run(u32::MAX, NonZeroU32::MAX), u32::MAX, u32::MAX),
    ]);
}

#[test]
fn insertions_over_the_maximum() {
    let run = |count| MutationOp::InsertRun {
        offset: 0,
        len: count,
        value: 0,
    };
    let copy = MutationOp::InsertCopy {
        offset: 0,
        source: 0,
        len: len(3),
    };
    let too_long = |inserted, max_len| ApplyError::TooLong {
        inserted,
        input_len: 3,
        max_len,
    };
    assert_eq!(refusal(b"abc", run(len(3)), 5), too_long(3, 5));
    assert_eq!(refusal(b"abc", &copy, 5), too_long(3, 5));
    assert_eq!(
        refusal(b"abc", run(NonZeroU32::MAX), u32::MAX),
        too_long(u32::MAX, u32::MAX)
    );
    assert_eq!(refusal(b"abc", run(len(1)), 0), too_long(1, 0));

    // Exactly the maximum is accepted.
    let mut input = b"abc".to_vec();
    apply(&mut input, &copy, 6).unwrap();
    assert_eq!(input, b"abcabc");
}

#[test]
fn the_maximum_is_only_about_growing() {
    let mut input = b"abcdef".to_vec();
    let ops = [
        MutationOp::SetByte {
            offset: 5,
            value: b'x',
        },
        MutationOp::Delete {
            offset: 0,
            len: len(1),
        },
    ];
    apply_all(&mut input, &ops, 2).unwrap();
    assert_eq!(input, b"bcdex");
}

#[test]
fn a_list_stops_at_the_operation_that_is_refused() {
    let set = |offset| MutationOp::SetByte {
        offset,
        value: b'x',
    };
    let mut input = b"abc".to_vec();
    let error = apply_all(&mut input, &[set(0), set(1), set(3), set(2)], 3).unwrap_err();
    let reason = ApplyError::OutOfBounds {
        offset: 3,
        len: 1,
        input_len: 3,
    };
    assert_eq!(
        error,
        ApplyAllError {
            index: 2,
            error: reason
        }
    );
    assert_eq!(input, b"xxc");
    assert_eq!(error.to_string(), "operation 2 of the list was refused");
    assert_eq!(error.source().unwrap().to_string(), reason.to_string());
}

#[test]
fn reasons_are_displayed() {
    let outside = ApplyError::OutOfBounds {
        offset: 4,
        len: 2,
        input_len: 5,
    };
    assert_eq!(
        outside.to_string(),
        "2 bytes at offset 4 are not inside an input of 5 bytes"
    );
    let long = ApplyError::TooLong {
        inserted: 3,
        input_len: 5,
        max_len: 7,
    };
    assert_eq!(
        long.to_string(),
        "inserting 3 bytes in an input of 5 exceeds the maximum of 7"
    );
}

#[test]
fn layouts_go_from_narrow_to_wide() {
    assert_eq!(
        IntegerLayout::ALL.map(IntegerLayout::width),
        [1, 2, 2, 4, 4, 8, 8]
    );
}
