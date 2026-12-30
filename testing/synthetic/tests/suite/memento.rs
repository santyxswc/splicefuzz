/*
 * @file memento.rs
 * @brief What is written in a part of a memento is read again, and nothing else is.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief What is written in a part of a memento is read again, and nothing else is.

use std::num::NonZeroUsize;
use std::time::Duration;

use splicefuzz_core::rng::Rng;
use splicefuzz_engine::{MementoError, Reader, Writer};

/// @brief The name of the part in these tests.
const PART: &str = "part";

/// @brief The error of a part that says something impossible.
const INVALID: MementoError = MementoError::Invalid { part: PART };

/// @brief Draws bytes that are mostly zero.
///
/// @param rng The generator.
///
/// @param most Most bytes.
///
/// @return They.
fn drawn(rng: &mut Rng, most: usize) -> Vec<u8> {
    let len = rng.index(NonZeroUsize::new(most).unwrap());
    let byte = |rng: &mut Rng| match rng.next_u64().to_le_bytes() {
        [0..=99, byte, ..] => byte,
        _ => 0,
    };
    (0..len).map(|_| byte(rng)).collect()
}

#[test]
fn what_is_written_is_read_again() {
    for seed in 0..2000 {
        let mut rng = Rng::from_seed(seed);
        let numbers: Vec<u64> = (0..20)
            .map(|_| rng.next_u64() >> (rng.next_u64() % 64))
            .collect();
        let option = (seed % 2 == 0).then(|| rng.next_u64());
        let (bytes, map) = (drawn(&mut rng, 300), drawn(&mut rng, 400));
        let mut writer = Writer::default();
        for number in &numbers {
            writer.number(*number);
        }
        writer.option(option);
        writer.flag(seed % 3 == 0);
        writer.time(Duration::from_nanos(numbers[0]));
        writer.bytes(&bytes);
        writer.map(&map);
        let written = writer.into_bytes();
        let mut reader = Reader::new(&written, PART);
        for number in &numbers {
            assert_eq!(reader.number(), Ok(*number));
        }
        assert_eq!(reader.option(), Ok(option));
        assert_eq!(reader.flag(), Ok(seed % 3 == 0));
        assert_eq!(reader.time(), Ok(Duration::from_nanos(numbers[0])));
        assert_eq!(reader.bytes(), Ok(&bytes[..]));
        assert_eq!(reader.map(map.len()), Ok(map));
        assert_eq!(reader.end(), Ok(()));
    }
}

#[test]
fn a_map_of_any_bytes_has_the_length_that_was_asked_for() {
    let mut read = 0;
    for seed in 0..20_000 {
        let mut rng = Rng::from_seed(seed);
        let bytes = drawn(&mut rng, 40);
        let len = rng.index(NonZeroUsize::new(20).unwrap());
        if let Ok(map) = Reader::new(&bytes, PART).map(len) {
            assert_eq!(map.len(), len);
            read += usize::from(len > 0);
        }
    }
    assert!(read > 10, "{read}");
}

#[test]
fn a_number_has_one_form() {
    let read = |bytes: &[u8]| Reader::new(bytes, PART).number();
    assert_eq!(read(&[0]), Ok(0));
    assert_eq!(read(&[0xff; 9]), Err(INVALID), "it does not end");
    let largest = [&[0xff; 9][..], &[1]].concat();
    assert_eq!(read(&largest), Ok(u64::MAX));
    let larger = [&[0xff; 9][..], &[2]].concat();
    assert_eq!(read(&larger), Err(INVALID), "it does not fit");
    assert_eq!(read(&[0xff; 11]), Err(INVALID));
    assert_eq!(
        read(&[0x81, 0]),
        Err(INVALID),
        "it is longer than it has to be"
    );
    assert_eq!(read(&[]), Err(INVALID));
}

#[test]
fn a_length_is_compared_with_what_is_left() {
    let mut writer = Writer::default();
    writer.number(u64::MAX);
    let bytes = writer.into_bytes();
    let reader = || Reader::new(&bytes, PART);
    assert_eq!(reader().bytes(), Err(INVALID));
    assert_eq!(reader().count(), Err(INVALID));
    assert_eq!(reader().at_most(5), Err(INVALID));
    assert_eq!(reader().small::<u32>(), Err(INVALID));
    assert_eq!(reader().map(3), Err(INVALID));
    assert_eq!(reader().flag(), Err(INVALID));
    assert_eq!(reader().end(), Err(INVALID));
    // Steps of a map that add nothing would never end.
    assert_eq!(Reader::new(&[0, 0, 0, 0], PART).map(1), Err(INVALID));
    // One is refused, also if what comes after it is right.
    assert_eq!(Reader::new(&[1, 0], PART).map(1), Ok(vec![0]));
    assert_eq!(Reader::new(&[0, 0, 1, 0], PART).map(1), Err(INVALID));
    assert_eq!(
        INVALID.to_string(),
        "its part `part` says something impossible"
    );
}
