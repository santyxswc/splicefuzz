/*
 * @file digest.rs
 * @brief Tests of the hash that tells whether bytes changed.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the hash that tells whether bytes changed.

use splicefuzz_core::Fnv;

#[test]
fn it_is_the_hash_that_its_authors_published() {
    for (text, number) in [
        ("", 0xcbf2_9ce4_8422_2325),
        ("a", 0xaf63_dc4c_8601_ec8c),
        ("foobar", 0x8594_4171_f739_67e8),
    ] {
        assert_eq!(Fnv::of(text.as_bytes()), number, "{text}");
    }
    assert_eq!(Fnv::default(), Fnv::new());
}

#[test]
fn it_can_go_on_where_it_was() {
    let mut whole = Fnv::new();
    whole.write(b"one, two");
    let mut half = Fnv::new();
    half.write(b"one,");
    let mut rest = Fnv::resumed_at(half.number());
    rest.write(b" two");
    assert_eq!(rest, whole);
}

#[test]
fn no_change_of_one_byte_is_missed_and_pieces_have_borders() {
    let bytes: Vec<u8> = (0..64).collect();
    let right = Fnv::of(&bytes);
    for at in 0..bytes.len() {
        for bit in 0..8 {
            let mut changed = bytes.clone();
            changed[at] ^= 1 << bit;
            assert_ne!(Fnv::of(&changed), right, "{at} {bit}");
        }
    }
    let pieces = |pieces: [&[u8]; 2]| {
        let mut hash = Fnv::new();
        for piece in pieces {
            hash.write_piece(piece);
        }
        hash.number()
    };
    assert_ne!(pieces([b"ab", b"c"]), pieces([b"a", b"bc"]));
}
