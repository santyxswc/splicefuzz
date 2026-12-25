/*
 * @file table.rs
 * @brief The table and the search for processes, on their own.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The table and the search for processes, on their own.

use std::collections::BTreeSet;

use splicefuzz_contract::{marked, table};

use crate::support::LIMITS;

#[test]
fn no_two_rows_have_the_same_input_or_the_same_name() {
    let rows = table(&LIMITS);
    let inputs: BTreeSet<&[u8]> = rows.iter().map(|row| row.input.as_slice()).collect();
    let names: BTreeSet<&str> = rows.iter().map(|row| row.name.as_str()).collect();
    assert_eq!((inputs.len(), names.len()), (rows.len(), rows.len()));
}

#[test]
fn a_mark_is_a_whole_argument() {
    let own = std::env::args().next().unwrap();
    assert!(marked(&own).contains(&std::process::id()));
    let half = &own[..own.len() - 1];
    assert!(!marked(half).contains(&std::process::id()));
}
