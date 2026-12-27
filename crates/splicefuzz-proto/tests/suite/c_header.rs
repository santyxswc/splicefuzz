/*
 * @file c_header.rs
 * @brief The C header says the same as the constants.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief The C header says the same as the constants.

use splicefuzz_proto::layout::*;
use splicefuzz_proto::{c_header, runtime};

#[test]
fn the_header_of_the_runtime_is_the_one_that_is_generated() {
    // `cargo xtask proto-header` writes it.
    let [protocol, internal] = runtime::HEADERS;
    assert_eq!(protocol.text, c_header());
    // The files find each other by their names.
    for source in runtime::SOURCES
        .iter()
        .chain([&runtime::DRIVER, &runtime::LOG])
    {
        for header in [protocol, internal] {
            let line = format!("#include \"{}\"", header.name);
            assert!(source.text.contains(&line), "{}", source.name);
        }
    }
}

#[test]
fn the_header_has_the_names_and_the_numbers() {
    let header = c_header();
    for line in [
        format!("#define SPLICEFUZZ_MAP_VARIABLE \"{MAP_VARIABLE}\""),
        format!("#define SPLICEFUZZ_TABLE_VARIABLE \"{TABLE_VARIABLE}\""),
        format!("#define SPLICEFUZZ_CONTROL_VARIABLE \"{CONTROL_VARIABLE}\""),
        format!("#define SPLICEFUZZ_STATUS_VARIABLE \"{STATUS_VARIABLE}\""),
        format!("#define SPLICEFUZZ_INPUT_VARIABLE \"{INPUT_VARIABLE}\""),
        format!("#define SPLICEFUZZ_LOG_VARIABLE \"{LOG_VARIABLE}\""),
        format!("#define SPLICEFUZZ_LOG_RECORDS ((size_t){LOG_RECORDS})"),
        format!("#define SPLICEFUZZ_MAP_HEADER_LEN ((size_t){MAP_HEADER_LEN})"),
        format!("#define SPLICEFUZZ_MAX_MODULES ((size_t){MAX_MODULES})"),
        format!("#define SPLICEFUZZ_MODULE_PATH_LEN ((size_t){MODULE_PATH_LEN})"),
    ] {
        assert!(header.lines().any(|found| found == line), "{line}");
    }
}
