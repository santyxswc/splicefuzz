/*
 * @file c_header.rs
 * @brief Writes the definitions of the layouts as a C header.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Writes the definitions of the layouts as a C header.

use alloc::string::String;
use core::fmt::Write as _;

use crate::layout;

/// @brief A field of a C structure.
struct Field {
    /// @brief Its type.
    kind: &'static str,
    /// @brief Its name.
    name: &'static str,
    /// @brief Number of elements, if it is an array.
    elements: Option<usize>,
    /// @brief Its position.
    at: usize,
    /// @brief What it says.
    brief: &'static str,
}

/// @brief Describes a field that is not an array.
///
/// @param kind Its type.
///
/// @param name Its name.
///
/// @param at Its position.
///
/// @param brief What it says.
///
/// @return The field.
const fn field(kind: &'static str, name: &'static str, at: usize, brief: &'static str) -> Field {
    Field {
        kind,
        name,
        elements: None,
        at,
        brief,
    }
}

/// @brief A C structure.
struct Structure {
    /// @brief Its tag.
    name: &'static str,
    /// @brief What it is.
    brief: &'static str,
    /// @brief Its size.
    len: usize,
    /// @brief Its fields.
    fields: &'static [Field],
}

/// @brief The structures of the two regions.
const STRUCTURES: [Structure; 4] = [
    Structure {
        name: "splicefuzz_map_header",
        brief: "The start of the coverage region.",
        len: layout::MAP_FIELDS_LEN,
        fields: &[
            field(
                "uint64_t",
                "magic",
                layout::MAP_MAGIC_AT,
                "SPLICEFUZZ_MAP_MAGIC.",
            ),
            field(
                "uint32_t",
                "version",
                layout::MAP_VERSION_AT,
                "SPLICEFUZZ_VERSION.",
            ),
            field(
                "uint32_t",
                "flags",
                layout::MAP_FLAGS_AT,
                "SPLICEFUZZ_MAP_FLAG_*.",
            ),
            field(
                "uint32_t",
                "guards",
                layout::MAP_GUARDS_AT,
                "Guards of the modules loaded at the start.",
            ),
            field(
                "uint32_t",
                "late_guards",
                layout::MAP_LATE_GUARDS_AT,
                "Guards of the modules loaded later.",
            ),
            field("uint64_t", "reserved", 24, "Not used."),
        ],
    },
    Structure {
        name: "splicefuzz_table_header",
        brief: "The start of the table of addresses.",
        len: layout::TABLE_HEADER_LEN,
        fields: &[
            field(
                "uint64_t",
                "magic",
                layout::TABLE_MAGIC_AT,
                "SPLICEFUZZ_TABLE_MAGIC.",
            ),
            field(
                "uint32_t",
                "version",
                layout::TABLE_VERSION_AT,
                "SPLICEFUZZ_VERSION.",
            ),
            field(
                "uint32_t",
                "flags",
                layout::TABLE_FLAGS_AT,
                "SPLICEFUZZ_TABLE_FLAG_*.",
            ),
            field(
                "uint32_t",
                "guards",
                layout::TABLE_GUARDS_AT,
                "Number of entries.",
            ),
            field(
                "uint32_t",
                "modules",
                layout::TABLE_MODULES_AT,
                "Number of modules.",
            ),
            Field {
                kind: "uint64_t",
                name: "reserved",
                elements: Some(5),
                at: 24,
                brief: "Not used.",
            },
        ],
    },
    Structure {
        name: "splicefuzz_entry",
        brief: "Where a guard is. The entries follow the header of the table.",
        len: layout::ENTRY_LEN,
        fields: &[
            field(
                "uint64_t",
                "address",
                layout::ENTRY_ADDRESS_AT,
                "Address of the edge, or zero if it is not known.",
            ),
            field(
                "uint32_t",
                "flags",
                layout::ENTRY_FLAGS_AT,
                "SPLICEFUZZ_ENTRY_FLAG_*.",
            ),
            field("uint32_t", "reserved", 12, "Not used."),
        ],
    },
    Structure {
        name: "splicefuzz_module",
        brief: "A program or library that is loaded. The modules follow the entries.",
        len: layout::MODULE_LEN,
        fields: &[
            field(
                "uint64_t",
                "bias",
                layout::MODULE_BIAS_AT,
                "What was added to the addresses of its file.",
            ),
            field(
                "uint64_t",
                "start",
                layout::MODULE_START_AT,
                "Its first address.",
            ),
            field(
                "uint64_t",
                "end",
                layout::MODULE_END_AT,
                "The address after its last one.",
            ),
            field(
                "uint32_t",
                "path_len",
                layout::MODULE_PATH_LEN_AT,
                "Bytes of the path.",
            ),
            field(
                "uint32_t",
                "flags",
                layout::MODULE_FLAGS_AT,
                "SPLICEFUZZ_MODULE_FLAG_*.",
            ),
            Field {
                kind: "char",
                name: "path",
                elements: Some(layout::MODULE_PATH_LEN),
                at: layout::MODULE_PATH_AT,
                brief: "Its path, without a zero at the end.",
            },
        ],
    },
];

/// @brief The numbers of 32 bits that both sides use, by the end of their name.
const NUMBERS: [(&str, u32, &str); 9] = [
    ("VERSION", layout::VERSION, "Version of both layouts."),
    (
        "MAP_FLAG_FIXED",
        layout::MAP_FLAG_FIXED,
        "Every module loaded at the start is numbered.",
    ),
    (
        "MAP_FLAG_LATE_MODULE",
        layout::MAP_FLAG_LATE_MODULE,
        "A module was loaded later.",
    ),
    (
        "MAP_FLAG_NO_ROOM",
        layout::MAP_FLAG_NO_ROOM,
        "The region is too small for some guards.",
    ),
    (
        "MAP_FLAG_MODULE_LIMIT",
        layout::MAP_FLAG_MODULE_LIMIT,
        "There are more modules than the runtime remembers.",
    ),
    (
        "TABLE_FLAG_TOO_SMALL",
        layout::TABLE_FLAG_TOO_SMALL,
        "The table is too small for the guards.",
    ),
    (
        "TABLE_FLAG_MODULE_LIMIT",
        layout::TABLE_FLAG_MODULE_LIMIT,
        "There are more modules than the table describes.",
    ),
    (
        "ENTRY_FLAG_FUNCTION",
        layout::ENTRY_FLAG_FUNCTION,
        "The edge is the start of a function.",
    ),
    (
        "MODULE_FLAG_PATH_CUT",
        layout::MODULE_FLAG_PATH_CUT,
        "The end of the path is missing.",
    ),
];

/// @brief The sizes that both sides use, by the end of their name.
const SIZES: [(&str, usize, &str); 3] = [
    (
        "MAP_HEADER_LEN",
        layout::MAP_HEADER_LEN,
        "Bytes before the first count.",
    ),
    (
        "MAX_MODULES",
        layout::MAX_MODULES,
        "Most modules that are remembered and described.",
    ),
    (
        "MODULE_PATH_LEN",
        layout::MODULE_PATH_LEN,
        "Most bytes of the path of a module.",
    ),
];

/// @brief How the file starts.
const START: &str = "\
/**
 * @file splicefuzz-protocol.h
 * @brief What the runtime and the fuzzer share. Generated from the crate
 *        splicefuzz-proto by `cargo xtask proto-header`: do not edit it.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

#ifndef SPLICEFUZZ_PROTOCOL_H
#define SPLICEFUZZ_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>
";

/// @brief Writes the layouts as a C header.
///
/// The compiler checks the position of each field again, so a machine that
/// aligns them in another way refuses to compile the runtime.
///
/// @return The text of `runtime/splicefuzz-protocol.h`.
#[must_use]
pub fn c_header() -> String {
    let mut text = String::from(START);
    // Writing to a String cannot fail.
    let _ = write!(
        text,
        "\n/** @brief Variable with the descriptor of the coverage region. */\n\
         #define SPLICEFUZZ_MAP_VARIABLE \"{}\"\n\
         /** @brief Variable with the descriptor of the table of addresses. */\n\
         #define SPLICEFUZZ_TABLE_VARIABLE \"{}\"\n\n\
         /** @brief First field of the coverage region. */\n\
         #define SPLICEFUZZ_MAP_MAGIC UINT64_C({:#018x})\n\
         /** @brief First field of the table of addresses. */\n\
         #define SPLICEFUZZ_TABLE_MAGIC UINT64_C({:#018x})\n\n",
        layout::MAP_VARIABLE,
        layout::TABLE_VARIABLE,
        layout::MAP_MAGIC,
        layout::TABLE_MAGIC,
    );
    for (name, value, brief) in NUMBERS {
        let _ = writeln!(
            text,
            "/** @brief {brief} */\n#define SPLICEFUZZ_{name} UINT32_C({value})"
        );
    }
    text.push('\n');
    for (name, value, brief) in SIZES {
        let _ = writeln!(
            text,
            "/** @brief {brief} */\n#define SPLICEFUZZ_{name} ((size_t){value})"
        );
    }
    for structure in STRUCTURES {
        write_structure(&mut text, &structure);
    }
    text.push_str("\n#endif\n");
    text
}

/// @brief Writes one structure and the checks of its positions.
///
/// @param text Destination.
///
/// @param structure The structure.
fn write_structure(text: &mut String, structure: &Structure) {
    let Structure {
        name,
        brief,
        len,
        fields,
    } = structure;
    let _ = writeln!(text, "\n/** @brief {brief} */\nstruct {name} {{");
    for field in *fields {
        let _ = write!(
            text,
            "    /** @brief {} */\n    {} {}",
            field.brief, field.kind, field.name
        );
        if let Some(elements) = field.elements {
            let _ = write!(text, "[{elements}]");
        }
        text.push_str(";\n");
    }
    text.push_str("};\n");
    for field in *fields {
        let _ = writeln!(
            text,
            "_Static_assert(offsetof(struct {name}, {}) == {}, \"layout\");",
            field.name, field.at
        );
    }
    let _ = writeln!(
        text,
        "_Static_assert(sizeof(struct {name}) == {len}, \"layout\");"
    );
}
