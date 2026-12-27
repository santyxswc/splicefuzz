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

/// @brief The structures of the regions and of the messages.
const STRUCTURES: [Structure; 7] = [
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
    Structure {
        name: "splicefuzz_log_header",
        brief: "The start of the comparison log.",
        len: layout::LOG_HEADER_LEN,
        fields: &[
            field(
                "uint64_t",
                "magic",
                layout::LOG_MAGIC_AT,
                "SPLICEFUZZ_LOG_MAGIC.",
            ),
            field(
                "uint32_t",
                "version",
                layout::LOG_VERSION_AT,
                "SPLICEFUZZ_VERSION.",
            ),
            field(
                "uint32_t",
                "armed",
                layout::LOG_ARMED_AT,
                "Whether the target records. The fuzzer writes it.",
            ),
            field(
                "uint32_t",
                "records",
                layout::LOG_RECORDS_AT,
                "Number of records.",
            ),
            field("uint32_t", "unused", 20, "Not used."),
            field(
                "uint64_t",
                "repeated",
                layout::LOG_REPEATED_AT,
                "Comparisons that were already in the log.",
            ),
            field(
                "uint64_t",
                "full_site",
                layout::LOG_FULL_SITE_AT,
                "Those that came when their site was full.",
            ),
            field(
                "uint64_t",
                "full_sites",
                layout::LOG_FULL_SITES_AT,
                "Those at one site too many.",
            ),
            field(
                "uint64_t",
                "full_log",
                layout::LOG_FULL_LOG_AT,
                "Those that came when the log was full.",
            ),
            field(
                "uint64_t",
                "unplaced",
                layout::LOG_UNPLACED_AT,
                "Those in code that was not loaded at the start.",
            ),
            field(
                "uint64_t",
                "contended",
                layout::LOG_CONTENDED_AT,
                "Those that came while another one was recorded.",
            ),
            Field {
                kind: "uint64_t",
                name: "reserved",
                elements: Some(3),
                at: 72,
                brief: "Not used.",
            },
        ],
    },
    Structure {
        name: "splicefuzz_record",
        brief: "A comparison. The records follow the header of the log.",
        len: layout::RECORD_LEN,
        fields: &[
            field(
                "uint64_t",
                "offset",
                layout::RECORD_OFFSET_AT,
                "Address of the site in the file of its module.",
            ),
            field(
                "uint64_t",
                "length",
                layout::RECORD_LENGTH_AT,
                "What the target asked to compare. Zero for numbers.",
            ),
            field(
                "uint32_t",
                "module",
                layout::RECORD_MODULE_AT,
                "Index of the module.",
            ),
            field(
                "uint8_t",
                "kind",
                layout::RECORD_KIND_AT,
                "SPLICEFUZZ_RECORD_*. It is written last.",
            ),
            field(
                "uint8_t",
                "width",
                layout::RECORD_WIDTH_AT,
                "Bytes of the numbers. Zero for the rest.",
            ),
            field(
                "uint8_t",
                "flags",
                layout::RECORD_FLAGS_AT,
                "SPLICEFUZZ_RECORD_FLAG_*.",
            ),
            field(
                "uint8_t",
                "first_len",
                layout::RECORD_FIRST_LEN_AT,
                "Bytes of the first operand.",
            ),
            field(
                "uint8_t",
                "second_len",
                layout::RECORD_SECOND_LEN_AT,
                "Bytes of the second one.",
            ),
            Field {
                kind: "uint8_t",
                name: "reserved",
                elements: Some(layout::RECORD_FIRST_AT - layout::RECORD_RESERVED_AT),
                at: layout::RECORD_RESERVED_AT,
                brief: "Zero.",
            },
            Field {
                kind: "uint8_t",
                name: "first",
                elements: Some(layout::RECORD_OPERAND_LEN),
                at: layout::RECORD_FIRST_AT,
                brief: "The first operand, and zeros.",
            },
            Field {
                kind: "uint8_t",
                name: "second",
                elements: Some(layout::RECORD_OPERAND_LEN),
                at: layout::RECORD_SECOND_AT,
                brief: "The second one, and zeros.",
            },
        ],
    },
    Structure {
        name: "splicefuzz_message",
        brief: "A message, in both directions. A field without a meaning is zero.",
        len: layout::MESSAGE_LEN,
        fields: &[
            field(
                "uint32_t",
                "magic",
                layout::MESSAGE_MAGIC_AT,
                "SPLICEFUZZ_MESSAGE_MAGIC.",
            ),
            field(
                "uint32_t",
                "kind",
                layout::MESSAGE_KIND_AT,
                "SPLICEFUZZ_COMMAND_* or SPLICEFUZZ_REPORT_*.",
            ),
            field(
                "uint64_t",
                "generation",
                layout::MESSAGE_GENERATION_AT,
                "The child that it is about.",
            ),
            field(
                "uint64_t",
                "iteration",
                layout::MESSAGE_ITERATION_AT,
                "The input of that child that it is about.",
            ),
            field(
                "uint32_t",
                "value",
                layout::MESSAGE_VALUE_AT,
                "What it means depends on the kind.",
            ),
            field(
                "uint32_t",
                "guards",
                layout::MESSAGE_GUARDS_AT,
                "Guards of the program, in a hello.",
            ),
            field(
                "uint32_t",
                "capabilities",
                layout::MESSAGE_CAPABILITIES_AT,
                "SPLICEFUZZ_CAPABILITY_*: what the program has, or what a mode needs.",
            ),
            field("uint32_t", "reserved", 36, "Zero."),
        ],
    },
];

/// @brief The numbers of 32 bits that both sides use, by the end of their name.
const NUMBERS: [(&str, u32, &str); 31] = [
    (
        "VERSION",
        layout::VERSION,
        "Version of the layouts and of the messages.",
    ),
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
        "MAP_FLAG_LOG",
        layout::MAP_FLAG_LOG,
        "The program was linked with the comparison log.",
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
    (
        "MESSAGE_MAGIC",
        layout::MESSAGE_MAGIC,
        "First field of every message.",
    ),
    (
        "COMMAND_MODE",
        layout::COMMAND_MODE,
        "How the children are going to be used.",
    ),
    ("COMMAND_SPAWN", layout::COMMAND_SPAWN, "Create a child."),
    (
        "COMMAND_RUN",
        layout::COMMAND_RUN,
        "Run one input, in a persistent child.",
    ),
    (
        "COMMAND_RETIRE",
        layout::COMMAND_RETIRE,
        "The persistent child ends.",
    ),
    ("COMMAND_EXIT", layout::COMMAND_EXIT, "The forkserver ends."),
    (
        "REPORT_HELLO",
        layout::REPORT_HELLO,
        "The forkserver is there.",
    ),
    (
        "REPORT_REFUSED",
        layout::REPORT_REFUSED,
        "The runtime cannot go on, and ends.",
    ),
    (
        "REPORT_STARTED",
        layout::REPORT_STARTED,
        "The child was created.",
    ),
    ("REPORT_DONE", layout::REPORT_DONE, "The input was run."),
    ("REPORT_ENDED", layout::REPORT_ENDED, "The child has ended."),
    (
        "MODE_SINGLE",
        layout::MODE_SINGLE,
        "Each child runs one input.",
    ),
    (
        "MODE_PERSISTENT",
        layout::MODE_PERSISTENT,
        "A child runs inputs until it is told to end.",
    ),
    (
        "CAPABILITY_DRIVER",
        layout::CAPABILITY_DRIVER,
        "The program has the driver of a harness.",
    ),
    (
        "REFUSAL_MODE",
        layout::REFUSAL_MODE,
        "The program cannot do the mode.",
    ),
    (
        "REFUSAL_INPUT",
        layout::REFUSAL_INPUT,
        "There is no usable input region.",
    ),
    (
        "REFUSAL_LENGTH",
        layout::REFUSAL_LENGTH,
        "The input is longer than its region.",
    ),
    (
        "REFUSAL_COMMAND",
        layout::REFUSAL_COMMAND,
        "A command is not one, or came when it could not.",
    ),
    (
        "REFUSAL_FORK",
        layout::REFUSAL_FORK,
        "The system creates no process.",
    ),
    (
        "REFUSAL_MEMORY",
        layout::REFUSAL_MEMORY,
        "The system gives no memory.",
    ),
    (
        "REFUSAL_WAIT",
        layout::REFUSAL_WAIT,
        "The end of the child cannot be seen.",
    ),
];

/// @brief The numbers of 8 bits that both sides use, by the end of their name.
const BYTES: [(&str, u8, &str); 8] = [
    (
        "RECORD_INTEGER",
        layout::RECORD_INTEGER,
        "Kind: two numbers.",
    ),
    (
        "RECORD_CASE",
        layout::RECORD_CASE,
        "Kind: a case of a switch, and its value.",
    ),
    (
        "RECORD_MEMORY",
        layout::RECORD_MEMORY,
        "Kind: two blocks of memory.",
    ),
    ("RECORD_TEXT", layout::RECORD_TEXT, "Kind: two strings."),
    (
        "RECORD_FLAG_CONSTANT",
        layout::RECORD_FLAG_CONSTANT,
        "The first operand is a constant.",
    ),
    (
        "RECORD_FLAG_IGNORES_CASE",
        layout::RECORD_FLAG_IGNORES_CASE,
        "Upper and lower case are the same.",
    ),
    (
        "RECORD_FLAG_FIRST_CUT",
        layout::RECORD_FLAG_FIRST_CUT,
        "There is more of the first operand.",
    ),
    (
        "RECORD_FLAG_SECOND_CUT",
        layout::RECORD_FLAG_SECOND_CUT,
        "There is more of the second one.",
    ),
];

/// @brief The sizes that both sides use, by the end of their name.
const SIZES: [(&str, usize, &str); 9] = [
    ("LOG_LEN", layout::LOG_LEN, "Bytes of the comparison log."),
    ("LOG_RECORDS", layout::LOG_RECORDS, "Most records."),
    ("LOG_SITES", layout::LOG_SITES, "Most sites."),
    (
        "LOG_SITE_RECORDS",
        layout::LOG_SITE_RECORDS,
        "Most records of a site that is not a switch.",
    ),
    (
        "LOG_SWITCH_RECORDS",
        layout::LOG_SWITCH_RECORDS,
        "Most records of a switch.",
    ),
    (
        "RECORD_OPERAND_LEN",
        layout::RECORD_OPERAND_LEN,
        "Most bytes of an operand.",
    ),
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
         #define SPLICEFUZZ_TABLE_VARIABLE \"{}\"\n\
         /** @brief Variable with the descriptor of the commands. */\n\
         #define SPLICEFUZZ_CONTROL_VARIABLE \"{}\"\n\
         /** @brief Variable with the descriptor of the reports. */\n\
         #define SPLICEFUZZ_STATUS_VARIABLE \"{}\"\n\
         /** @brief Variable with the descriptor of the input region. */\n\
         #define SPLICEFUZZ_INPUT_VARIABLE \"{}\"\n\
         /** @brief Variable with the descriptor of the comparison log. */\n\
         #define SPLICEFUZZ_LOG_VARIABLE \"{}\"\n\n\
         /** @brief First field of the coverage region. */\n\
         #define SPLICEFUZZ_MAP_MAGIC UINT64_C({:#018x})\n\
         /** @brief First field of the table of addresses. */\n\
         #define SPLICEFUZZ_TABLE_MAGIC UINT64_C({:#018x})\n\
         /** @brief First field of the comparison log. */\n\
         #define SPLICEFUZZ_LOG_MAGIC UINT64_C({:#018x})\n\n\
         /** @brief The length of strings that have no limit. */\n\
         #define SPLICEFUZZ_RECORD_NO_LIMIT UINT64_C({})\n\n",
        layout::MAP_VARIABLE,
        layout::TABLE_VARIABLE,
        layout::CONTROL_VARIABLE,
        layout::STATUS_VARIABLE,
        layout::INPUT_VARIABLE,
        layout::LOG_VARIABLE,
        layout::MAP_MAGIC,
        layout::TABLE_MAGIC,
        layout::LOG_MAGIC,
        layout::RECORD_NO_LIMIT,
    );
    for (name, value, brief) in NUMBERS {
        let _ = writeln!(
            text,
            "/** @brief {brief} */\n#define SPLICEFUZZ_{name} UINT32_C({value})"
        );
    }
    text.push('\n');
    for (name, value, brief) in BYTES {
        let _ = writeln!(
            text,
            "/** @brief {brief} */\n#define SPLICEFUZZ_{name} UINT8_C({value})"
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
