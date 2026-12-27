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

/** @brief Variable with the descriptor of the coverage region. */
#define SPLICEFUZZ_MAP_VARIABLE "SPLICEFUZZ_MAP_FD"
/** @brief Variable with the descriptor of the table of addresses. */
#define SPLICEFUZZ_TABLE_VARIABLE "SPLICEFUZZ_TABLE_FD"
/** @brief Variable with the descriptor of the commands. */
#define SPLICEFUZZ_CONTROL_VARIABLE "SPLICEFUZZ_CONTROL_FD"
/** @brief Variable with the descriptor of the reports. */
#define SPLICEFUZZ_STATUS_VARIABLE "SPLICEFUZZ_STATUS_FD"
/** @brief Variable with the descriptor of the input region. */
#define SPLICEFUZZ_INPUT_VARIABLE "SPLICEFUZZ_INPUT_FD"
/** @brief Variable with the descriptor of the comparison log. */
#define SPLICEFUZZ_LOG_VARIABLE "SPLICEFUZZ_LOG_FD"

/** @brief First field of the coverage region. */
#define SPLICEFUZZ_MAP_MAGIC UINT64_C(0x70616d66636c7073)
/** @brief First field of the table of addresses. */
#define SPLICEFUZZ_TABLE_MAGIC UINT64_C(0x62617466636c7073)
/** @brief First field of the comparison log. */
#define SPLICEFUZZ_LOG_MAGIC UINT64_C(0x676f6c66636c7073)

/** @brief The length of strings that have no limit. */
#define SPLICEFUZZ_RECORD_NO_LIMIT UINT64_C(18446744073709551615)

/** @brief Version of the layouts and of the messages. */
#define SPLICEFUZZ_VERSION UINT32_C(2)
/** @brief Every module loaded at the start is numbered. */
#define SPLICEFUZZ_MAP_FLAG_FIXED UINT32_C(1)
/** @brief A module was loaded later. */
#define SPLICEFUZZ_MAP_FLAG_LATE_MODULE UINT32_C(2)
/** @brief The region is too small for some guards. */
#define SPLICEFUZZ_MAP_FLAG_NO_ROOM UINT32_C(4)
/** @brief There are more modules than the runtime remembers. */
#define SPLICEFUZZ_MAP_FLAG_MODULE_LIMIT UINT32_C(8)
/** @brief The program was linked with the comparison log. */
#define SPLICEFUZZ_MAP_FLAG_LOG UINT32_C(16)
/** @brief The table is too small for the guards. */
#define SPLICEFUZZ_TABLE_FLAG_TOO_SMALL UINT32_C(1)
/** @brief There are more modules than the table describes. */
#define SPLICEFUZZ_TABLE_FLAG_MODULE_LIMIT UINT32_C(2)
/** @brief The edge is the start of a function. */
#define SPLICEFUZZ_ENTRY_FLAG_FUNCTION UINT32_C(1)
/** @brief The end of the path is missing. */
#define SPLICEFUZZ_MODULE_FLAG_PATH_CUT UINT32_C(1)
/** @brief First field of every message. */
#define SPLICEFUZZ_MESSAGE_MAGIC UINT32_C(1835823219)
/** @brief How the children are going to be used. */
#define SPLICEFUZZ_COMMAND_MODE UINT32_C(1)
/** @brief Create a child. */
#define SPLICEFUZZ_COMMAND_SPAWN UINT32_C(2)
/** @brief Run one input, in a persistent child. */
#define SPLICEFUZZ_COMMAND_RUN UINT32_C(3)
/** @brief The persistent child ends. */
#define SPLICEFUZZ_COMMAND_RETIRE UINT32_C(4)
/** @brief The forkserver ends. */
#define SPLICEFUZZ_COMMAND_EXIT UINT32_C(5)
/** @brief The forkserver is there. */
#define SPLICEFUZZ_REPORT_HELLO UINT32_C(16)
/** @brief The runtime cannot go on, and ends. */
#define SPLICEFUZZ_REPORT_REFUSED UINT32_C(17)
/** @brief The child was created. */
#define SPLICEFUZZ_REPORT_STARTED UINT32_C(18)
/** @brief The input was run. */
#define SPLICEFUZZ_REPORT_DONE UINT32_C(19)
/** @brief The child has ended. */
#define SPLICEFUZZ_REPORT_ENDED UINT32_C(20)
/** @brief Each child runs one input. */
#define SPLICEFUZZ_MODE_SINGLE UINT32_C(1)
/** @brief A child runs inputs until it is told to end. */
#define SPLICEFUZZ_MODE_PERSISTENT UINT32_C(2)
/** @brief The program has the driver of a harness. */
#define SPLICEFUZZ_CAPABILITY_DRIVER UINT32_C(1)
/** @brief The program cannot do the mode. */
#define SPLICEFUZZ_REFUSAL_MODE UINT32_C(1)
/** @brief There is no usable input region. */
#define SPLICEFUZZ_REFUSAL_INPUT UINT32_C(2)
/** @brief The input is longer than its region. */
#define SPLICEFUZZ_REFUSAL_LENGTH UINT32_C(3)
/** @brief A command is not one, or came when it could not. */
#define SPLICEFUZZ_REFUSAL_COMMAND UINT32_C(4)
/** @brief The system creates no process. */
#define SPLICEFUZZ_REFUSAL_FORK UINT32_C(5)
/** @brief The system gives no memory. */
#define SPLICEFUZZ_REFUSAL_MEMORY UINT32_C(6)
/** @brief The end of the child cannot be seen. */
#define SPLICEFUZZ_REFUSAL_WAIT UINT32_C(7)

/** @brief Kind: two numbers. */
#define SPLICEFUZZ_RECORD_INTEGER UINT8_C(1)
/** @brief Kind: a case of a switch, and its value. */
#define SPLICEFUZZ_RECORD_CASE UINT8_C(2)
/** @brief Kind: two blocks of memory. */
#define SPLICEFUZZ_RECORD_MEMORY UINT8_C(3)
/** @brief Kind: two strings. */
#define SPLICEFUZZ_RECORD_TEXT UINT8_C(4)
/** @brief The first operand is a constant. */
#define SPLICEFUZZ_RECORD_FLAG_CONSTANT UINT8_C(1)
/** @brief Upper and lower case are the same. */
#define SPLICEFUZZ_RECORD_FLAG_IGNORES_CASE UINT8_C(2)
/** @brief There is more of the first operand. */
#define SPLICEFUZZ_RECORD_FLAG_FIRST_CUT UINT8_C(4)
/** @brief There is more of the second one. */
#define SPLICEFUZZ_RECORD_FLAG_SECOND_CUT UINT8_C(8)

/** @brief Bytes of the comparison log. */
#define SPLICEFUZZ_LOG_LEN ((size_t)393312)
/** @brief Most records. */
#define SPLICEFUZZ_LOG_RECORDS ((size_t)4096)
/** @brief Most sites. */
#define SPLICEFUZZ_LOG_SITES ((size_t)2048)
/** @brief Most records of a site that is not a switch. */
#define SPLICEFUZZ_LOG_SITE_RECORDS ((size_t)8)
/** @brief Most records of a switch. */
#define SPLICEFUZZ_LOG_SWITCH_RECORDS ((size_t)64)
/** @brief Most bytes of an operand. */
#define SPLICEFUZZ_RECORD_OPERAND_LEN ((size_t)32)
/** @brief Bytes before the first count. */
#define SPLICEFUZZ_MAP_HEADER_LEN ((size_t)4096)
/** @brief Most modules that are remembered and described. */
#define SPLICEFUZZ_MAX_MODULES ((size_t)256)
/** @brief Most bytes of the path of a module. */
#define SPLICEFUZZ_MODULE_PATH_LEN ((size_t)992)

/** @brief The start of the coverage region. */
struct splicefuzz_map_header {
    /** @brief SPLICEFUZZ_MAP_MAGIC. */
    uint64_t magic;
    /** @brief SPLICEFUZZ_VERSION. */
    uint32_t version;
    /** @brief SPLICEFUZZ_MAP_FLAG_*. */
    uint32_t flags;
    /** @brief Guards of the modules loaded at the start. */
    uint32_t guards;
    /** @brief Guards of the modules loaded later. */
    uint32_t late_guards;
    /** @brief Not used. */
    uint64_t reserved;
};
_Static_assert(offsetof(struct splicefuzz_map_header, magic) == 0, "layout");
_Static_assert(offsetof(struct splicefuzz_map_header, version) == 8, "layout");
_Static_assert(offsetof(struct splicefuzz_map_header, flags) == 12, "layout");
_Static_assert(offsetof(struct splicefuzz_map_header, guards) == 16, "layout");
_Static_assert(offsetof(struct splicefuzz_map_header, late_guards) == 20, "layout");
_Static_assert(offsetof(struct splicefuzz_map_header, reserved) == 24, "layout");
_Static_assert(sizeof(struct splicefuzz_map_header) == 32, "layout");

/** @brief The start of the table of addresses. */
struct splicefuzz_table_header {
    /** @brief SPLICEFUZZ_TABLE_MAGIC. */
    uint64_t magic;
    /** @brief SPLICEFUZZ_VERSION. */
    uint32_t version;
    /** @brief SPLICEFUZZ_TABLE_FLAG_*. */
    uint32_t flags;
    /** @brief Number of entries. */
    uint32_t guards;
    /** @brief Number of modules. */
    uint32_t modules;
    /** @brief Not used. */
    uint64_t reserved[5];
};
_Static_assert(offsetof(struct splicefuzz_table_header, magic) == 0, "layout");
_Static_assert(offsetof(struct splicefuzz_table_header, version) == 8, "layout");
_Static_assert(offsetof(struct splicefuzz_table_header, flags) == 12, "layout");
_Static_assert(offsetof(struct splicefuzz_table_header, guards) == 16, "layout");
_Static_assert(offsetof(struct splicefuzz_table_header, modules) == 20, "layout");
_Static_assert(offsetof(struct splicefuzz_table_header, reserved) == 24, "layout");
_Static_assert(sizeof(struct splicefuzz_table_header) == 64, "layout");

/** @brief Where a guard is. The entries follow the header of the table. */
struct splicefuzz_entry {
    /** @brief Address of the edge, or zero if it is not known. */
    uint64_t address;
    /** @brief SPLICEFUZZ_ENTRY_FLAG_*. */
    uint32_t flags;
    /** @brief Not used. */
    uint32_t reserved;
};
_Static_assert(offsetof(struct splicefuzz_entry, address) == 0, "layout");
_Static_assert(offsetof(struct splicefuzz_entry, flags) == 8, "layout");
_Static_assert(offsetof(struct splicefuzz_entry, reserved) == 12, "layout");
_Static_assert(sizeof(struct splicefuzz_entry) == 16, "layout");

/** @brief A program or library that is loaded. The modules follow the entries. */
struct splicefuzz_module {
    /** @brief What was added to the addresses of its file. */
    uint64_t bias;
    /** @brief Its first address. */
    uint64_t start;
    /** @brief The address after its last one. */
    uint64_t end;
    /** @brief Bytes of the path. */
    uint32_t path_len;
    /** @brief SPLICEFUZZ_MODULE_FLAG_*. */
    uint32_t flags;
    /** @brief Its path, without a zero at the end. */
    char path[992];
};
_Static_assert(offsetof(struct splicefuzz_module, bias) == 0, "layout");
_Static_assert(offsetof(struct splicefuzz_module, start) == 8, "layout");
_Static_assert(offsetof(struct splicefuzz_module, end) == 16, "layout");
_Static_assert(offsetof(struct splicefuzz_module, path_len) == 24, "layout");
_Static_assert(offsetof(struct splicefuzz_module, flags) == 28, "layout");
_Static_assert(offsetof(struct splicefuzz_module, path) == 32, "layout");
_Static_assert(sizeof(struct splicefuzz_module) == 1024, "layout");

/** @brief The start of the comparison log. */
struct splicefuzz_log_header {
    /** @brief SPLICEFUZZ_LOG_MAGIC. */
    uint64_t magic;
    /** @brief SPLICEFUZZ_VERSION. */
    uint32_t version;
    /** @brief Whether the target records. The fuzzer writes it. */
    uint32_t armed;
    /** @brief Number of records. */
    uint32_t records;
    /** @brief Not used. */
    uint32_t unused;
    /** @brief Comparisons that were already in the log. */
    uint64_t repeated;
    /** @brief Those that came when their site was full. */
    uint64_t full_site;
    /** @brief Those at one site too many. */
    uint64_t full_sites;
    /** @brief Those that came when the log was full. */
    uint64_t full_log;
    /** @brief Those in code that was not loaded at the start. */
    uint64_t unplaced;
    /** @brief Those that came while another one was recorded. */
    uint64_t contended;
    /** @brief Not used. */
    uint64_t reserved[3];
};
_Static_assert(offsetof(struct splicefuzz_log_header, magic) == 0, "layout");
_Static_assert(offsetof(struct splicefuzz_log_header, version) == 8, "layout");
_Static_assert(offsetof(struct splicefuzz_log_header, armed) == 12, "layout");
_Static_assert(offsetof(struct splicefuzz_log_header, records) == 16, "layout");
_Static_assert(offsetof(struct splicefuzz_log_header, unused) == 20, "layout");
_Static_assert(offsetof(struct splicefuzz_log_header, repeated) == 24, "layout");
_Static_assert(offsetof(struct splicefuzz_log_header, full_site) == 32, "layout");
_Static_assert(offsetof(struct splicefuzz_log_header, full_sites) == 40, "layout");
_Static_assert(offsetof(struct splicefuzz_log_header, full_log) == 48, "layout");
_Static_assert(offsetof(struct splicefuzz_log_header, unplaced) == 56, "layout");
_Static_assert(offsetof(struct splicefuzz_log_header, contended) == 64, "layout");
_Static_assert(offsetof(struct splicefuzz_log_header, reserved) == 72, "layout");
_Static_assert(sizeof(struct splicefuzz_log_header) == 96, "layout");

/** @brief A comparison. The records follow the header of the log. */
struct splicefuzz_record {
    /** @brief Address of the site in the file of its module. */
    uint64_t offset;
    /** @brief What the target asked to compare. Zero for numbers. */
    uint64_t length;
    /** @brief Index of the module. */
    uint32_t module;
    /** @brief SPLICEFUZZ_RECORD_*. It is written last. */
    uint8_t kind;
    /** @brief Bytes of the numbers. Zero for the rest. */
    uint8_t width;
    /** @brief SPLICEFUZZ_RECORD_FLAG_*. */
    uint8_t flags;
    /** @brief Bytes of the first operand. */
    uint8_t first_len;
    /** @brief Bytes of the second one. */
    uint8_t second_len;
    /** @brief Zero. */
    uint8_t reserved[7];
    /** @brief The first operand, and zeros. */
    uint8_t first[32];
    /** @brief The second one, and zeros. */
    uint8_t second[32];
};
_Static_assert(offsetof(struct splicefuzz_record, offset) == 0, "layout");
_Static_assert(offsetof(struct splicefuzz_record, length) == 8, "layout");
_Static_assert(offsetof(struct splicefuzz_record, module) == 16, "layout");
_Static_assert(offsetof(struct splicefuzz_record, kind) == 20, "layout");
_Static_assert(offsetof(struct splicefuzz_record, width) == 21, "layout");
_Static_assert(offsetof(struct splicefuzz_record, flags) == 22, "layout");
_Static_assert(offsetof(struct splicefuzz_record, first_len) == 23, "layout");
_Static_assert(offsetof(struct splicefuzz_record, second_len) == 24, "layout");
_Static_assert(offsetof(struct splicefuzz_record, reserved) == 25, "layout");
_Static_assert(offsetof(struct splicefuzz_record, first) == 32, "layout");
_Static_assert(offsetof(struct splicefuzz_record, second) == 64, "layout");
_Static_assert(sizeof(struct splicefuzz_record) == 96, "layout");

/** @brief A message, in both directions. A field without a meaning is zero. */
struct splicefuzz_message {
    /** @brief SPLICEFUZZ_MESSAGE_MAGIC. */
    uint32_t magic;
    /** @brief SPLICEFUZZ_COMMAND_* or SPLICEFUZZ_REPORT_*. */
    uint32_t kind;
    /** @brief The child that it is about. */
    uint64_t generation;
    /** @brief The input of that child that it is about. */
    uint64_t iteration;
    /** @brief What it means depends on the kind. */
    uint32_t value;
    /** @brief Guards of the program, in a hello. */
    uint32_t guards;
    /** @brief SPLICEFUZZ_CAPABILITY_*: what the program has, or what a mode needs. */
    uint32_t capabilities;
    /** @brief Zero. */
    uint32_t reserved;
};
_Static_assert(offsetof(struct splicefuzz_message, magic) == 0, "layout");
_Static_assert(offsetof(struct splicefuzz_message, kind) == 4, "layout");
_Static_assert(offsetof(struct splicefuzz_message, generation) == 8, "layout");
_Static_assert(offsetof(struct splicefuzz_message, iteration) == 16, "layout");
_Static_assert(offsetof(struct splicefuzz_message, value) == 24, "layout");
_Static_assert(offsetof(struct splicefuzz_message, guards) == 28, "layout");
_Static_assert(offsetof(struct splicefuzz_message, capabilities) == 32, "layout");
_Static_assert(offsetof(struct splicefuzz_message, reserved) == 36, "layout");
_Static_assert(sizeof(struct splicefuzz_message) == 40, "layout");

#endif
