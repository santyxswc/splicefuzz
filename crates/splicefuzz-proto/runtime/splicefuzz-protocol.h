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

/** @brief First field of the coverage region. */
#define SPLICEFUZZ_MAP_MAGIC UINT64_C(0x70616d66636c7073)
/** @brief First field of the table of addresses. */
#define SPLICEFUZZ_TABLE_MAGIC UINT64_C(0x62617466636c7073)

/** @brief Version of both layouts. */
#define SPLICEFUZZ_VERSION UINT32_C(1)
/** @brief Every module loaded at the start is numbered. */
#define SPLICEFUZZ_MAP_FLAG_FIXED UINT32_C(1)
/** @brief A module was loaded later. */
#define SPLICEFUZZ_MAP_FLAG_LATE_MODULE UINT32_C(2)
/** @brief The region is too small for some guards. */
#define SPLICEFUZZ_MAP_FLAG_NO_ROOM UINT32_C(4)
/** @brief There are more modules than the runtime remembers. */
#define SPLICEFUZZ_MAP_FLAG_MODULE_LIMIT UINT32_C(8)
/** @brief The table is too small for the guards. */
#define SPLICEFUZZ_TABLE_FLAG_TOO_SMALL UINT32_C(1)
/** @brief There are more modules than the table describes. */
#define SPLICEFUZZ_TABLE_FLAG_MODULE_LIMIT UINT32_C(2)
/** @brief The edge is the start of a function. */
#define SPLICEFUZZ_ENTRY_FLAG_FUNCTION UINT32_C(1)
/** @brief The end of the path is missing. */
#define SPLICEFUZZ_MODULE_FLAG_PATH_CUT UINT32_C(1)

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

#endif
