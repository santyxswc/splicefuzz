/*
 * @file protocol-bytes.c
 * @brief Writes the structures of the protocol as C lays them out, for a comparison with Rust.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

#include <stdio.h>
#include <string.h>

#include "splicefuzz-protocol.h"

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "map") == 0) {
        struct splicefuzz_map_header header = {
            .magic = SPLICEFUZZ_MAP_MAGIC,
            .version = SPLICEFUZZ_VERSION,
            .flags = SPLICEFUZZ_MAP_FLAG_FIXED | SPLICEFUZZ_MAP_FLAG_LATE_MODULE,
            .guards = 0x01020304,
            .late_guards = 0x05060708,
            .reserved = 0,
        };
        return fwrite(&header, sizeof header, 1, stdout) != 1;
    }
    static struct {
        struct splicefuzz_table_header header;
        struct splicefuzz_entry entries[3];
        struct splicefuzz_module modules[2];
    } table = {
        .header =
            {
                .magic = SPLICEFUZZ_TABLE_MAGIC,
                .version = SPLICEFUZZ_VERSION,
                .guards = 3,
                .modules = 2,
            },
        .entries =
            {
                {.address = 0x1010, .flags = SPLICEFUZZ_ENTRY_FLAG_FUNCTION},
                {.address = 0},
                {.address = 0x700020},
            },
        .modules =
            {
                {.bias = 0, .start = 0x1000, .end = 0x2000, .path_len = 0},
                {.bias = 0x700000,
                 .start = 0x700000,
                 .end = 0x701000,
                 .path_len = 4,
                 .flags = SPLICEFUZZ_MODULE_FLAG_PATH_CUT,
                 .path = "/lib"},
            },
    };
    return fwrite(&table, sizeof table, 1, stdout) != 1;
}
