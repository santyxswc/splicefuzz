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
    if (argc > 1 && strcmp(argv[1], "message") == 0) {
        struct splicefuzz_message message = {
            .magic = SPLICEFUZZ_MESSAGE_MAGIC,
            .kind = 0x01020304,
            .generation = 0x05060708090a0b0c,
            .iteration = 0x0d0e0f1011121314,
            .value = 0x15161718,
            .guards = 0x191a1b1c,
            .capabilities = 0x1d1e1f20,
            .reserved = 0x21222324,
        };
        return fwrite(&message, sizeof message, 1, stdout) != 1;
    }
    if (argc > 1 && strcmp(argv[1], "reports") == 0) {
        /* One of each kind, as the runtime writes them. */
        struct splicefuzz_message reports[] = {
            {.kind = SPLICEFUZZ_REPORT_HELLO,
             .value = SPLICEFUZZ_VERSION,
             .guards = 29,
             .capabilities = SPLICEFUZZ_CAPABILITY_DRIVER},
            {.kind = SPLICEFUZZ_REPORT_REFUSED, .value = SPLICEFUZZ_REFUSAL_FORK},
            {.kind = SPLICEFUZZ_REPORT_STARTED, .generation = 3, .value = 77},
            {.kind = SPLICEFUZZ_REPORT_DONE, .generation = 3, .iteration = 1ULL << 40},
            {.kind = SPLICEFUZZ_REPORT_ENDED, .generation = 1ULL << 50, .value = 0x8b},
        };
        for (size_t i = 0; i < sizeof reports / sizeof *reports; i++) {
            reports[i].magic = SPLICEFUZZ_MESSAGE_MAGIC;
        }
        return fwrite(reports, sizeof reports, 1, stdout) != 1;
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
