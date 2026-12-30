/*
 * @file neutral.c
 * @brief Runs the inputs that a fuzzer saved, one after another, in the program
 *        that measures the coverage of all the fuzzers.
 * @details The library and the harness are compiled with the source-based
 *          coverage of clang and nothing else: no sanitizer and nothing of a
 *          fuzzer. The counters are in a file that is mapped in memory
 *          (-fprofile-continuous), so an input that crashes, or that is stopped
 *          by its deadline, leaves what it reached until then. coverage.py goes
 *          on with the next one in a new process: the number that this program
 *          wrote last says where it was.
 * @author Santiago Caicedo
 * @date 2026-12-30
 * @since 0.9.0
 * @copyright Apache-2.0
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/** @brief The harness of the target. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/** @brief What some harnesses need once before the first input. */
__attribute__((weak)) int LLVMFuzzerInitialize(int *argc, char ***argv);

/**
 * @brief Reads a file into memory of its exact length.
 * @param[in] path The file.
 * @param[out] size How many bytes it has.
 * @return The bytes, for the caller to free, or NULL if it could not be read.
 */
static uint8_t *read_input(const char *path, size_t *size)
{
    FILE *file = fopen(path, "rb");
    if (!file)
        return NULL;
    uint8_t *data = NULL;
    long length = -1;
    if (fseek(file, 0, SEEK_END) == 0)
        length = ftell(file);
    if (length >= 0 && fseek(file, 0, SEEK_SET) == 0) {
        *size = (size_t)length;
        data = malloc(*size ? *size : 1);
        if (data && fread(data, 1, *size, file) != *size) {
            free(data);
            data = NULL;
        }
    }
    fclose(file);
    return data;
}

/**
 * @brief Runs the inputs that a list names.
 * @param[in] argc Four, with the name of the program.
 * @param[in] argv The list, with a path on each line; the number of the first
 *                 line to run, from 0; and the seconds that one input may take.
 * @retval 0 Every input from that one on was run.
 * @retval 2 The arguments, or a file, could not be used.
 */
int main(int argc, char **argv)
{
    if (argc != 4) {
        fputs("usage: neutral LIST FIRST SECONDS\n", stderr);
        return 2;
    }
    long first = strtol(argv[2], NULL, 10);
    unsigned seconds = (unsigned)strtoul(argv[3], NULL, 10);
    FILE *list = fopen(argv[1], "r");
    /* The target may write to the standard output, so the progress has its own. */
    int progress = dup(STDOUT_FILENO);
    if (!list || progress < 0 || !freopen("/dev/null", "w", stdout))
        return 2;
    if (LLVMFuzzerInitialize)
        LLVMFuzzerInitialize(&argc, &argv);

    char path[4096];
    for (long number = 0; fgets(path, sizeof path, list); number++) {
        if (number < first)
            continue;
        path[strcspn(path, "\n")] = '\0';
        size_t size = 0;
        uint8_t *data = read_input(path, &size);
        if (!data)
            return 2;
        dprintf(progress, "%ld\n", number);
        alarm(seconds);
        LLVMFuzzerTestOneInput(data, size);
        alarm(0);
        free(data);
    }
    fclose(list);
    return 0;
}
