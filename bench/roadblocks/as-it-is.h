/*
 * @file as-it-is.h
 * @brief Takes back a macro that afl-cc defines in every program, so that all the fuzzers
 *        get the same one.
 * @details afl-cc always adds -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION=1 after the
 *          options of its command line, so -U does not undo it. clang does not define it for
 *          libFuzzer, nor does splicefuzz cc. checksum-word.c has no checksum with it, and
 *          is another program then. afl-cc gets this file with -include, which comes after
 *          every -D.
 * @author Santiago Caicedo
 * @date 2026-12-30
 * @since 0.9.0
 * @copyright Apache-2.0
 */

#undef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
