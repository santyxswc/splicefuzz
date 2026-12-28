# UndefinedBehaviorSanitizer reports

What small programs with one planted error wrote to standard error. They are data for the tests: `tests/suite/ubsan_expected.rs` says what each report means, and a test fails if a file here is not in its table.

**All of them come from clang 23.1.9**, the one of the development image. clang 14, the oldest one that splicefuzz supports, is not in that image and could not be run, so its reports are not here.

The programs were compiled with `-g -O0`, `-fsanitize=undefined`, `-fno-sanitize-recover=all` and the checks that are not in that group: `float-cast-overflow`, `float-divide-by-zero`, `unsigned-integer-overflow`, `implicit-conversion` and `local-bounds`. They were run with `abort_on_error=1`, `halt_on_error=1` and `print_stacktrace=1`, as splicefuzz does.

| Ending | Options of the run |
| --- | --- |
| `.symbolized` | The runtime found `llvm-symbolizer`: functions, files and lines |
| `.unsymbolized` | `symbolize=0`: module, offset and build identifier. The place of the error is there too, because the compiler stores it in the program |

These were made in another way:

- `segv`, `sigfpe` and `stack-overflow` are signals, which the runtime reports in the form of AddressSanitizer.
- `vptr` was compiled with `-fsanitize=vptr`, and `cfi` with `-flto -fuse-ld=lld -fsanitize=cfi-icall`.
- `with-asan` has AddressSanitizer too, and `static` is a static program.
- `half-line`: the program had written `reading 12` without a line feed. The runtime does not start a new line.
- `error-type` was run with `report_error_type=1`, and `handle-abort` with `handle_abort=1`.
- `no-report.minimal-runtime` was compiled with `-fsanitize-minimal-runtime`. It has no place and is not read.

There is no report of `object-size` and none of `local-bounds`. The first one did not fail in the program that was written for it, and the second one ends the program with SIGILL and without a text. Tests with text written by hand cover the first.

Two things were changed afterwards. The directories were renamed, always in the same way, to `/src` and `/build`. Spaces at the end of lines were removed: the runtime leaves one after the place in the summary, and a test of its own covers that. What the shell wrote about the signal is not there.
