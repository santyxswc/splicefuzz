# AddressSanitizer reports

What small programs with one planted error wrote to standard error. They are data for the tests: `tests/suite/expected.rs` says what each report means, and a test fails if a file here is not in its table.

The programs were compiled with `clang -g -O0 -fsanitize=address`, or with `-fsanitize=undefined` for the two `ubsan` files. The name says what the file has and how the frames are written:

| Ending | Options of the run |
| --- | --- |
| `.symbolized` | The runtime found `llvm-symbolizer`: functions, files and lines |
| `.unsymbolized` | `ASAN_OPTIONS=symbolize=0`: module, offset and build identifier. In the group of clang 23.1.7, also `abort_on_error=1`, `detect_leaks=0` and `allocator_may_return_null=1`, except for `allocation-size-too-big` and the leak |
| `.mixed` | As `.symbolized`, without debug information for the C library |

The files whose names start with `no-report` hold what must not be taken for a report: a clean run, a warning of the allocator (`allocator_may_return_null=1`), a run whose address space was too small for the shadow memory (`prlimit --as=1073741824`), reports of LeakSanitizer and of UndefinedBehaviorSanitizer. `no-report.ubsan-stack` was run with `UBSAN_OPTIONS=print_stacktrace=1`.

They come from two compilers:

- **clang 23.1.7**: `allocation-size-too-big`, `double-free`, `fpe`, `heap-buffer-overflow-read`, `heap-buffer-overflow-write`, `heap-use-after-free`, `segv-null-write`, `stack-buffer-overflow`, `stack-overflow` and the `no-report` files except `no-report.nested-error`.
- **clang 23.1.9**, the one of the development image: the rest. `cxx-names` was compiled as C++ with `-O1`, for the names of templates, lambdas and inlined functions. They were run with `detect_leaks=0`, `handle_abort=1`, `handle_sigill=1`, `detect_stack_use_after_return=1`, `strict_string_checks=1` and `detect_odr_violation=2`, except `container-overflow` and the four below, which used the defaults.

Four files show what the runtime does when there is more than one error:

- `nested-error`: a callback that receives the report of a heap overflow (`__asan_set_error_report_callback`) writes to a null pointer.
- `no-report.nested-error`: `__asan_on_error`, which runs before the header, writes to a null pointer.
- `multiple-reports.recover`: three errors of one process, compiled with `-fsanitize-recover=address` and run with `halt_on_error=0`.
- `multiple-reports.fork`: a child process and then its parent, each with an error.

Two things were changed afterwards. The programs and their directories were renamed, always in the same way, to `/src/<name>.c` and `/build/<name>`. Spaces at the end of lines were removed; the runtime leaves one after some summaries, and a test of its own covers that. Addresses, offsets and build identifiers are the original ones.
