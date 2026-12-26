# Fixtures of the protocol

What the runtime wrote in the shared memory when it was linked into `testing/programs/coverage.c` with the clang of the development image on x86-64.

* `greeting.txt`: the fields at the start of the coverage region, after a greeting.
* `table.txt`: the table of addresses of the same greeting, up to its last module.

The first line has the length. Each of the others has an offset and 16 bytes, all in hexadecimal. A line that is not there is all zeros.

This command writes them again. The addresses change every time, because the program is loaded somewhere else.

```console
./dev.sh cargo nextest run --package splicefuzz --test coverage --run-ignored only record_the_fixtures
```

`fuzz/run.sh` turns them into the seeds of the fuzz target `protocol`.
