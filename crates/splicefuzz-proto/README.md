# splicefuzz-proto

What the two sides of [splicefuzz](https://github.com/santyxswc/splicefuzz) share. splicefuzz is a coverage-guided fuzzer for C and C++ programs. One side is the fuzzer. The other is a runtime in C that is linked into the program under test.

What it has:

* `layout` has the names of the environment variables and the positions of every field in the shared memory and in the messages, and `map_len` and `table_len`, which give the size of each region. `c_header` writes the same definitions as the C header of the runtime.
* `MapHeader` and `decode_greeting` read what the runtime says about a program: how many edges it has, and what went wrong, as a `ProtoError`.
* `AddressTable` turns the number of an edge into a module and an offset, which is what a symbolizer asks for.
* `decode_log` reads the comparison log, in which a program that was built with `splicefuzz cc --cmp` writes what it compares. A wrong header is a `LogError`, and a wrong record is left out and counted.
* `channel` has the messages between the fuzzer and a target that stays alive. `Command` and `Report` are encoded and decoded, and `Dialogue` says which report is an answer and which one breaks the protocol.
* `runtime` has the C source of the runtime as text, and the options to compile it. `splicefuzz cc` does that, each time that it links a program.

```rust
use splicefuzz_proto::{ProtoError, decode_greeting};

// A program that is not instrumented leaves the memory as it was.
assert_eq!(decode_greeting(&[0; 4096], 1000), Err(ProtoError::NoMagic));
```

Everything that is decoded was written by a program that is taken for hostile. The decoders work on a private copy, believe no count and no offset in it, and return typed errors.

The crate is `no_std`. Its lints deny panics, unchecked indexing and unchecked arithmetic. The command `splicefuzz fuzz` uses the messages, unless it is told to start a new process for each input. `showmap` uses only the shared memory. It asks for comparisons with `--cmp`, and `fuzz` with `--cmp` or `--auto-dictionary` does for the entries of its queue. The two sides have to be of the same version of the protocol. The protocol is specified in [docs/protocol.md](https://github.com/santyxswc/splicefuzz/blob/main/docs/protocol.md).
