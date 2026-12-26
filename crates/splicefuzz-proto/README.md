# splicefuzz-proto

What the two sides of [splicefuzz](https://github.com/santyxswc/splicefuzz) share. splicefuzz is a coverage-guided fuzzer for C and C++ programs that is being written from scratch. One side is the fuzzer. The other is a runtime in C that is linked into the program under test.

What it has:

* `layout` has the names of the environment variables and the positions of every field in the shared memory. The C header of the runtime is generated from it.
* `MapHeader` and `decode_greeting` read what the runtime says about a program: how many edges it has, and what went wrong.
* `AddressTable` turns the number of an edge into a module and an offset, which is what a symbolizer asks for.
* `runtime` has the C source of the runtime, for the compiler wrapper of splicefuzz.

```rust
use splicefuzz_proto::{ProtoError, decode_greeting};

// A program that is not instrumented leaves the memory as it was.
assert_eq!(decode_greeting(&[0; 4096], 1000), Err(ProtoError::NoMagic));
```

Everything that is decoded was written by a program that is taken for hostile. The decoders work on a private copy, believe no count and no offset in it, and return typed errors.

The crate is `no_std`. Its lints deny panics, unchecked indexing and unchecked arithmetic. The protocol is described in [docs/protocol.md](https://github.com/santyxswc/splicefuzz/blob/main/docs/protocol.md).
