---
status: accepted
date: 2026-12-25
---

# Document code with explicit tags inside rustdoc comments

## Context and Problem Statement

The author documents code in every language with the same set of tags, in the style of Doxygen: `@file`, `@brief`, `@param`, `@return` and others. This repository will contain Rust, C, shell, Python and Dockerfiles, so one convention for all of them has value. The C runtime can use the tags as they are, because Doxygen understands C. Rust has its own tool, rustdoc, which reads Markdown and knows nothing about tags, and Doxygen does not support Rust.

How is the code documented, so that one convention holds across languages and the Rust tools still work?

## Decision Drivers

* A reader should find the same information in the same place in every source file.
* Parameters, returned values and error cases should be complete, and a program should be able to check it.
* The generated documentation must build without warnings, and its links must be verified.
* Examples must be compiled and executed, or they become wrong.
* Information that is stored elsewhere should not be copied into each file.

## Considered Options

1. Tags inside rustdoc comments, adapted where rustdoc requires it, and plain Doxygen in C
2. The usual rustdoc conventions, with headings such as `# Errors` and `# Examples`, and another convention for the rest
3. Doxygen for everything, with a filter that translates Rust

## Decision Outcome

Chosen option: "Tags inside rustdoc comments, adapted where rustdoc requires it, and plain Doxygen in C". The same convention is used in [tailjump](https://github.com/santyxswc/tailjump), where the adaptation to rustdoc was tried first.

**Source files** start with an ordinary block comment, which rustdoc ignores. It has `@file`, `@brief`, `@details` when there is something to add, `@author`, `@date` (creation), `@since` (the version in which the file appeared) and `@copyright`.

**Items** use `@brief`, `@param`, `@return`, `@retval`, `@pre`, `@post`, `@note`, `@example` and `@see` in `///` and `//!` comments. Each tag is its own paragraph, because rustdoc joins consecutive lines into one. The first paragraph is the `@brief`, which rustdoc uses as the summary.

As an illustration of the format in Rust, with names that are not final:

```rust
/*
 * @file hello.rs
 * @brief Decodes the first message a target sends.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.4.0
 * @copyright Apache-2.0
 */

/// @brief Decodes the greeting of a target and checks it against the limits.
///
/// @param bytes Message as it was read from the pipe. It is not trusted.
///
/// @param limits Largest number of guards that is accepted.
///
/// @return Protocol version, number of guards and capabilities.
///
/// @retval `Err(ProtoError::TooManyGuards)` The target announces more guards than the limit.
///
/// @see [`Limits::max_guards`]
pub fn decode_hello(bytes: &[u8; HELLO_LEN], limits: &Limits) -> Result<Hello, ProtoError>
```

And in C, where the direction of a parameter is written in brackets:

```c
/**
 * @brief Assigns an identifier to every guard of one module.
 * @param[in,out] start First guard of the module.
 * @param[in]     stop  One past the last guard.
 * @note Called once per loaded module, before main. Guards past the end of the map share slot 0.
 */
void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop);
```

rustdoc and Rust force these adaptations, which apply to Rust only:

| Usual form | Form used in Rust | Reason |
| --- | --- | --- |
| `@param[in]`, `@param[out]` | `@param`, or `@param\[out\]` when the type does not show the direction | rustdoc reads `[in]` as a link and reports it as unresolved |
| `@throws` | `@retval` with the error variant | Rust has no exceptions |
| `@code` and `@endcode` | A fenced code block, after `@example` | cargo compiles and runs fenced blocks as doctests |
| `@see` with a plain name | `@see` with a rustdoc link | The link is checked when the documentation is built |

`@version` is not used in any language. The version lives in the package manifest and in the releases, and a copy in each file would go out of date.

The header goes on code: Rust, C, shell, Python and Dockerfiles, each with its own comment syntax. Markdown files do not carry it, because they are documentation already. Configuration and data files do not carry it either.

### Consequences

* Good, because one convention covers every language in the repository.
* Good, because a missing parameter or error case can be detected by a program.
* Good, because rustdoc still produces the documentation, checks the links and runs the examples.
* Bad, because the convention is unusual in Rust. Contributors have to learn it, and the tags appear as plain text in the generated pages.
* Bad, because the clippy lint `missing_errors_doc` expects an `# Errors` heading and cannot be used. The project has to maintain its own check.
* Bad, because parameters are written slightly differently in Rust and in C.
* Bad, because the headers repeat the author and the license in every file.

### Confirmation

`cargo xtask doc-style`, run in CI, will verify that each code file has a complete header, that each public Rust item has a `@brief`, that there is one `@param` per parameter, a `@return` when something is returned and a `@retval` when the function returns a `Result`, and that no direction is written with unescaped brackets. The compiler lint for missing documentation will be denied, rustdoc warnings will be errors, and doctests will run with the other tests. Doxygen will run over the C runtime with its warnings as errors.

## Pros and Cons of the Options

### Tags inside rustdoc comments, Doxygen in C

* Good, because the structure is explicit and uniform.
* Bad, because of the adaptations and the check that has to be maintained.

### The usual rustdoc conventions

* Good, because every Rust programmer knows them and clippy supports them.
* Bad, because they have no fixed form for parameters or preconditions, so nothing can check that those are complete.
* Bad, because the C, shell and Python files would need another convention.

### Doxygen for everything

* Good, because the tags would work as they were designed.
* Bad, because a filter that understands Rust would have to be written, and the result would lack verified links, doctests and publication on docs.rs.

## More Information

* rustdoc lints, including `broken_intra_doc_links`: <https://doc.rust-lang.org/rustdoc/lints.html>
* clippy lint list, `missing_errors_doc`: <https://rust-lang.github.io/rust-clippy/master/index.html#missing_errors_doc>
* Doxygen manual, special commands: <https://www.doxygen.nl/manual/commands.html>
