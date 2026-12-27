/*
 * @file main.rs
 * @brief Runs instrumented programs, and hostile ones, over shared memory.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Runs instrumented programs, and hostile ones, over shared memory.
//!
//! The programs were compiled by the function behind `splicefuzz cc`. There is
//! no executor here: the tests do by hand what `docs/protocol.md` asks of the
//! fuzzer, to look at what the executor does not show. What it does show is
//! tested through it, in `testing/e2e`.

mod callbacks;
mod counts;
mod greeting;
mod hostile;
mod modules;
mod standalone;
mod support;
