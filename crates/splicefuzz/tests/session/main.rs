/*
 * @file main.rs
 * @brief Sessions with real forkservers, and with ones that lie.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief Sessions with real forkservers, and with ones that lie.
//!
//! They are here and not in splicefuzz-exec because the programs come from
//! testing/e2e, which depends on that crate. Every wait has a deadline that is
//! far beyond what it needs, except where the deadline is what is tested.

mod hostile;
mod modes;
mod refusals;
mod server;
mod support;
