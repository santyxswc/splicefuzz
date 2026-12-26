/*
 * @file main.rs
 * @brief Tests of the public interface against the running kernel.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the public interface against the running kernel.

#![cfg(target_os = "linux")]

mod directory;
mod file;
mod memfd;
mod probe;
mod shared;
mod spawn;
mod support;
mod tool;
