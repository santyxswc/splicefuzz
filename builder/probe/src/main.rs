/*
 * @file main.rs
 * @brief Smallest program that uses the standard library.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Lets the smoke test check std code for systems it cannot link for.

/// @brief Prints a sum and the number of arguments.
fn main() {
    println!("{} {}", probe::add(2, 2), std::env::args_os().count());
}
