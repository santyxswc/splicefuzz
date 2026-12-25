/*
 * @file control.rs
 * @brief The ports for what happens around a campaign: the time and the request to stop.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The ports for what happens around a campaign: the time and the request to stop.

use core::time::Duration;

/// @brief Tells how long the campaign has been running.
///
/// The engine has no other source of time. See [`campaign`](crate::campaign())
/// for what it is used for.
pub trait Clock {
    /// @brief Reads the clock.
    ///
    /// @return The time since the campaign started, or since whatever moment
    /// just before it the implementation counts from.
    ///
    /// @post It is never less than what an earlier call gave.
    fn elapsed(&self) -> Duration;
}

/// @brief Tells whether somebody wants the campaign to end.
pub trait StopSignal {
    /// @brief Asks whether a stop was requested.
    ///
    /// It is asked before each execution, so it has to be cheap. An execution
    /// that has begun is not interrupted by it.
    ///
    /// @return Whether the campaign has to end before the next execution. The
    /// campaign does not ask again after the first yes.
    fn is_requested(&self) -> bool;
}
