/*
 * @file mutator.rs
 * @brief The port through which the engine changes an input.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The port through which the engine changes an input.

use alloc::vec::Vec;

use splicefuzz_core::mutation::MutationOp;
use splicefuzz_core::rng::Rng;

/// @brief Makes a new input out of an existing one, and says how.
///
/// The operations are what is stored with the input, so they have to be enough
/// to rebuild it without the mutator.
///
/// The caller owns the two buffers and uses them again for each input. Once
/// they have grown to the size that is needed, a call allocates nothing.
///
/// @example
///
/// ```
/// use splicefuzz_core::mutation::{MutationOp, apply, apply_all};
/// use splicefuzz_core::rng::Rng;
/// use splicefuzz_engine::Mutator;
///
/// /// Adds an exclamation mark, if there is room.
/// struct Shout {
///     max_len: u32,
/// }
///
/// impl Mutator for Shout {
///     fn mutate(&mut self, input: &mut Vec<u8>, _: &mut Rng, applied: &mut Vec<MutationOp>) {
///         let Ok(offset) = u32::try_from(input.len()) else { return };
///         let op = MutationOp::InsertRun { offset, len: 1.try_into().unwrap(), value: b'!' };
///         if apply(input, &op, self.max_len).is_ok() {
///             applied.push(op);
///         }
///     }
/// }
///
/// let mut input = b"hi".to_vec();
/// let mut applied = Vec::new();
/// Shout { max_len: 8 }.mutate(&mut input, &mut Rng::from_seed(0), &mut applied);
/// assert_eq!(input, b"hi!");
///
/// let mut rebuilt = b"hi".to_vec();
/// apply_all(&mut rebuilt, &applied, 8)?;
/// assert_eq!(rebuilt, input);
/// # Ok::<(), splicefuzz_core::mutation::ApplyAllError>(())
/// ```
pub trait Mutator {
    /// @brief Changes an input in place.
    ///
    /// @param input The input. It is replaced by the new one.
    ///
    /// @param rng Every random decision comes from here.
    ///
    /// @param applied Receives the operations that were performed, in order,
    /// after what it already has.
    ///
    /// @post The operations that were appended, applied to the original input
    /// with [`apply_all`](splicefuzz_core::mutation::apply_all) and the maximum
    /// length of the mutator, give exactly the bytes in `input`.
    ///
    /// @post The result depends on nothing but the mutator, the input and the
    /// state of the generator.
    ///
    /// @note It is not an error if nothing can be done: `input` does not change
    /// and no operation is appended.
    fn mutate(&mut self, input: &mut Vec<u8>, rng: &mut Rng, applied: &mut Vec<MutationOp>);
}
