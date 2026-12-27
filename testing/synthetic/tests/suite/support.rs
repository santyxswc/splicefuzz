/*
 * @file support.rs
 * @brief Ports that the tests share.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Ports that the tests share.

use std::cell::RefCell;
use std::rc::Rc;

use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_core::mutation::MutationOp;
use splicefuzz_core::rng::Rng;
use splicefuzz_core::{Signal, Verdict};
use splicefuzz_engine::{
    BlockSizes, Budget, CampaignConfig, Execution, Executor, FindingKind, Mutator,
};
use splicefuzz_mutators::{Havoc, HavocConfig};
use splicefuzz_synthetic::{MemoryPorts, SyntheticTarget, ports};

/// @brief The longest input of the tests.
pub const MAX_LEN: u32 = 64;

/// @brief Seeds that satisfy none of the conditions of [`target`].
pub const SEEDS: [&str; 3] = ["GET /", "PUT / x", "key=value"];

/// @brief A mutator with small bounds and the blocks of 0.4.0.
///
/// @return The mutator.
pub fn havoc() -> Havoc {
    Havoc::new(HavocConfig {
        max_len: MAX_LEN,
        blocks: BlockSizes::Even,
        ..HavocConfig::default()
    })
}

/// @brief A target with two bugs.
///
/// @return The target. It crashes with signal 11 if the input starts with a byte
/// that is not ASCII, and with signal 6 if a slash is followed by a zero.
pub fn target() -> SyntheticTarget {
    SyntheticTarget::new()
        .crashes(11, |input| input.first().is_some_and(|byte| *byte >= 0x80))
        .crashes(6, |input| input.windows(2).any(|pair| pair == b"/\0"))
}

/// @brief The usual ports, with [`SEEDS`].
///
/// @param target The target.
///
/// @return The ports.
pub fn campaign_ports(target: SyntheticTarget) -> MemoryPorts<SyntheticTarget, Havoc> {
    ports(target, SEEDS, havoc())
}

/// @brief A configuration that ends after a number of executions, with the uniform
/// scheduler and without trimming.
///
/// @param seed The seed.
///
/// @param executions The number.
///
/// @return The configuration.
pub fn executions(seed: u64, executions: u64) -> CampaignConfig {
    CampaignConfig::new(seed, Budget::Executions(executions)).uniform()
}

/// @brief Names a crash.
///
/// @param signal Number of the signal.
///
/// @return The kind.
pub fn crash(signal: u8) -> FindingKind {
    let signal = Signal::new(signal).unwrap();
    FindingKind::of(Verdict::Crashed { signal }).unwrap()
}

/// @brief Calls a function before each execution.
pub struct Before<X, H> {
    /// @brief The executor.
    pub executor: X,
    /// @brief The function. It gets the input.
    pub hook: H,
}

impl<X: Executor, H: FnMut(&[u8])> Executor for Before<X, H> {
    type Error = X::Error;

    /// @brief Asks the executor.
    ///
    /// @return How many positions it reports.
    fn map_len(&self) -> usize {
        self.executor.map_len()
    }

    /// @brief Calls the function and runs the target.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives what the executor gives.
    ///
    /// @return What the executor gives.
    ///
    /// @retval `Err(_)` The error of the executor.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, X::Error> {
        (self.hook)(input);
        self.executor.run(input, trace)
    }

    /// @brief Gives the diagnostics of the executor.
    ///
    /// @return The bytes.
    fn diagnostics(&self) -> &[u8] {
        self.executor.diagnostics()
    }
}

/// @brief Changes what an executor says after each execution.
pub struct After<X, H> {
    /// @brief The executor.
    pub executor: X,
    /// @brief The function. It gets the input, the verdict and the trace.
    pub hook: H,
}

impl<X, H> Executor for After<X, H>
where
    X: Executor,
    H: FnMut(&[u8], &mut Verdict, &mut Trace<Raw>),
{
    type Error = X::Error;

    /// @brief Asks the executor.
    ///
    /// @return How many positions it reports.
    fn map_len(&self) -> usize {
        self.executor.map_len()
    }

    /// @brief Runs the target and calls the function.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives what the function leaves.
    ///
    /// @return What the function leaves.
    ///
    /// @retval `Err(_)` The error of the executor.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, X::Error> {
        let mut execution = self.executor.run(input, trace)?;
        (self.hook)(input, &mut execution.verdict, trace);
        Ok(execution)
    }

    /// @brief Gives the diagnostics of the executor.
    ///
    /// @return The bytes.
    fn diagnostics(&self) -> &[u8] {
        self.executor.diagnostics()
    }
}

/// @brief Where a buffer is and how much fits in it.
pub type Place = (usize, usize);

/// @brief A mutator that notes where the buffers of the campaign are.
pub struct Watched {
    /// @brief The mutator.
    pub mutator: Havoc,
    /// @brief The input and the operations after each call.
    pub places: Rc<RefCell<Vec<(Place, Place)>>>,
}

impl Mutator for Watched {
    /// @brief Mutates and takes the note.
    ///
    /// @param input The input.
    ///
    /// @param rng The generator.
    ///
    /// @param applied Receives the operations.
    fn mutate(&mut self, input: &mut Vec<u8>, rng: &mut Rng, applied: &mut Vec<MutationOp>) {
        self.mutator.mutate(input, rng, applied);
        self.places.borrow_mut().push((
            (input.as_ptr().addr(), input.capacity()),
            (applied.as_ptr().addr(), applied.capacity()),
        ));
    }
}
