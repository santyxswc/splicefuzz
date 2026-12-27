/*
 * @file showmap.rs
 * @brief The use case that lists what an input reaches.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief The use case that lists what an input reaches.

use alloc::vec::Vec;

use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::Trace;
use splicefuzz_triage::Symbol;

use crate::{Execution, Executor};

/// @brief Turns addresses into names of functions and lines of source.
///
/// An implementation reads the debug information of the program under test,
/// which is hostile (ADR 0009), so it does it outside this process, and within
/// limits of time and size.
pub trait Symbolizer {
    /// @brief Why there are no names.
    type Error;

    /// @brief Looks up addresses of one program or library.
    ///
    /// @param module Its path. The target can have chosen it.
    ///
    /// @param offsets The addresses in its file.
    ///
    /// @return One symbol for each address, in the same order.
    ///
    /// @retval `Err(_)` There are no names for any of them.
    fn symbolize(&mut self, module: &[u8], offsets: &[u64]) -> Result<Vec<Symbol>, Self::Error>;
}

/// @brief Where a position of the map is in the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// @brief Index of its program or library.
    pub module: usize,
    /// @brief Address in the file of the module, which does not depend on where
    /// it was loaded.
    pub offset: u64,
    /// @brief Whether it is the start of a function.
    pub is_function: bool,
    /// @brief Its name and line, if somebody was asked and knew.
    pub symbol: Option<Symbol>,
}

/// @brief A position that an input reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reached {
    /// @brief The position in the map.
    pub position: usize,
    /// @brief How often it was counted, up to 255. It is not zero.
    pub count: u8,
    /// @brief Where it is. `None` for position 0, which many edges can share,
    /// and for an edge whose address is not known.
    pub place: Option<Place>,
}

/// @brief What an input reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown<E> {
    /// @brief How the execution ended, as the operating system said.
    pub verdict: Verdict,
    /// @brief The positions with a count, in their order.
    pub reached: Vec<Reached>,
    /// @brief The modules without names, and why.
    pub unnamed: Vec<(usize, E)>,
}

/// @brief Runs the target once and lists what the input reached.
///
/// @param executor Runs the target.
///
/// @param input The input.
///
/// @param modules The paths of the programs and libraries that `locate` names.
///
/// @param locate Tells where a position is, without its symbol.
///
/// @param symbolizer Gives the names, if they are wanted. It is asked once for
/// each module with a position that was reached.
///
/// @return The verdict and the positions. A module without names is no error.
///
/// @retval `Err(_)` The execution did not take place. It is the error of the
/// executor, unchanged.
pub fn showmap<E: Executor, S: Symbolizer>(
    executor: &mut E,
    input: &[u8],
    modules: &[Vec<u8>],
    locate: impl Fn(usize) -> Option<Place>,
    symbolizer: Option<&mut S>,
) -> Result<Shown<S::Error>, E::Error> {
    let mut trace = Trace::new();
    let Execution { verdict, .. } = executor.run(input, &mut trace)?;
    let counts = trace.counts().iter().enumerate();
    let mut reached: Vec<Reached> = counts
        .filter(|(_, count)| **count != 0)
        .map(|(position, count)| Reached {
            position,
            count: *count,
            place: locate(position),
        })
        .collect();
    let mut places: Vec<&mut Place> = reached
        .iter_mut()
        .filter_map(|reached| reached.place.as_mut())
        .collect();
    let unnamed = name_places(&mut places, modules, symbolizer);
    Ok(Shown {
        verdict,
        reached,
        unnamed,
    })
}

/// @brief Asks for the names of some places.
///
/// @param places The places. Each one gets its symbol, if there is one.
///
/// @param modules The paths of their programs and libraries.
///
/// @param symbolizer Gives the names, if they are wanted. It is asked once for
/// each module with a place.
///
/// @return The modules without names, and why.
pub(crate) fn name_places<S: Symbolizer>(
    places: &mut [&mut Place],
    modules: &[Vec<u8>],
    symbolizer: Option<&mut S>,
) -> Vec<(usize, S::Error)> {
    let mut unnamed = Vec::new();
    let Some(symbolizer) = symbolizer else {
        return unnamed;
    };
    for (index, module) in modules.iter().enumerate() {
        let mut places: Vec<&mut Place> = places
            .iter_mut()
            .map(|place| &mut **place)
            .filter(|place| place.module == index)
            .collect();
        if places.is_empty() {
            continue;
        }
        let offsets: Vec<u64> = places.iter().map(|place| place.offset).collect();
        match symbolizer.symbolize(module, &offsets) {
            Ok(symbols) => {
                for (place, symbol) in places.iter_mut().zip(symbols) {
                    place.symbol = Some(symbol);
                }
            }
            Err(error) => unnamed.push((index, error)),
        }
    }
    unnamed
}
