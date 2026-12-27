/*
 * @file compared.rs
 * @brief The use case that lists what an input makes the target compare.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

//! @brief The use case that lists what an input makes the target compare.

use alloc::vec::Vec;

use splicefuzz_core::Verdict;
use splicefuzz_core::comparison::Comparison;
use splicefuzz_core::coverage::Trace;

use crate::showmap::name_places;
use crate::{ComparisonLog, Execution, Executor, Place, Symbolizer};

/// @brief A comparison and its place in the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compared {
    /// @brief The comparison.
    pub comparison: Comparison,
    /// @brief Where it is. Its module can be one that does not exist, because the
    /// target says it.
    pub place: Place,
}

/// @brief What an input made the target compare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownComparisons<E> {
    /// @brief How the execution ended, as the operating system said.
    pub verdict: Verdict,
    /// @brief What the executor said about the comparisons. Its list is empty: it is
    /// in the next field.
    pub log: ComparisonLog,
    /// @brief The comparisons, in the order in which each one came for the first
    /// time.
    pub compared: Vec<Compared>,
    /// @brief The modules without names, and why.
    pub unnamed: Vec<(usize, E)>,
}

/// @brief Runs the target once and lists what it compared.
///
/// @param executor Runs the target.
///
/// @param input The input.
///
/// @param modules The paths of the programs and libraries, in the order in which
/// the target loaded them.
///
/// @param symbolizer Gives the names, if they are wanted. It is asked once for
/// each module with a comparison.
///
/// @return The verdict and the comparisons. A module without names is no error,
/// and neither is a target that does not have the log.
///
/// @retval `Err(_)` The execution did not take place. It is the error of the
/// executor, unchanged.
///
/// @post The executor is not asked for comparisons any more.
pub fn comparisons<E: Executor, S: Symbolizer>(
    executor: &mut E,
    input: &[u8],
    modules: &[Vec<u8>],
    symbolizer: Option<&mut S>,
) -> Result<ShownComparisons<S::Error>, E::Error> {
    executor.log_comparisons(true);
    let result = executor.run(input, &mut Trace::new());
    executor.log_comparisons(false);
    let Execution { verdict, .. } = result?;
    let mut log = executor.comparisons().clone();
    let list = match &mut log {
        ComparisonLog::Read(found) => core::mem::take(&mut found.list),
        _ => Vec::new(),
    };
    let mut compared: Vec<Compared> = list
        .into_iter()
        .map(|comparison| Compared {
            place: Place {
                module: usize::try_from(comparison.site.module).unwrap_or(usize::MAX),
                offset: comparison.site.offset,
                is_function: false,
                symbol: None,
            },
            comparison,
        })
        .collect();
    let mut places: Vec<&mut Place> = compared
        .iter_mut()
        .map(|compared| &mut compared.place)
        .collect();
    let unnamed = name_places(&mut places, modules, symbolizer);
    Ok(ShownComparisons {
        verdict,
        log,
        compared,
        unnamed,
    })
}
