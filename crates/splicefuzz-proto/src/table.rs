/*
 * @file table.rs
 * @brief From the number of a guard to a module and an offset in it.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief From the number of a guard to a module and an offset in it.

use alloc::vec::Vec;

use splicefuzz_core::Escaped;

use crate::ProtoError;
use crate::layout::{
    ENTRY_ADDRESS_AT, ENTRY_FLAG_FUNCTION, ENTRY_FLAGS_AT, ENTRY_LEN, MAX_MODULES, MODULE_BIAS_AT,
    MODULE_END_AT, MODULE_FLAG_PATH_CUT, MODULE_FLAGS_AT, MODULE_LEN, MODULE_PATH_AT,
    MODULE_PATH_LEN, MODULE_PATH_LEN_AT, MODULE_START_AT, TABLE_FLAG_MODULE_LIMIT,
    TABLE_FLAG_TOO_SMALL, TABLE_FLAGS, TABLE_FLAGS_AT, TABLE_GUARDS_AT, TABLE_HEADER_LEN,
    TABLE_MAGIC, TABLE_MAGIC_AT, TABLE_MODULES_AT, TABLE_VERSION_AT, VERSION, modules_at,
};
use crate::read::{u32_at, u64_at};

/// @brief A program or library that was loaded in the target.
///
/// @invariant The bias is not above the first address, and the first address is
/// below the end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    /// @brief What was added to the addresses of its file.
    bias: u64,
    /// @brief Its first address.
    start: u64,
    /// @brief The address after its last one.
    end: u64,
    /// @brief Its path, as the target gave it.
    path: Vec<u8>,
    /// @brief Whether the end of the path is missing.
    path_is_cut: bool,
}

impl Module {
    /// @brief Gives the path, ready to be printed.
    ///
    /// @return The path, escaped. It is empty for the program itself with
    /// most C libraries.
    #[must_use]
    pub fn path(&self) -> Escaped<'_> {
        Escaped::new(&self.path)
    }

    /// @brief Gives the bytes of the path.
    ///
    /// @return The path, not escaped.
    ///
    /// @warning The target chose it. Opening it means reading a file that the
    /// target chose.
    #[must_use]
    pub fn path_bytes(&self) -> &[u8] {
        &self.path
    }

    /// @brief Tells whether the path was too long for the table.
    ///
    /// @return Whether its end is missing.
    #[must_use]
    pub fn path_is_cut(&self) -> bool {
        self.path_is_cut
    }

    /// @brief Turns an address into an offset, if it is in this module.
    ///
    /// @param address The address.
    ///
    /// @return `None` if it is not.
    fn offset(&self, address: u64) -> Option<u64> {
        if (self.start..self.end).contains(&address) {
            address.checked_sub(self.bias)
        } else {
            None
        }
    }
}

/// @brief Where a guard is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Location<'a> {
    /// @brief The module.
    pub module: &'a Module,
    /// @brief The address in the file of the module, which is what a symbolizer
    /// asks for. It does not depend on where the module was loaded.
    pub offset: u64,
    /// @brief Whether the edge is the start of a function.
    pub is_function: bool,
}

/// @brief What the table says about one guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    /// @brief Position of its module.
    module: usize,
    /// @brief Offset in the module.
    offset: u64,
    /// @brief Whether it is the start of a function.
    is_function: bool,
}

/// @brief The table of addresses of a program.
///
/// The target wrote it, so an offset can be wrong. It cannot be out of its
/// module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressTable {
    /// @brief The modules, in the order in which they were loaded.
    modules: Vec<Module>,
    /// @brief One for each guard, from number 1. `None` has no known address.
    entries: Vec<Option<Entry>>,
}

impl AddressTable {
    /// @brief Reads a table.
    ///
    /// @param bytes A private copy of the region. What follows the last module
    /// may be missing.
    ///
    /// @param guards How many guards the program announced in its greeting.
    ///
    /// @return The table.
    ///
    /// @retval `Err(ProtoError::Short { .. })` It ends before its last module.
    ///
    /// @retval `Err(ProtoError::NoMagic)` No runtime completed it.
    ///
    /// @retval `Err(ProtoError::Version { .. })` The runtime has another
    /// version.
    ///
    /// @retval `Err(ProtoError::UnknownFlags { .. })` A flag of the table, of a
    /// module or of an entry is not defined.
    ///
    /// @retval `Err(ProtoError::OtherGuards { .. })` It is for another number of
    /// guards.
    ///
    /// @retval `Err(ProtoError::TableTooSmall)` The guards did not fit.
    ///
    /// @retval `Err(ProtoError::TooManyModules { .. })` It announces more than
    /// it can have.
    ///
    /// @retval `Err(ProtoError::ModuleRange { .. })` A module starts after its
    /// end or before its bias.
    ///
    /// @retval `Err(ProtoError::ModulePath { .. })` A path is too long or has a
    /// zero.
    ///
    /// @retval `Err(ProtoError::NoModule { .. })` An address is in no module, and
    /// the table does not say that modules are missing.
    pub fn decode(bytes: &[u8], guards: u32) -> Result<Self, ProtoError> {
        let short = |needed| ProtoError::Short {
            len: bytes.len(),
            needed,
        };
        let number = |at| u32_at(bytes, at).ok_or(short(TABLE_HEADER_LEN));
        if bytes.len() < TABLE_HEADER_LEN {
            return Err(short(TABLE_HEADER_LEN));
        }
        if u64_at(bytes, TABLE_MAGIC_AT) != Some(TABLE_MAGIC) {
            return Err(ProtoError::NoMagic);
        }
        let found = number(TABLE_VERSION_AT)?;
        if found != VERSION {
            return Err(ProtoError::Version { found });
        }
        let flags = known(number(TABLE_FLAGS_AT)?, TABLE_FLAGS)?;
        let found = number(TABLE_GUARDS_AT)?;
        if found != guards {
            return Err(ProtoError::OtherGuards {
                found,
                expected: guards,
            });
        }
        if flags & TABLE_FLAG_TOO_SMALL != 0 {
            return Err(ProtoError::TableTooSmall);
        }
        let announced = number(TABLE_MODULES_AT)?;
        let count = usize::try_from(announced)
            .ok()
            .filter(|count| *count <= MAX_MODULES)
            .ok_or(ProtoError::TooManyModules { modules: announced })?;

        // The bytes are there before anything is reserved for them, so the
        // memory that this takes is bounded by what the caller already has.
        let modules_at = modules_at(guards).ok_or(short(usize::MAX))?;
        let end = count
            .checked_mul(MODULE_LEN)
            .and_then(|len| len.checked_add(modules_at))
            .ok_or(short(usize::MAX))?;
        let entries = bytes.get(TABLE_HEADER_LEN..modules_at).ok_or(short(end))?;
        let modules = bytes.get(modules_at..end).ok_or(short(end))?;

        let (entries, _) = entries.as_chunks::<ENTRY_LEN>();
        let (modules, _) = modules.as_chunks::<MODULE_LEN>();

        let modules = modules
            .iter()
            .enumerate()
            .map(|(position, record)| module(position, record))
            .collect::<Result<Vec<_>, _>>()?;
        let some_are_missing = flags & TABLE_FLAG_MODULE_LIMIT != 0;
        let mut resolved = Vec::with_capacity(entries.len());
        // Guards that follow each other are nearly always in the same module.
        let mut last = 0;
        for (guard, record) in (1..=guards).zip(entries) {
            let missing = short(end);
            let address = u64_at(record, ENTRY_ADDRESS_AT).ok_or(missing)?;
            let flags = u32_at(record, ENTRY_FLAGS_AT).ok_or(missing)?;
            let flags = known(flags, ENTRY_FLAG_FUNCTION)?;
            if address == 0 {
                resolved.push(None);
                continue;
            }
            let found = find(&modules, last, address);
            if found.is_none() && !some_are_missing {
                return Err(ProtoError::NoModule { guard });
            }
            resolved.push(found.map(|(module, offset)| {
                last = module;
                Entry {
                    module,
                    offset,
                    is_function: flags & ENTRY_FLAG_FUNCTION != 0,
                }
            }));
        }
        Ok(Self {
            modules,
            entries: resolved,
        })
    }

    /// @brief Gives the modules.
    ///
    /// @return All that were loaded when the map was fixed, also those without
    /// instrumentation, in the order in which they were loaded.
    #[must_use]
    pub fn modules(&self) -> &[Module] {
        &self.modules
    }

    /// @brief Finds a guard.
    ///
    /// @param guard Its number, which is its position in the map.
    ///
    /// @return `None` for position 0, which is shared, for a number that no
    /// guard has, and for a guard whose address is not known.
    #[must_use]
    pub fn locate(&self, guard: u32) -> Option<Location<'_>> {
        let index = usize::try_from(guard.checked_sub(1)?).ok()?;
        let entry = self.entries.get(index)?.as_ref()?;
        Some(Location {
            module: self.modules.get(entry.module)?,
            offset: entry.offset,
            is_function: entry.is_function,
        })
    }
}

/// @brief Refuses flags that are not defined.
///
/// @param flags The flags.
///
/// @param all Those that are.
///
/// @return The same flags.
///
/// @retval `Err(ProtoError::UnknownFlags { .. })` There is another one.
fn known(flags: u32, all: u32) -> Result<u32, ProtoError> {
    if flags & !all == 0 {
        Ok(flags)
    } else {
        Err(ProtoError::UnknownFlags { flags })
    }
}

/// @brief Finds the module of an address.
///
/// @param modules The modules.
///
/// @param likely Position of the one that is tried first.
///
/// @param address The address.
///
/// @return The position of the module and the offset in it.
fn find(modules: &[Module], likely: usize, address: u64) -> Option<(usize, u64)> {
    let at = |position: usize| Some((position, modules.get(position)?.offset(address)?));
    at(likely).or_else(|| (0..modules.len()).find_map(at))
}

/// @brief Reads the description of a module.
///
/// @param position Its position, for the errors.
///
/// @param record Its bytes.
///
/// @return The module.
///
/// @retval `Err(_)` Its addresses, its path or its flags are not valid.
fn module(position: usize, record: &[u8]) -> Result<Module, ProtoError> {
    let short = ProtoError::Short {
        len: record.len(),
        needed: MODULE_LEN,
    };
    let bad_path = ProtoError::ModulePath { module: position };
    let bias = u64_at(record, MODULE_BIAS_AT).ok_or(short)?;
    let start = u64_at(record, MODULE_START_AT).ok_or(short)?;
    let end = u64_at(record, MODULE_END_AT).ok_or(short)?;
    if bias > start || start >= end {
        return Err(ProtoError::ModuleRange { module: position });
    }
    let len = u32_at(record, MODULE_PATH_LEN_AT).ok_or(short)?;
    let flags = known(
        u32_at(record, MODULE_FLAGS_AT).ok_or(short)?,
        MODULE_FLAG_PATH_CUT,
    )?;
    let path = usize::try_from(len)
        .ok()
        .filter(|len| *len <= MODULE_PATH_LEN)
        .and_then(|len| record.get(MODULE_PATH_AT..)?.get(..len))
        .filter(|path| !path.contains(&0))
        .ok_or(bad_path)?;
    Ok(Module {
        bias,
        start,
        end,
        path: path.to_vec(),
        path_is_cut: flags & MODULE_FLAG_PATH_CUT != 0,
    })
}
