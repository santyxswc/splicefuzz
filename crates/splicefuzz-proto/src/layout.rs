/*
 * @file layout.rs
 * @brief Names, sizes and positions of what the two sides share.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Names, sizes and positions of what the two sides share.
//!
//! Numbers have the byte order of the machine: both sides always run on the
//! same one. Positions are in bytes. The C header is generated from here, so
//! after a change run `cargo xtask proto-header`.

/// @brief Variable with the number of the descriptor of the coverage region.
pub const MAP_VARIABLE: &str = "SPLICEFUZZ_MAP_FD";

/// @brief Variable with the number of the descriptor of the table of addresses.
/// It is only looked at if the other one is there.
pub const TABLE_VARIABLE: &str = "SPLICEFUZZ_TABLE_FD";

/// @brief Version of both layouts. It changes when a reader of the old one
/// would misunderstand the new one.
pub const VERSION: u32 = 1;

/// @brief First field of the coverage region, once the runtime uses it.
pub const MAP_MAGIC: u64 = u64::from_le_bytes(*b"splcfmap");

/// @brief First field of the table of addresses, once it is complete.
pub const TABLE_MAGIC: u64 = u64::from_le_bytes(*b"splcftab");

/// @brief Bytes before the first count. They are a whole page, and a region of
/// this size asks for a greeting.
pub const MAP_HEADER_LEN: usize = 4096;

/// @brief Bytes at the start of the header that have fields. The rest of the
/// page is not used in this version, and a reader ignores it.
pub const MAP_FIELDS_LEN: usize = 32;

/// @brief Position of the magic number of the region, 8 bytes.
pub const MAP_MAGIC_AT: usize = 0;
/// @brief Position of the version, 4 bytes.
pub const MAP_VERSION_AT: usize = 8;
/// @brief Position of the flags, 4 bytes.
pub const MAP_FLAGS_AT: usize = 12;
/// @brief Position of the number of guards loaded at the start, 4 bytes.
pub const MAP_GUARDS_AT: usize = 16;
/// @brief Position of the number of guards loaded later, 4 bytes.
pub const MAP_LATE_GUARDS_AT: usize = 20;

/// @brief Flag of the region: the runtime has numbered every module that was
/// loaded at the start.
pub const MAP_FLAG_FIXED: u32 = 1;
/// @brief Flag of the region: a module was loaded after that. Its guards count
/// in position 0.
pub const MAP_FLAG_LATE_MODULE: u32 = 1 << 1;
/// @brief Flag of the region: the region has no position for some guards. They
/// count in position 0.
pub const MAP_FLAG_NO_ROOM: u32 = 1 << 2;
/// @brief Flag of the region: there are more than [`MAX_MODULES`] instrumented
/// modules. The guards of the rest count in position 0.
pub const MAP_FLAG_MODULE_LIMIT: u32 = 1 << 3;
/// @brief Every flag of the region that this version defines.
pub const MAP_FLAGS: u32 =
    MAP_FLAG_FIXED | MAP_FLAG_LATE_MODULE | MAP_FLAG_NO_ROOM | MAP_FLAG_MODULE_LIMIT;

/// @brief Most modules that the runtime remembers, and most that the table of
/// addresses describes.
pub const MAX_MODULES: usize = 256;

/// @brief Bytes of the header of the table of addresses.
pub const TABLE_HEADER_LEN: usize = 64;
/// @brief Position of the magic number of the table, 8 bytes.
pub const TABLE_MAGIC_AT: usize = 0;
/// @brief Position of the version, 4 bytes.
pub const TABLE_VERSION_AT: usize = 8;
/// @brief Position of the flags, 4 bytes.
pub const TABLE_FLAGS_AT: usize = 12;
/// @brief Position of the number of guards, 4 bytes.
pub const TABLE_GUARDS_AT: usize = 16;
/// @brief Position of the number of modules, 4 bytes.
pub const TABLE_MODULES_AT: usize = 20;

/// @brief Flag of the table: it is too small for the guards, so it has no
/// modules.
pub const TABLE_FLAG_TOO_SMALL: u32 = 1;
/// @brief Flag of the table: more than [`MAX_MODULES`] modules are loaded, and
/// the rest are missing.
pub const TABLE_FLAG_MODULE_LIMIT: u32 = 1 << 1;
/// @brief Every flag of the table that this version defines.
pub const TABLE_FLAGS: u32 = TABLE_FLAG_TOO_SMALL | TABLE_FLAG_MODULE_LIMIT;

/// @brief Bytes of an entry of the table. There is one for each guard, in the
/// order of their numbers, right after the header.
pub const ENTRY_LEN: usize = 16;
/// @brief Position of the address of the edge in its entry, 8 bytes. It is zero
/// if the compiler gave none.
pub const ENTRY_ADDRESS_AT: usize = 0;
/// @brief Position of the flags in an entry, 4 bytes.
pub const ENTRY_FLAGS_AT: usize = 8;
/// @brief Flag of an entry: the edge is the start of a function.
pub const ENTRY_FLAG_FUNCTION: u32 = 1;

/// @brief Bytes of the description of a module. The descriptions come right
/// after the entries.
pub const MODULE_LEN: usize = 1024;
/// @brief Position of the load bias in the description of a module, 8 bytes:
/// what was added to the addresses of its file.
pub const MODULE_BIAS_AT: usize = 0;
/// @brief Position of its first address, 8 bytes.
pub const MODULE_START_AT: usize = 8;
/// @brief Position of the address after its last one, 8 bytes.
pub const MODULE_END_AT: usize = 16;
/// @brief Position of the length of its path, 4 bytes.
pub const MODULE_PATH_LEN_AT: usize = 24;
/// @brief Position of its flags, 4 bytes.
pub const MODULE_FLAGS_AT: usize = 28;
/// @brief Position of its path, without a zero at the end.
pub const MODULE_PATH_AT: usize = 32;
/// @brief Most bytes of a path.
pub const MODULE_PATH_LEN: usize = 992;
/// @brief Flag of a module: its path was longer, and the end is missing.
pub const MODULE_FLAG_PATH_CUT: u32 = 1;

/// @brief Bytes of a coverage region with a position for every guard.
///
/// @param guards How many guards the program has. With none, the region still
/// has position 0.
///
/// @return The size, or `None` if this machine cannot address it.
///
/// @example
///
/// ```
/// use splicefuzz_proto::layout::{MAP_HEADER_LEN, map_len};
///
/// assert_eq!(map_len(10), Some(MAP_HEADER_LEN + 11));
/// ```
#[must_use]
pub fn map_len(guards: u32) -> Option<usize> {
    let positions = usize::try_from(guards).ok()?.checked_add(1)?;
    MAP_HEADER_LEN.checked_add(positions)
}

/// @brief Bytes of a table of addresses for a number of guards.
///
/// @param guards How many guards the program has.
///
/// @return The size, with room for [`MAX_MODULES`] modules, or `None` if this
/// machine cannot address it.
#[must_use]
pub fn table_len(guards: u32) -> Option<usize> {
    modules_at(guards)?.checked_add(MAX_MODULES.checked_mul(MODULE_LEN)?)
}

/// @brief Position of the first module in a table of addresses.
///
/// @param guards How many guards the table is for.
///
/// @return The position, or `None` if this machine cannot address it.
pub(crate) fn modules_at(guards: u32) -> Option<usize> {
    usize::try_from(guards)
        .ok()?
        .checked_mul(ENTRY_LEN)?
        .checked_add(TABLE_HEADER_LEN)
}
