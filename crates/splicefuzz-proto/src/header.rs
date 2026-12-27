/*
 * @file header.rs
 * @brief What the runtime says at the start of the coverage region.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief What the runtime says at the start of the coverage region.

use crate::ProtoError;
use crate::layout::{
    MAP_FIELDS_LEN, MAP_FLAG_FIXED, MAP_FLAG_LATE_MODULE, MAP_FLAG_LOG, MAP_FLAG_MODULE_LIMIT,
    MAP_FLAG_NO_ROOM, MAP_FLAGS, MAP_FLAGS_AT, MAP_GUARDS_AT, MAP_LATE_GUARDS_AT, MAP_MAGIC,
    MAP_MAGIC_AT, MAP_VERSION_AT, VERSION,
};
use crate::read::{u32_at, u64_at};

/// @brief The flags of the coverage region.
///
/// @invariant It has only flags that this version defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapFlags(u32);

impl MapFlags {
    /// @brief Tells whether every module loaded at the start has its numbers.
    ///
    /// @return `false` if the program ended before that.
    #[must_use]
    pub const fn is_fixed(self) -> bool {
        self.0 & MAP_FLAG_FIXED != 0
    }

    /// @brief Tells whether an instrumented module was loaded later. Its edges
    /// count in position 0.
    ///
    /// @return Whether there was one.
    #[must_use]
    pub const fn has_late_module(self) -> bool {
        self.0 & MAP_FLAG_LATE_MODULE != 0
    }

    /// @brief Tells whether some guards have no position because the region is
    /// too small for them.
    ///
    /// @return Whether there are such guards.
    #[must_use]
    pub const fn lacks_room(self) -> bool {
        self.0 & MAP_FLAG_NO_ROOM != 0
    }

    /// @brief Tells whether some guards have no position because the program
    /// has more modules than the runtime remembers.
    ///
    /// @return Whether there are such guards.
    #[must_use]
    pub const fn exceeds_modules(self) -> bool {
        self.0 & MAP_FLAG_MODULE_LIMIT != 0
    }

    /// @brief Tells whether the program was linked with the comparison log.
    ///
    /// @return Whether it can be given a region for it.
    #[must_use]
    pub const fn has_log(self) -> bool {
        self.0 & MAP_FLAG_LOG != 0
    }
}

/// @brief The header of the coverage region, as the target left it.
///
/// It is what the target says about itself. Every field can be a lie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapHeader {
    /// @brief What the runtime met.
    pub flags: MapFlags,
    /// @brief Guards of the modules loaded at the start, also those without a
    /// position.
    pub guards: u32,
    /// @brief Guards of the modules loaded later. None has a position.
    pub late_guards: u32,
}

impl MapHeader {
    /// @brief Reads the header.
    ///
    /// @param bytes A private copy of the start of the region. Only the first
    /// [`MAP_FIELDS_LEN`] bytes are looked at.
    ///
    /// @return What it says.
    ///
    /// @retval `Err(ProtoError::Short { .. })` There are fewer bytes than that.
    ///
    /// @retval `Err(ProtoError::NoMagic)` No runtime wrote it.
    ///
    /// @retval `Err(ProtoError::Version { .. })` The runtime has another
    /// version.
    ///
    /// @retval `Err(ProtoError::UnknownFlags { .. })` A flag is not defined.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_proto::{MapHeader, ProtoError};
    ///
    /// // What is left in the region by a program that is not instrumented.
    /// assert_eq!(MapHeader::decode(&[0; 4096]), Err(ProtoError::NoMagic));
    /// ```
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let short = ProtoError::Short {
            len: bytes.len(),
            needed: MAP_FIELDS_LEN,
        };
        let fields = bytes.get(..MAP_FIELDS_LEN).ok_or(short)?;
        let number = |at| u32_at(fields, at).ok_or(short);
        if u64_at(fields, MAP_MAGIC_AT) != Some(MAP_MAGIC) {
            return Err(ProtoError::NoMagic);
        }
        let found = number(MAP_VERSION_AT)?;
        if found != VERSION {
            return Err(ProtoError::Version { found });
        }
        let flags = number(MAP_FLAGS_AT)?;
        if flags & !MAP_FLAGS != 0 {
            return Err(ProtoError::UnknownFlags { flags });
        }
        Ok(Self {
            flags: MapFlags(flags),
            guards: number(MAP_GUARDS_AT)?,
            late_guards: number(MAP_LATE_GUARDS_AT)?,
        })
    }
}

/// @brief Reads what a target answered to a greeting: how many guards it has.
///
/// @param bytes A private copy of the region, as for [`MapHeader::decode`].
///
/// @param maximum Most guards that are accepted. The caller reserves memory for
/// as many as the target says.
///
/// @return The number of guards, between 1 and `maximum`.
///
/// @retval `Err(ProtoError::NotFixed)` The program ended in the middle of its
/// start.
///
/// @retval `Err(ProtoError::NoGuards)` It has none.
///
/// @retval `Err(ProtoError::TooManyGuards { .. })` It has more than `maximum`.
///
/// @retval `Err(_)` The header is refused, as in [`MapHeader::decode`].
pub fn decode_greeting(bytes: &[u8], maximum: u32) -> Result<u32, ProtoError> {
    let header = MapHeader::decode(bytes)?;
    if !header.flags.is_fixed() {
        return Err(ProtoError::NotFixed);
    }
    match header.guards {
        0 => Err(ProtoError::NoGuards),
        guards if guards > maximum => Err(ProtoError::TooManyGuards { guards, maximum }),
        guards => Ok(guards),
    }
}
