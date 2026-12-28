/*
 * @file kind.rs
 * @brief The kinds of error that UndefinedBehaviorSanitizer reports.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The kinds of error that UndefinedBehaviorSanitizer reports.
//!
//! A report does not name its check. It has a sentence, and the kind is read from
//! the words of it that do not depend on the program.

use core::fmt;

use crate::scan::contains;
use crate::{AccessKind, ErrorKind};

/// @brief Kind of error of a report of UndefinedBehaviorSanitizer.
///
/// `Display` writes the name that clang gives to the kind, such as
/// `signed-integer-overflow`. The sanitizer writes it itself with
/// `report_error_type=1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UbsanKind {
    /// @brief A sum, a product, a negation or a division of signed numbers whose
    /// result does not fit.
    SignedIntegerOverflow,
    /// @brief The same with unsigned numbers. It is not undefined, and is only
    /// reported if somebody asks for that check.
    UnsignedIntegerOverflow,
    /// @brief Division or remainder by zero, of integers or of floating point
    /// numbers. The report does not tell them apart.
    DivisionByZero,
    /// @brief Shift by a negative number of places, or by too many.
    InvalidShiftExponent,
    /// @brief Left shift of a negative number, or of one that does not fit after it.
    InvalidShiftBase,
    /// @brief Use of a null pointer: a load, a store, a member or a reference.
    NullPointerUse,
    /// @brief Use of a pointer that is not aligned as its type needs.
    MisalignedPointerUse,
    /// @brief Use of a pointer to an object that is too small for the type.
    InsufficientObjectSize,
    /// @brief Use of a pointer to a C++ object of another dynamic type.
    DynamicTypeMismatch,
    /// @brief Index outside an array whose size the compiler knows.
    OutOfBoundsIndex,
    /// @brief Access outside a local object, from the check `local-bounds`.
    LocalOutOfBounds,
    /// @brief Arithmetic that takes a pointer around the end of the address space.
    PointerOverflow,
    /// @brief An offset that is added to a null pointer, or gives one.
    NullPointerOffset,
    /// @brief Load of a `bool` that is neither true nor false.
    InvalidBoolLoad,
    /// @brief Load of an enumeration with a value that it cannot have.
    InvalidEnumLoad,
    /// @brief A floating point number that does not fit in the type it is converted
    /// to.
    FloatCastOverflow,
    /// @brief An implicit conversion that changed the value. It is only reported if
    /// somebody asks for that check.
    ImplicitConversion,
    /// @brief A place that the program said it never reaches.
    UnreachableCall,
    /// @brief The end of a function that had to return a value.
    MissingReturn,
    /// @brief A variable-length array of zero elements or fewer.
    NonPositiveVlaIndex,
    /// @brief A builtin with an argument that it does not take, such as zero for
    /// `__builtin_clz`.
    InvalidBuiltinUse,
    /// @brief A pointer that is not aligned as the program had promised.
    AlignmentAssumption,
    /// @brief A null pointer returned by a function that promises not to.
    InvalidNullReturn,
    /// @brief A null pointer given to a function that does not take it.
    InvalidNullArgument,
    /// @brief A call through a pointer to a function of another type.
    FunctionTypeMismatch,
    /// @brief A check of the control flow integrity of clang.
    ControlFlowIntegrity,
    /// @brief An object of Objective-C of another class.
    InvalidObjcCast,
    /// @brief A signal that the runtime caught. The report has the form of the ones of
    /// AddressSanitizer.
    Signal(ErrorKind),
    /// @brief A kind that this version does not know. Its words are in
    /// [`UbsanReport::message`](crate::UbsanReport::message), and not here, because
    /// they can have numbers that change from one run to the next.
    Unknown,
}

/// @brief What the first words of a sentence about a pointer can be, and the direction
/// of the access, if they say it.
const SUBJECTS: [(&[u8], Option<AccessKind>); 11] = [
    (b"load of ", Some(AccessKind::Read)),
    (b"store to ", Some(AccessKind::Write)),
    (b"reference binding to ", None),
    (b"member access within ", None),
    (b"member call on ", None),
    (b"constructor call on ", None),
    (b"downcast of ", None),
    (b"upcast of ", None),
    (b"cast to virtual base of ", None),
    (b"_Nonnull binding to ", None),
    (b"dynamic operation on ", None),
];

/// @brief How the sentences of the other kinds start, and something that they have to
/// have besides, which can be empty.
const SENTENCES: [(&[u8], &[u8], UbsanKind); 28] = {
    use UbsanKind as Kind;
    [
        (
            b"signed integer overflow: ",
            b"",
            Kind::SignedIntegerOverflow,
        ),
        (
            b"unsigned integer overflow: ",
            b"",
            Kind::UnsignedIntegerOverflow,
        ),
        // The runtime only gives the advice for signed numbers.
        (
            b"negation of ",
            b"; cast to an unsigned type",
            Kind::SignedIntegerOverflow,
        ),
        (
            b"negation of ",
            b" cannot be represented",
            Kind::UnsignedIntegerOverflow,
        ),
        (
            b"division of ",
            b" by -1 cannot be represented",
            Kind::SignedIntegerOverflow,
        ),
        (b"division by zero", b"", Kind::DivisionByZero),
        (b"shift exponent ", b"", Kind::InvalidShiftExponent),
        (b"left shift of ", b"", Kind::InvalidShiftBase),
        (
            b"index ",
            b" out of bounds for type ",
            Kind::OutOfBoundsIndex,
        ),
        (b"access out of bounds", b"", Kind::LocalOutOfBounds),
        (b"applying ", b" null pointer", Kind::NullPointerOffset),
        (
            b"addition of unsigned offset to ",
            b"",
            Kind::PointerOverflow,
        ),
        (
            b"subtraction of unsigned offset from ",
            b"",
            Kind::PointerOverflow,
        ),
        (
            b"pointer index expression with base ",
            b"",
            Kind::PointerOverflow,
        ),
        (
            b"load of value ",
            b" for type 'bool'",
            Kind::InvalidBoolLoad,
        ),
        (
            b"load of value ",
            b" for type '_Bool'",
            Kind::InvalidBoolLoad,
        ),
        (
            b"load of value ",
            b" not a valid value for type ",
            Kind::InvalidEnumLoad,
        ),
        (
            b"implicit conversion from type ",
            b"",
            Kind::ImplicitConversion,
        ),
        (
            b"execution reached an unreachable program point",
            b"",
            Kind::UnreachableCall,
        ),
        (
            b"execution reached the end of a value-returning function",
            b"",
            Kind::MissingReturn,
        ),
        (
            b"variable length array bound evaluates to non-positive value",
            b"",
            Kind::NonPositiveVlaIndex,
        ),
        (
            b"passing zero to ",
            b"not a valid argument",
            Kind::InvalidBuiltinUse,
        ),
        (
            b"assumption is violated during execution",
            b"",
            Kind::InvalidBuiltinUse,
        ),
        (
            b"assumption of ",
            b" byte alignment ",
            Kind::AlignmentAssumption,
        ),
        (
            b"null pointer returned from function declared to never return null",
            b"",
            Kind::InvalidNullReturn,
        ),
        (
            b"null pointer passed as argument ",
            b"",
            Kind::InvalidNullArgument,
        ),
        (
            b"call to function ",
            b" through pointer to incorrect function type ",
            Kind::FunctionTypeMismatch,
        ),
        (
            b"control flow integrity check for type ",
            b" failed during ",
            Kind::ControlFlowIntegrity,
        ),
    ]
};

impl UbsanKind {
    /// @brief Recognizes the sentence of a report.
    ///
    /// @param message The sentence.
    ///
    /// @return The kind, and the direction of the access if the sentence says it.
    /// [`UbsanKind::Unknown`] if no kind has such a sentence.
    pub(super) fn from_message(message: &[u8]) -> (Self, Option<AccessKind>) {
        for (start, inside, kind) in &SENTENCES {
            if let Some(rest) = message.strip_prefix(*start)
                && (inside.is_empty() || contains(rest, inside))
            {
                return (kind.clone(), None);
            }
        }
        for (subject, access) in SUBJECTS {
            if let Some(rest) = message.strip_prefix(subject)
                && let Some(kind) = Self::of_pointer(rest)
            {
                return (kind, access);
            }
        }
        // The number comes first, so only the rest can be recognized.
        if contains(
            message,
            b" is outside the range of representable values of type ",
        ) {
            (Self::FloatCastOverflow, None)
        } else if message.starts_with(b"invalid ObjC cast, ") {
            (Self::InvalidObjcCast, None)
        } else {
            (Self::Unknown, None)
        }
    }

    /// @brief Recognizes what is wrong with a pointer.
    ///
    /// @param text The sentence without its first words.
    ///
    /// @return The kind, or `None` if it is another sentence.
    fn of_pointer(text: &[u8]) -> Option<Self> {
        if text.starts_with(b"null pointer of type ") {
            Some(Self::NullPointerUse)
        } else if text.starts_with(b"misaligned address ") {
            Some(Self::MisalignedPointerUse)
        } else if !text.starts_with(b"address ") {
            None
        } else if contains(text, b" with insufficient space for an object of type ") {
            Some(Self::InsufficientObjectSize)
        } else if contains(text, b" which does not point to an object of type ") {
            Some(Self::DynamicTypeMismatch)
        } else {
            None
        }
    }

    /// @brief Gives the name of the kind.
    ///
    /// @return The name, or `None` for a signal that has only the words of the
    /// target.
    #[must_use]
    pub const fn name(&self) -> Option<&'static str> {
        Some(match self {
            Self::SignedIntegerOverflow => "signed-integer-overflow",
            Self::UnsignedIntegerOverflow => "unsigned-integer-overflow",
            Self::DivisionByZero => "divide-by-zero",
            Self::InvalidShiftExponent => "invalid-shift-exponent",
            Self::InvalidShiftBase => "invalid-shift-base",
            Self::NullPointerUse => "null-pointer-use",
            Self::MisalignedPointerUse => "misaligned-pointer-use",
            Self::InsufficientObjectSize => "insufficient-object-size",
            Self::DynamicTypeMismatch => "dynamic-type-mismatch",
            Self::OutOfBoundsIndex => "out-of-bounds-index",
            Self::LocalOutOfBounds => "local-out-of-bounds",
            Self::PointerOverflow => "pointer-overflow",
            Self::NullPointerOffset => "nullptr-with-offset",
            Self::InvalidBoolLoad => "invalid-bool-load",
            Self::InvalidEnumLoad => "invalid-enum-load",
            Self::FloatCastOverflow => "float-cast-overflow",
            Self::ImplicitConversion => "implicit-conversion",
            Self::UnreachableCall => "unreachable-call",
            Self::MissingReturn => "missing-return",
            Self::NonPositiveVlaIndex => "non-positive-vla-index",
            Self::InvalidBuiltinUse => "invalid-builtin-use",
            Self::AlignmentAssumption => "alignment-assumption",
            Self::InvalidNullReturn => "invalid-null-return",
            Self::InvalidNullArgument => "invalid-null-argument",
            Self::FunctionTypeMismatch => "function-type-mismatch",
            Self::ControlFlowIntegrity => "control-flow-integrity",
            Self::InvalidObjcCast => "invalid-objc-cast",
            Self::Signal(kind) => return kind.name(),
            Self::Unknown => "undefined-behavior",
        })
    }
}

impl fmt::Display for UbsanKind {
    /// @brief Writes the name of the kind. The one of an unknown signal is escaped.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self, self.name()) {
            (Self::Signal(kind), _) => write!(f, "{kind}"),
            (_, name) => f.write_str(name.unwrap_or_default()),
        }
    }
}
