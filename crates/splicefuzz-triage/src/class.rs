/*
 * @file class.rs
 * @brief How bad a kind of error usually is, and its CWE.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief How bad a kind of error usually is, and its CWE.

use core::fmt;

use crate::signature::is_recursive;
use crate::{Access, AccessKind, Cause, ErrorKind, Hints, UbsanKind, UbsanReport};

/// @brief What every document that shows a [`Class`] has to say about it.
pub const CLASS_NOTE: &str = "The class is a heuristic to decide what to read first. It comes \
from the kind of error alone. It does not say that a bug can be exploited, nor that it cannot.";

/// @brief The end of the first page, where no program has memory.
const FIRST_PAGE_END: u64 = 0x1000;

/// @brief How bad an error of its kind usually is. A greater class is a worse one.
///
/// @warning It is a heuristic, to decide what to read first. It comes from what the
/// target wrote about the error, and not from what an attacker controls. A `Stop` can be
/// a vulnerability in a server, and a `Corruption` can be out of the reach of any input.
/// There is no `Display`, so that nobody shows one without knowing it: show
/// [`CLASS_NOTE`] with [`Class::name`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// @brief The program did not end in its time.
    Hang,
    /// @brief The program ended at once, and nothing else is likely: a null pointer, a
    /// division by zero, an exhausted stack, an assertion.
    Stop,
    /// @brief The language gives no meaning to what the program did. What it does
    /// depends on the compiler.
    Undefined,
    /// @brief The report does not say enough.
    Unknown,
    /// @brief The program read memory that it should not. It can reveal data.
    InvalidRead,
    /// @brief The program wrote memory that it should not, used a freed block, or
    /// jumped to a bad address.
    Corruption,
}

impl Class {
    /// @brief All of them, the worst first.
    pub const ALL: [Self; 6] = [
        Self::Corruption,
        Self::InvalidRead,
        Self::Unknown,
        Self::Undefined,
        Self::Stop,
        Self::Hang,
    ];

    /// @brief Gives the name of the class.
    ///
    /// @return A word in lower case, with hyphens.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Corruption => "memory-corruption",
            Self::InvalidRead => "invalid-read",
            Self::Unknown => "unknown",
            Self::Undefined => "undefined-behavior",
            Self::Stop => "stop",
            Self::Hang => "hang",
        }
    }
}

/// @brief A weakness of the Common Weakness Enumeration. `Display` writes `CWE-416`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cwe(u16);

impl Cwe {
    /// @brief Gives the number.
    ///
    /// @return The number.
    #[must_use]
    pub const fn number(self) -> u16 {
        self.0
    }
}

impl fmt::Display for Cwe {
    /// @brief Writes the identifier.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CWE-{}", self.0)
    }
}

/// @brief What the kind of an error suggests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assessment {
    /// @brief How bad such an error usually is.
    pub class: Class,
    /// @brief The weaknesses, the most precise first. It is empty if none is right:
    /// that is better than a wrong one.
    pub cwes: &'static [Cwe],
}

/// @brief Joins the parts of an assessment.
///
/// @param class The class.
///
/// @param cwes The weaknesses.
///
/// @return The assessment.
const fn is(class: Class, cwes: &'static [Cwe]) -> Assessment {
    Assessment { class, cwes }
}

/// @brief Says how bad an error of this kind usually is.
///
/// What is done with each part of a report:
///
/// * **The kind** decides, with **the direction of the access**: a write is worse than a
///   read.
/// * **The address and the hints** are used for a signal. In the first page it was a
///   null pointer. One that was not canonical was a wild pointer, and the runtime does
///   not know the direction. One that is the program counter was a jump.
/// * **The size of the access** is not used. One byte out of bounds is enough for an
///   attacker, and the size is often the one of the instruction and not of the error.
/// * **The stack** is only used to tell a recursion from a large local variable.
///
/// @param cause What ended the run.
///
/// @return The class and the weaknesses.
///
/// @example
///
/// ```
/// use splicefuzz_core::{Signal, Verdict};
/// use splicefuzz_triage::{Class, Limits, assess, diagnose};
///
/// let text = b"/src/a.c:2:34: runtime error: division by zero\n";
/// let verdict = Verdict::Crashed { signal: Signal::new(6).unwrap() };
/// let diagnosis = diagnose(verdict, text, &Limits::default());
/// let assessment = assess(diagnosis.cause().unwrap());
/// assert_eq!(assessment.class, Class::Stop);
/// assert_eq!(assessment.cwes[0].to_string(), "CWE-369");
/// ```
#[must_use]
pub fn assess(cause: Cause<'_>) -> Assessment {
    let recursive = || cause.error_stack().is_some_and(is_recursive);
    match cause {
        Cause::Asan(report) => of_memory(
            &report.kind,
            &Pointer {
                access: report.access,
                address: report.address,
                pc: report.pc,
                hints: report.hints,
            },
            recursive,
        ),
        Cause::Ubsan(report) => of_undefined(report, recursive),
        // SIGILL, SIGTRAP and SIGABRT are how a program stops itself. SIGFPE is a
        // division on x86-64. The others can be anything.
        Cause::Signal(signal) => match signal.number() {
            4..=6 => is(Class::Stop, &[]),
            8 => is(Class::Stop, &[Cwe(369)]),
            _ => is(Class::Unknown, &[]),
        },
        Cause::Timeout => is(Class::Hang, &[]),
    }
}

/// @brief What a report says about the pointer that failed.
struct Pointer {
    /// @brief The access.
    access: Option<Access>,
    /// @brief The address.
    address: Option<u64>,
    /// @brief The program counter.
    pc: Option<u64>,
    /// @brief The remarks of the runtime.
    hints: Hints,
}

impl Pointer {
    /// @brief Chooses by the direction of the access.
    ///
    /// @param read The weaknesses of a read.
    ///
    /// @param write The weaknesses of a write.
    ///
    /// @return The assessment. If the direction is not known, nothing is.
    fn direction(&self, read: &'static [Cwe], write: &'static [Cwe]) -> Assessment {
        match self.access.map(|access| access.kind) {
            Some(AccessKind::Read) => is(Class::InvalidRead, read),
            Some(AccessKind::Write) => is(Class::Corruption, write),
            None => is(Class::Unknown, &[]),
        }
    }

    /// @brief Assesses an access to memory that the program does not have.
    ///
    /// Only a null pointer has a weakness. For any other address the report does not
    /// say where the pointer came from.
    ///
    /// @return The assessment.
    fn wild(&self) -> Assessment {
        let null = |address: Option<u64>| address.is_some_and(|it| it < FIRST_PAGE_END);
        if self.hints.address_in_zero_page
            || self.hints.pc_in_zero_page
            || null(self.address)
            || null(self.pc)
        {
            is(Class::Stop, &[Cwe(476)])
        } else if self.hints.high_address || (self.pc.is_some() && self.pc == self.address) {
            is(Class::Corruption, &[])
        } else {
            self.direction(&[], &[])
        }
    }
}

/// @brief Assesses an error that AddressSanitizer names, or a signal that either of
/// the sanitizers caught.
///
/// @param kind The kind.
///
/// @param pointer What the report says about the pointer.
///
/// @param recursive Tells whether a function of the stack repeats.
///
/// @return The assessment.
fn of_memory(kind: &ErrorKind, pointer: &Pointer, recursive: impl Fn() -> bool) -> Assessment {
    use ErrorKind as Kind;
    match kind {
        Kind::HeapBufferOverflow => pointer.direction(&[Cwe(125)], &[Cwe(122), Cwe(787)]),
        Kind::StackBufferOverflow | Kind::DynamicStackBufferOverflow => {
            pointer.direction(&[Cwe(125)], &[Cwe(121), Cwe(787)])
        }
        Kind::StackBufferUnderflow => {
            pointer.direction(&[Cwe(127), Cwe(125)], &[Cwe(124), Cwe(787)])
        }
        Kind::GlobalBufferOverflow | Kind::ContainerOverflow | Kind::IntraObjectOverflow => {
            pointer.direction(&[Cwe(125)], &[Cwe(787)])
        }
        Kind::UseAfterPoison => pointer.direction(&[], &[]),
        // The block can have been given to somebody else, so a read is not better.
        Kind::HeapUseAfterFree => is(Class::Corruption, &[Cwe(416)]),
        Kind::StackUseAfterReturn => is(Class::Corruption, &[Cwe(562)]),
        Kind::StackUseAfterScope => is(Class::Corruption, &[Cwe(825)]),
        Kind::DoubleFree => is(Class::Corruption, &[Cwe(415)]),
        Kind::BadFree => is(Class::Corruption, &[Cwe(590)]),
        // Without the sanitizer, it is a copy of nearly all the memory.
        Kind::NegativeSizeParam => is(Class::Corruption, &[Cwe(195)]),
        Kind::AllocDeallocMismatch => is(Class::Undefined, &[Cwe(762)]),
        Kind::MemcpyParamOverlap => is(Class::Undefined, &[Cwe(475)]),
        Kind::NewDeleteTypeMismatch
        | Kind::InvalidPointerPair
        | Kind::InitializationOrderFiasco
        | Kind::OdrViolation => is(Class::Undefined, &[]),
        Kind::AllocationSizeTooBig => is(Class::Stop, &[Cwe(789)]),
        Kind::CallocOverflow => is(Class::Stop, &[Cwe(190)]),
        Kind::OutOfMemory => is(Class::Stop, &[Cwe(770)]),
        Kind::StackOverflow if recursive() => is(Class::Stop, &[Cwe(674)]),
        Kind::StackOverflow | Kind::Ill | Kind::Abrt | Kind::Trap => is(Class::Stop, &[]),
        Kind::Fpe => is(Class::Stop, &[Cwe(369)]),
        Kind::Segv | Kind::UnknownCrash => pointer.wild(),
        // The report of `strcpy` and the others has the name of the function in it.
        Kind::Other(name) if name.as_bytes().ends_with(b"-param-overlap") => {
            is(Class::Undefined, &[Cwe(475)])
        }
        Kind::Bus | Kind::Other(_) => is(Class::Unknown, &[]),
    }
}

/// @brief Assesses an error of UndefinedBehaviorSanitizer.
///
/// @param report The report.
///
/// @param recursive Tells whether a function of the stack repeats.
///
/// @return The assessment.
fn of_undefined(report: &UbsanReport, recursive: impl Fn() -> bool) -> Assessment {
    use UbsanKind as Kind;
    let pointer = Pointer {
        access: report.access,
        address: report.address,
        pc: report.pc,
        hints: report.hints,
    };
    match &report.kind {
        Kind::Signal(kind) => of_memory(kind, &pointer, recursive),
        Kind::NullPointerUse => is(Class::Stop, &[Cwe(476)]),
        Kind::DivisionByZero => is(Class::Stop, &[Cwe(369)]),
        Kind::SignedIntegerOverflow | Kind::UnsignedIntegerOverflow => {
            is(Class::Undefined, &[Cwe(190)])
        }
        Kind::InvalidShiftExponent | Kind::InvalidShiftBase => is(Class::Undefined, &[Cwe(1335)]),
        Kind::FloatCastOverflow | Kind::ImplicitConversion => is(Class::Undefined, &[Cwe(681)]),
        Kind::PointerOverflow => is(Class::Undefined, &[Cwe(823)]),
        Kind::InsufficientObjectSize => pointer.direction(&[Cwe(125)], &[Cwe(787)]),
        // The report does not say whether it was a read, so the worse one is taken.
        Kind::OutOfBoundsIndex => is(Class::Corruption, &[Cwe(129)]),
        Kind::LocalOutOfBounds | Kind::ControlFlowIntegrity => is(Class::Corruption, &[]),
        Kind::DynamicTypeMismatch | Kind::InvalidObjcCast => is(Class::Corruption, &[Cwe(843)]),
        Kind::MisalignedPointerUse
        | Kind::NullPointerOffset
        | Kind::InvalidBoolLoad
        | Kind::InvalidEnumLoad
        | Kind::UnreachableCall
        | Kind::MissingReturn
        | Kind::NonPositiveVlaIndex
        | Kind::InvalidBuiltinUse
        | Kind::AlignmentAssumption
        | Kind::InvalidNullReturn
        | Kind::InvalidNullArgument
        | Kind::FunctionTypeMismatch
        | Kind::Unknown => is(Class::Undefined, &[]),
    }
}
