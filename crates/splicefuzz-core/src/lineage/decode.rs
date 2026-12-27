/*
 * @file decode.rs
 * @brief Reads the record of a lineage, which can be hostile.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Reads the record of a lineage, which can be hostile.

use alloc::vec::Vec;
use core::num::{NonZeroI8, NonZeroU8, NonZeroU32};

use super::encode::layout_name;
use super::{DecodeError, EntryId, Field, Limits, LineError, Lineage, MAGIC, VERSION};
use crate::mutation::{Bit, CarriedBytes, IntegerLayout, IntegerValue, MutationOp};

/// @brief Reads the record of a lineage.
///
/// @param record The text. It is not trusted.
///
/// @param limits How much of it is read and kept.
///
/// @return The lineage.
///
/// @retval `Err(DecodeError::RecordTooLong)` The record exceeds its limit.
///
/// @retval `Err(DecodeError::Line)` A line is not what the grammar has in its
/// place, or exceeds a limit. It is the first such line.
///
/// @post [`encode`](super::encode) turns the result into the same text.
pub fn decode(record: &[u8], limits: &Limits) -> Result<Lineage, DecodeError> {
    if record.len() > limits.max_record_len {
        return Err(DecodeError::RecordTooLong {
            len: record.len(),
            maximum: limits.max_record_len,
        });
    }
    let mut lines = Lines {
        rest: record,
        number: 0,
        max_len: limits.max_line_len,
    };
    read(&mut lines, limits.max_operations).map_err(|error| DecodeError::Line {
        line: lines.number,
        error,
    })
}

/// @brief Reads the lines of a record.
///
/// @param lines The lines. After an error, the last one that was taken is the
/// one that has it.
///
/// @param max_operations How many operations are kept.
///
/// @return The lineage.
///
/// @retval `Err(_)` What is wrong with the line.
fn read(lines: &mut Lines, max_operations: usize) -> Result<Lineage, LineError> {
    let version = lines
        .next()?
        .ok_or(LineError::Missing)?
        .strip_prefix(MAGIC.as_bytes())
        .ok_or(LineError::NotARecord)?;
    if version != VERSION.as_bytes() {
        return Err(LineError::UnknownVersion);
    }

    let mut fields = Fields::new(lines.next()?.ok_or(LineError::Missing)?)?;
    let parent = match fields.word() {
        b"seed" => None,
        b"parent" => Some(EntryId::new(fields.number(Field::Parent)?)),
        _ => return Err(LineError::UnknownOrigin),
    };
    fields.end()?;
    let Some(parent) = parent else {
        return match lines.next()? {
            None => Ok(Lineage::Seed),
            Some(_) => Err(LineError::AfterSeed),
        };
    };

    let mut ops = Vec::new();
    while let Some(line) = lines.next()? {
        if ops.len() >= max_operations {
            return Err(LineError::TooManyOperations {
                maximum: max_operations,
            });
        }
        let mut fields = Fields::new(line)?;
        ops.push(operation(&mut fields)?);
        fields.end()?;
    }
    Ok(Lineage::Derived { parent, ops })
}

/// @brief Reads an operation.
///
/// @param fields The fields of its line. The caller checks that none is left.
///
/// @return The operation.
///
/// @retval `Err(_)` What is wrong with the line.
fn operation(fields: &mut Fields) -> Result<MutationOp, LineError> {
    // The fields of an expression are read in the order in which it names them,
    // which is the order of the line.
    Ok(match fields.word() {
        b"flip-bit" => MutationOp::FlipBit {
            offset: fields.number(Field::Offset)?,
            bit: fields.bit()?,
        },
        b"xor-byte" => MutationOp::XorByte {
            offset: fields.number(Field::Offset)?,
            mask: NonZeroU8::new(fields.byte(Field::Mask)?)
                .ok_or(LineError::OutOfRange { field: Field::Mask })?,
        },
        b"set-byte" => MutationOp::SetByte {
            offset: fields.number(Field::Offset)?,
            value: fields.byte(Field::Value)?,
        },
        b"add" => MutationOp::AddInteger {
            layout: fields.layout()?,
            offset: fields.number(Field::Offset)?,
            delta: fields.delta()?,
        },
        b"set" => {
            let layout = fields.layout()?;
            MutationOp::SetInteger {
                offset: fields.number(Field::Offset)?,
                value: fields.integer(layout)?,
            }
        }
        b"delete" => MutationOp::Delete {
            offset: fields.number(Field::Offset)?,
            len: fields.length()?,
        },
        b"insert-copy" => MutationOp::InsertCopy {
            offset: fields.number(Field::Offset)?,
            source: fields.number(Field::Source)?,
            len: fields.length()?,
        },
        b"insert-run" => MutationOp::InsertRun {
            offset: fields.number(Field::Offset)?,
            len: fields.length()?,
            value: fields.byte(Field::Value)?,
        },
        b"overwrite-copy" => MutationOp::OverwriteCopy {
            offset: fields.number(Field::Offset)?,
            source: fields.number(Field::Source)?,
            len: fields.length()?,
        },
        b"overwrite-run" => MutationOp::OverwriteRun {
            offset: fields.number(Field::Offset)?,
            len: fields.length()?,
            value: fields.byte(Field::Value)?,
        },
        b"insert-bytes" => MutationOp::InsertBytes {
            offset: fields.number(Field::Offset)?,
            bytes: fields.carried()?,
        },
        b"overwrite-bytes" => MutationOp::OverwriteBytes {
            offset: fields.number(Field::Offset)?,
            bytes: fields.carried()?,
        },
        _ => return Err(LineError::UnknownOperation),
    })
}

/// @brief The lines of a record.
struct Lines<'a> {
    /// @brief What has not been taken.
    rest: &'a [u8],
    /// @brief Number of the last line that was asked for, counted from 1.
    number: usize,
    /// @brief Longest line that is accepted.
    max_len: usize,
}

impl<'a> Lines<'a> {
    /// @brief Takes the next line.
    ///
    /// @return The line without its end, or `None` at the end of the record.
    ///
    /// @retval `Err(LineError::TooLong)` It exceeds the limit.
    ///
    /// @retval `Err(LineError::Unterminated)` It has no line feed.
    ///
    /// @retval `Err(LineError::InvalidByte)` It has a byte that no line has.
    fn next(&mut self) -> Result<Option<&'a [u8]>, LineError> {
        self.number = self.number.saturating_add(1);
        if self.rest.is_empty() {
            return Ok(None);
        }
        let mut parts = self.rest.splitn(2, |byte| *byte == b'\n');
        let line = parts.next().unwrap_or_default();
        if line.len() > self.max_len {
            return Err(LineError::TooLong {
                maximum: self.max_len,
            });
        }
        self.rest = parts.next().ok_or(LineError::Unterminated)?;
        match line.iter().find(|byte| !matches!(byte, b' '..=b'~')) {
            Some(&byte) => Err(LineError::InvalidByte { byte }),
            None => Ok(Some(line)),
        }
    }
}

/// @brief The fields of a line.
///
/// @invariant None of them is empty.
struct Fields<'a> {
    /// @brief What has not been taken, or `None` after the last one.
    rest: Option<&'a [u8]>,
}

impl<'a> Fields<'a> {
    /// @brief Splits a line at its spaces.
    ///
    /// @param line The line.
    ///
    /// @return The fields. There is at least one.
    ///
    /// @retval `Err(LineError::Spacing)` One of them is empty.
    fn new(line: &'a [u8]) -> Result<Self, LineError> {
        if line.split(|byte| *byte == b' ').any(<[u8]>::is_empty) {
            Err(LineError::Spacing)
        } else {
            Ok(Self { rest: Some(line) })
        }
    }

    /// @brief Takes the next field.
    ///
    /// @return The field, or `None` if none is left.
    fn next(&mut self) -> Option<&'a [u8]> {
        let mut parts = self.rest?.splitn(2, |byte| *byte == b' ');
        let field = parts.next();
        self.rest = parts.next();
        field
    }

    /// @brief Takes the word that the line starts with.
    ///
    /// @return The word.
    fn word(&mut self) -> &'a [u8] {
        self.next().unwrap_or_default()
    }

    /// @brief Takes a field that has to be there.
    ///
    /// @param field Which one, for the error.
    ///
    /// @return The field.
    ///
    /// @retval `Err(LineError::MissingField)` None is left.
    fn required(&mut self, field: Field) -> Result<&'a [u8], LineError> {
        self.next().ok_or(LineError::MissingField { field })
    }

    /// @brief Checks that every field was taken.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(LineError::ExtraField)` One is left.
    fn end(&self) -> Result<(), LineError> {
        match self.rest {
            None => Ok(()),
            Some(_) => Err(LineError::ExtraField),
        }
    }

    /// @brief Takes a number.
    ///
    /// @param field Which one, for the error.
    ///
    /// @return The number.
    ///
    /// @retval `Err(_)` It is missing, malformed or too large.
    fn number(&mut self, field: Field) -> Result<u32, LineError> {
        decimal(self.required(field)?, field)
    }

    /// @brief Takes the length of a range.
    ///
    /// @return The length.
    ///
    /// @retval `Err(_)` It is missing, malformed, too large or 0.
    fn length(&mut self) -> Result<NonZeroU32, LineError> {
        let field = Field::Length;
        NonZeroU32::new(self.number(field)?).ok_or(LineError::OutOfRange { field })
    }

    /// @brief Takes the position of a bit.
    ///
    /// @return The bit.
    ///
    /// @retval `Err(_)` It is missing, malformed or larger than 7.
    fn bit(&mut self) -> Result<Bit, LineError> {
        let field = Field::Bit;
        u8::try_from(self.number(field)?)
            .ok()
            .and_then(Bit::new)
            .ok_or(LineError::OutOfRange { field })
    }

    /// @brief Takes a byte in hexadecimal.
    ///
    /// @param field Which one, for the error.
    ///
    /// @return The byte.
    ///
    /// @retval `Err(_)` It is missing or malformed.
    fn byte(&mut self, field: Field) -> Result<u8, LineError> {
        pair(self.required(field)?).ok_or(LineError::Malformed { field })
    }

    /// @brief Takes the bytes that an operation carries.
    ///
    /// @return The bytes. What is allocated is half of what the line has.
    ///
    /// @retval `Err(_)` They are missing or malformed.
    fn carried(&mut self) -> Result<CarriedBytes, LineError> {
        let field = Field::Bytes;
        let digits = self.required(field)?;
        let bytes: Option<Vec<u8>> = digits.chunks(2).map(pair).collect();
        bytes
            .and_then(CarriedBytes::new)
            .ok_or(LineError::Malformed { field })
    }

    /// @brief Takes the layout of an integer.
    ///
    /// @return The layout.
    ///
    /// @retval `Err(_)` It is missing or unknown.
    fn layout(&mut self) -> Result<IntegerLayout, LineError> {
        let field = Field::Layout;
        let name = self.required(field)?;
        IntegerLayout::ALL
            .into_iter()
            .find(|layout| layout_name(*layout).as_bytes() == name)
            .ok_or(LineError::Malformed { field })
    }

    /// @brief Takes what is added to an integer.
    ///
    /// @return The delta.
    ///
    /// @retval `Err(_)` It is missing, malformed, 0 or outside a signed byte.
    fn delta(&mut self) -> Result<NonZeroI8, LineError> {
        let field = Field::Delta;
        let (negative, digits) = match self.required(field)? {
            [b'+', digits @ ..] => (false, digits),
            [b'-', digits @ ..] => (true, digits),
            _ => return Err(LineError::Malformed { field }),
        };
        let magnitude = i64::from(decimal(digits, field)?);
        let delta = if negative {
            magnitude.wrapping_neg()
        } else {
            magnitude
        };
        i8::try_from(delta)
            .ok()
            .and_then(NonZeroI8::new)
            .ok_or(LineError::OutOfRange { field })
    }

    /// @brief Takes the integer that is written.
    ///
    /// @param layout Its layout.
    ///
    /// @return The integer.
    ///
    /// @retval `Err(_)` It is missing, malformed or does not fit, or the layout
    /// is one that is not written.
    fn integer(&mut self, layout: IntegerLayout) -> Result<IntegerValue, LineError> {
        let field = Field::Value;
        let value = self.number(field)?;
        let narrow = || u16::try_from(value).map_err(|_| LineError::OutOfRange { field });
        Ok(match layout {
            IntegerLayout::U8 => {
                IntegerValue::U8(u8::try_from(value).map_err(|_| LineError::OutOfRange { field })?)
            }
            IntegerLayout::U16Le => IntegerValue::U16Le(narrow()?),
            IntegerLayout::U16Be => IntegerValue::U16Be(narrow()?),
            IntegerLayout::U32Le => IntegerValue::U32Le(value),
            IntegerLayout::U32Be => IntegerValue::U32Be(value),
            IntegerLayout::U64Le | IntegerLayout::U64Be => {
                return Err(LineError::OutOfRange {
                    field: Field::Layout,
                });
            }
        })
    }
}

/// @brief Reads a decimal number of 32 bits.
///
/// @param text The digits.
///
/// @param field Where it is, for the error.
///
/// @return The number.
///
/// @retval `Err(LineError::Malformed)` There is something other than digits, or
/// a zero in front.
///
/// @retval `Err(LineError::OutOfRange)` It does not fit.
fn decimal(text: &[u8], field: Field) -> Result<u32, LineError> {
    let canonical = match text {
        [b'0'] => true,
        [b'1'..=b'9', rest @ ..] => rest.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    if !canonical {
        return Err(LineError::Malformed { field });
    }
    text.iter()
        .try_fold(0_u32, |number, digit| {
            number
                .checked_mul(10)?
                .checked_add(digit.wrapping_sub(b'0').into())
        })
        .ok_or(LineError::OutOfRange { field })
}

/// @brief Reads a byte in hexadecimal.
///
/// @param digits The digits.
///
/// @return The byte, or `None` if they are not two or one of them is not a
/// digit.
fn pair(digits: &[u8]) -> Option<u8> {
    let [high, low] = digits else { return None };
    Some((hexadecimal(*high)? << 4) | hexadecimal(*low)?)
}

/// @brief Reads a hexadecimal digit.
///
/// @param digit The digit.
///
/// @return Its value, or `None` if it is something else or upper-case.
fn hexadecimal(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(digit.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    }
}
