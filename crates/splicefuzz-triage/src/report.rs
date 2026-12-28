/*
 * @file report.rs
 * @brief The findings of a target, grouped by their signature.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The findings of a target, grouped by their signature.

use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::vec::Vec;
use core::fmt;

use splicefuzz_core::{Escaped, Verdict};

use crate::signature::own_frames;
use crate::{
    Assessment, Cause, Class, Diagnosis, ReportOutcome, Signature, SignaturePolicy, SourceLocation,
    Text, assess,
};

/// @brief How much a report of a triage holds. It is decided before the first finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TriageLimits {
    /// @brief Most inputs, whatever became of them.
    pub max_findings: usize,
    /// @brief Most groups. A finding that would need another one is listed without a
    /// group.
    pub max_groups: usize,
    /// @brief Most bytes of a name: of the target, of an input, of a function or of a
    /// file.
    pub max_name_len: usize,
}

impl Default for TriageLimits {
    /// @brief 10000 findings, 1000 groups and 512 bytes.
    ///
    /// @return The limits.
    fn default() -> Self {
        Self {
            max_findings: 10_000,
            max_groups: 1_000,
            max_name_len: 512,
        }
    }
}

/// @brief The report has as many inputs as its limits allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full {
    /// @brief The limit.
    pub max_findings: usize,
}

impl fmt::Display for Full {
    /// @brief Writes the reason.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a report holds at most {} findings", self.max_findings)
    }
}

impl core::error::Error for Full {}

/// @brief Who says what kind of error it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Origin {
    /// @brief AddressSanitizer.
    Asan,
    /// @brief UndefinedBehaviorSanitizer.
    Ubsan,
    /// @brief The operating system: a signal.
    Signal,
    /// @brief The deadline.
    Timeout,
}

impl Origin {
    /// @brief Gives the short name.
    ///
    /// @return `asan`, `ubsan`, `signal` or `timeout`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Asan => "asan",
            Self::Ubsan => "ubsan",
            Self::Signal => "signal",
            Self::Timeout => "timeout",
        }
    }
}

impl From<Cause<'_>> for Origin {
    /// @brief Takes the origin of a cause.
    ///
    /// @param cause The cause.
    ///
    /// @return Who says it.
    fn from(cause: Cause<'_>) -> Self {
        match cause {
            Cause::Asan(_) => Self::Asan,
            Cause::Ubsan(_) => Self::Ubsan,
            Cause::Signal(_) => Self::Signal,
            Cause::Timeout => Self::Timeout,
        }
    }
}

/// @brief An input that makes the target fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// @brief The name of the input, as the caller gave it.
    pub name: Text,
    /// @brief Who says what happened.
    pub origin: Origin,
    /// @brief The kind of error, in words that are never of the target.
    ///
    /// @see [`Cause::kind_name`]
    pub kind: &'static str,
    /// @brief How bad it usually is.
    pub assessment: Assessment,
    /// @brief The function of the first frame of the program, as the report writes it.
    pub function: Option<Text>,
    /// @brief The place of the first frame of the program that has one.
    pub place: Option<SourceLocation>,
}

impl Finding {
    /// @brief Takes what a report shows of a crash.
    ///
    /// @param name The name of the input.
    ///
    /// @param cause What happened.
    ///
    /// @param longest Most bytes of each name.
    ///
    /// @return The finding.
    fn new(name: &[u8], cause: Cause<'_>, longest: usize) -> Self {
        let frames = || cause.error_stack().into_iter().flat_map(own_frames);
        let reported = match cause {
            Cause::Ubsan(report) => report.place.as_ref(),
            _ => None,
        };
        Self {
            name: Text::new(name, longest),
            origin: cause.into(),
            kind: cause.kind_name(),
            assessment: assess(cause),
            function: frames()
                .find_map(|(frame, _)| frame.function.as_ref())
                .map(|name| name.shorter(longest)),
            place: frames()
                .filter_map(|(frame, _)| frame.source.as_ref())
                .find(|source| source.line > 0)
                .or(reported)
                .map(|source| SourceLocation {
                    file: source.file.shorter(longest),
                    ..*source
                }),
        }
    }
}

/// @brief What became of an input that was added to a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    /// @brief It is the first finding of a new group.
    NewGroup,
    /// @brief It is one more finding of a group.
    Grouped,
    /// @brief It is a finding, and there was no room for its group.
    Ungrouped,
    /// @brief It did not make the target fail, or not as it should.
    NotReproduced,
}

/// @brief An input that was run and did not do again what it is known for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotReproduced {
    /// @brief The name of the input.
    pub name: Text,
    /// @brief How the run ended.
    pub verdict: Verdict,
    /// @brief Whether the target completed and left a report of a sanitizer. The run
    /// does not show then that there is no bug.
    pub contradictory: bool,
}

/// @brief An input that was not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotRun {
    /// @brief The name of the input.
    pub name: Text,
    /// @brief The reason, in words that are never of the target.
    pub reason: String,
}

/// @brief The findings with one signature, which are probably one bug.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// @brief The name of the group in the report, which no other group of it has.
    ///
    /// It is the 16 digits of the signature. If an earlier group with other parts has
    /// the same ones, `-2` follows, or the next number. So it is safe as the name of a
    /// file, whatever the target wrote.
    pub id: String,
    /// @brief What they have in common.
    pub signature: Signature,
    /// @brief The findings, in the order in which they came. There is at least one.
    pub findings: Vec<Finding>,
    /// @brief Which of them describes the group: the first one of the worst class.
    worst: usize,
}

impl Group {
    /// @brief Gives the finding that describes the group: the first one of the worst
    /// class.
    ///
    /// @return The finding. It is only `None` if somebody emptied the list.
    #[must_use]
    pub fn worst(&self) -> Option<&Finding> {
        self.findings.get(self.worst)
    }

    /// @brief Gives the worst class of the findings.
    ///
    /// @return The class.
    #[must_use]
    pub fn class(&self) -> Class {
        self.worst()
            .map_or(Class::Unknown, |finding| finding.assessment.class)
    }
}

/// @brief What is known of all the findings of a target.
///
/// Nothing is left out in silence: an input that did not reproduce or was not run is
/// listed, and so is a finding without a group. One more than the limit is an error, and
/// what the caller does not look at is counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriageReport {
    /// @brief The name of the target.
    target: Text,
    /// @brief How the signatures were made.
    policy: SignaturePolicy,
    /// @brief The limits.
    limits: TriageLimits,
    /// @brief The groups, in the order in which they appeared.
    groups: Vec<Group>,
    /// @brief The findings for which there was no room in the groups.
    ungrouped: Vec<Finding>,
    /// @brief The inputs that did not do again what they are known for.
    not_reproduced: Vec<NotReproduced>,
    /// @brief The inputs that were not run.
    not_run: Vec<NotRun>,
    /// @brief How many inputs there were besides, over the limits of the caller.
    omitted: u64,
}

impl TriageReport {
    /// @brief Starts a report.
    ///
    /// @param target The name of the target.
    ///
    /// @param policy How the signatures are made.
    ///
    /// @param limits How much it holds.
    ///
    /// @return A report without findings.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::{Signal, Verdict};
    /// use splicefuzz_triage::{Limits, SignaturePolicy, TriageLimits, TriageReport, diagnose};
    ///
    /// let policy = SignaturePolicy::default();
    /// let mut report = TriageReport::new(b"parser", policy, TriageLimits::default());
    /// let verdict = Verdict::Crashed { signal: Signal::new(11).unwrap() };
    /// report.add(b"crash-1", &diagnose(verdict, b"", &Limits::default()))?;
    /// report.add(b"crash-2", &diagnose(verdict, b"", &Limits::default()))?;
    /// assert_eq!(report.groups().len(), 1);
    /// assert_eq!(report.findings(), 2);
    /// # Ok::<(), splicefuzz_triage::Full>(())
    /// ```
    #[must_use]
    pub fn new(target: &[u8], policy: SignaturePolicy, limits: TriageLimits) -> Self {
        Self {
            target: Text::new(target, limits.max_name_len),
            policy,
            limits,
            groups: Vec::new(),
            ungrouped: Vec::new(),
            not_reproduced: Vec::new(),
            not_run: Vec::new(),
            omitted: 0,
        }
    }

    /// @brief Adds what a run of one input left.
    ///
    /// @param name The name of the input. It is shown escaped.
    ///
    /// @param diagnosis What happened. If the target completed, the input is counted as
    /// one that does not reproduce.
    ///
    /// @return What became of it.
    ///
    /// @retval `Err(Full)` The report has [`TriageLimits::max_findings`] inputs. It
    /// did not change.
    pub fn add(&mut self, name: &[u8], diagnosis: &Diagnosis) -> Result<Added, Full> {
        let Some(cause) = diagnosis.cause() else {
            return self.add_not_reproduced(name, diagnosis);
        };
        self.has_room()?;
        let longest = self.limits.max_name_len;
        let finding = Finding::new(name, cause, longest);
        let signature = self.policy.sign(cause);
        if let Some(group) = self
            .groups
            .iter_mut()
            .find(|group| group.signature == signature)
        {
            if finding.assessment.class > group.class() {
                group.worst = group.findings.len();
            }
            group.findings.push(finding);
            Ok(Added::Grouped)
        } else if self.groups.len() < self.limits.max_groups {
            self.groups.push(Group {
                id: self.new_id(&signature),
                signature,
                findings: Vec::from([finding]),
                worst: 0,
            });
            Ok(Added::NewGroup)
        } else {
            self.ungrouped.push(finding);
            Ok(Added::Ungrouped)
        }
    }

    /// @brief Adds an input that did not do again what it is known for, whatever it did.
    ///
    /// @param name The name of the input. It is shown escaped.
    ///
    /// @param diagnosis What happened.
    ///
    /// @return [`Added::NotReproduced`].
    ///
    /// @retval `Err(Full)` The same as [`TriageReport::add`].
    pub fn add_not_reproduced(
        &mut self,
        name: &[u8],
        diagnosis: &Diagnosis,
    ) -> Result<Added, Full> {
        self.has_room()?;
        self.not_reproduced.push(NotReproduced {
            name: Text::new(name, self.limits.max_name_len),
            verdict: diagnosis.verdict,
            contradictory: matches!(diagnosis.verdict, Verdict::Completed { .. })
                && diagnosis.report != ReportOutcome::None,
        });
        Ok(Added::NotReproduced)
    }

    /// @brief Adds an input that is not run.
    ///
    /// @param name The name of the input. It is shown escaped.
    ///
    /// @param reason Why. It is shown escaped too.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(Full)` The same as [`TriageReport::add`].
    pub fn add_not_run(&mut self, name: &[u8], reason: &str) -> Result<(), Full> {
        self.has_room()?;
        self.not_run.push(NotRun {
            name: Text::new(name, self.limits.max_name_len),
            reason: Escaped::new(reason.as_bytes()).to_string(),
        });
        Ok(())
    }

    /// @brief Tells whether the report has as many inputs as its limits allow.
    ///
    /// @return Whether the next one would be [`Full`].
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.has_room().is_err()
    }

    /// @brief Gives the group that was added last.
    ///
    /// @return The group, or `None` if there is none.
    #[must_use]
    pub fn newest(&self) -> Option<&Group> {
        self.groups.last()
    }

    /// @brief Counts inputs that nobody looked at, because there are too many.
    ///
    /// @param count How many.
    pub fn omit(&mut self, count: u64) {
        self.omitted = self.omitted.saturating_add(count);
    }

    /// @brief Checks that one more input fits.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(Full)` It does not.
    fn has_room(&self) -> Result<(), Full> {
        let inputs = self
            .findings()
            .saturating_add(self.not_reproduced.len())
            .saturating_add(self.not_run.len());
        if inputs < self.limits.max_findings {
            Ok(())
        } else {
            Err(Full {
                max_findings: self.limits.max_findings,
            })
        }
    }

    /// @brief Names a new group.
    ///
    /// @param signature Its signature.
    ///
    /// @return A name that no group has.
    fn new_id(&self, signature: &Signature) -> String {
        let digits = signature.to_string();
        let same = |group: &&Group| group.signature.to_string() == digits;
        match self.groups.iter().filter(same).count() {
            0 => digits,
            earlier => format!("{digits}-{}", earlier.saturating_add(1)),
        }
    }

    /// @brief Gives the name of the target.
    ///
    /// @return The name.
    #[must_use]
    pub const fn target(&self) -> &Text {
        &self.target
    }

    /// @brief Tells how the signatures were made.
    ///
    /// @return The policy.
    #[must_use]
    pub const fn policy(&self) -> SignaturePolicy {
        self.policy
    }

    /// @brief Gives the groups in the order in which they should be read.
    ///
    /// @return The worst class first; in it, the largest group; and then by signature,
    /// so that the order does not depend on the one of the inputs.
    #[must_use]
    pub fn groups(&self) -> Vec<&Group> {
        let mut groups: Vec<&Group> = self.groups.iter().collect();
        groups.sort_by(|a, b| {
            let rank = |group: &Group| (group.class(), group.findings.len());
            rank(b)
                .cmp(&rank(a))
                .then_with(|| a.signature.cmp(&b.signature))
        });
        groups
    }

    /// @brief Gives the findings for which there was no room in the groups.
    ///
    /// @return The findings, in the order in which they came.
    #[must_use]
    pub fn ungrouped(&self) -> &[Finding] {
        &self.ungrouped
    }

    /// @brief Gives the inputs that did not do again what they are known for.
    ///
    /// @return They, and how each run ended.
    #[must_use]
    pub fn not_reproduced(&self) -> &[NotReproduced] {
        &self.not_reproduced
    }

    /// @brief Gives the inputs that were not run.
    ///
    /// @return They, and the reasons.
    #[must_use]
    pub fn not_run(&self) -> &[NotRun] {
        &self.not_run
    }

    /// @brief Tells how many inputs nobody looked at.
    ///
    /// @return How many were over a limit.
    #[must_use]
    pub const fn omitted(&self) -> u64 {
        self.omitted
    }

    /// @brief Counts the findings.
    ///
    /// @return How many inputs made the target fail.
    #[must_use]
    pub fn findings(&self) -> usize {
        self.groups
            .iter()
            .map(|group| group.findings.len())
            .fold(self.ungrouped.len(), usize::saturating_add)
    }

    /// @brief Counts the groups of a class.
    ///
    /// @param class The class.
    ///
    /// @return How many groups have it.
    #[must_use]
    pub fn groups_of(&self, class: Class) -> usize {
        self.groups
            .iter()
            .filter(|group| group.class() == class)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_with_the_same_digits_have_different_names() {
        let policy = SignaturePolicy::default();
        let mut report = TriageReport::new(b"", policy, TriageLimits::default());
        let mut ids = Vec::new();
        for (hash, kind) in [(7, "a"), (7, "b"), (8, "a"), (7, "c")] {
            let signature = Signature::forged(hash, kind);
            let id = report.new_id(&signature);
            ids.push(id.clone());
            report.groups.push(Group {
                id,
                signature,
                findings: Vec::new(),
                worst: 0,
            });
        }
        let expected = [
            "0000000000000007",
            "0000000000000007-2",
            "0000000000000008",
            "0000000000000007-3",
        ];
        assert_eq!(ids, expected);
        assert!(!report.is_full());
    }
}
