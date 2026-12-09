//! A safety check's answer: what it found, or that it could not look.
//!
//! A cap that was hit, a timeout, a truncated read or a helper that failed
//! is [`Checked::NotChecked`], never an empty [`Checked::Checked`]: "found
//! nothing" and "did not look" must not share a value. The train parks a
//! branch whose check is not checked, with the reason shown.

/// What a safety check found, or why it could not look.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a check that was not checked must park the branch"]
pub enum Checked<T> {
    /// The check looked at everything it was asked to.
    Checked(T),
    /// The check stopped short: a cap, a timeout, a truncated read or a
    /// helper's error. The reason says which, for the person.
    NotChecked(String),
}

impl<T> Checked<T> {
    /// Not checked, for `reason`.
    pub fn not_checked(reason: impl Into<String>) -> Self {
        Self::NotChecked(reason.into())
    }

    /// The result, or the reason it was not checked.
    ///
    /// # Errors
    ///
    /// The reason, when the check did not look.
    pub fn into_result(self) -> Result<T, String> {
        match self {
            Self::Checked(t) => Ok(t),
            Self::NotChecked(reason) => Err(reason),
        }
    }

    /// Whether the check looked at everything.
    pub const fn is_checked(&self) -> bool {
        matches!(self, Self::Checked(_))
    }

    /// The found value mapped by `f`; a reason stays a reason.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Checked<U> {
        match self {
            Self::Checked(t) => Checked::Checked(f(t)),
            Self::NotChecked(reason) => Checked::NotChecked(reason),
        }
    }

    /// Chains a check that needs this one's result.
    pub fn and_then<U>(self, f: impl FnOnce(T) -> Checked<U>) -> Checked<U> {
        match self {
            Self::Checked(t) => f(t),
            Self::NotChecked(reason) => Checked::NotChecked(reason),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Checked;

    #[test]
    fn a_reason_is_never_a_result() {
        let not: Checked<Vec<u8>> = Checked::not_checked("over 8 MiB");
        assert!(!not.is_checked());
        assert_eq!(
            not.clone().map(|v| v.len()),
            Checked::not_checked("over 8 MiB")
        );
        assert_eq!(not.into_result(), Err("over 8 MiB".to_owned()));
        assert_eq!(
            Checked::Checked(1).and_then(|n| Checked::Checked(n + 1)),
            Checked::Checked(2)
        );
    }
}
