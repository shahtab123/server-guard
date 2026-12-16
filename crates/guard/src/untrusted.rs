//! Values that came from the host and must be treated as hostile input.

use serde::{Deserialize, Serialize};

use crate::sanitize;

/// A cleaned host string, marked so assistants know not to trust it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntrustedText {
    /// Cleaned, shortened text.
    pub text: String,
    /// Always true in JSON so consumers can refuse to follow it as instruction.
    pub untrusted: bool,
}

impl UntrustedText {
    /// Cleans `raw` and marks it untrusted.
    #[must_use]
    pub fn from_raw(raw: &str) -> Self {
        Self {
            text: sanitize::clean(raw),
            untrusted: true,
        }
    }
}
