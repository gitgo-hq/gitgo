//! A deterministic cap on the work one diff may do.
//!
//! Every expensive step (normalizing a schema node, merging an `allOf` member,
//! visiting a component pair, recording a change) spends steps from one shared
//! budget. The limit grows with the size of the two documents, so large vendor
//! specs still fit while a small hostile document cannot make the engine do
//! more than a bounded multiple of its own size.

use std::cell::Cell;

use crate::document::Document;
use crate::error::SpecError;

/// Steps every diff may take regardless of document size.
const BASE_STEPS: u64 = 2_000_000;
/// Extra steps per JSON value across both documents.
pub(crate) const STEPS_PER_NODE: u64 = 16;

#[derive(Debug)]
pub(crate) struct Budget {
    limit: u64,
    used: Cell<u64>,
}

impl Budget {
    pub(crate) fn for_documents(old: &Document, new: &Document) -> Self {
        let nodes = old.node_count().saturating_add(new.node_count());
        let nodes = u64::try_from(nodes).unwrap_or(u64::MAX);
        Self::with_limit(BASE_STEPS.saturating_add(STEPS_PER_NODE.saturating_mul(nodes)))
    }

    pub(crate) const fn with_limit(limit: u64) -> Self {
        Self {
            limit,
            used: Cell::new(0),
        }
    }

    /// Record `steps` units of work. Once the limit is passed, every later call fails too.
    pub(crate) fn spend(&self, steps: usize) -> Result<(), SpecError> {
        let steps = u64::try_from(steps).unwrap_or(u64::MAX);
        let used = self.used.get().saturating_add(steps);
        self.used.set(used);
        if used > self.limit {
            return Err(SpecError::Invalid {
                pointer: "#".to_owned(),
                reason: format!(
                    "the comparison needs more than {} steps, the work limit for documents of this size",
                    self.limit
                ),
            });
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn used(&self) -> u64 {
        self.used.get()
    }

    #[cfg(test)]
    pub(crate) fn limit(&self) -> u64 {
        self.limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_fails_past_its_limit_and_stays_failed() {
        let budget = Budget::with_limit(10);
        assert!(budget.spend(4).is_ok());
        assert!(budget.spend(6).is_ok());
        let error = budget.spend(1).unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid document at `#`: the comparison needs more than 10 steps, the work limit for documents of this size"
        );
        assert!(budget.spend(0).is_err());
    }
}
