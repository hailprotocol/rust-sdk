//! Delegation chains (spec/08 Section 6).

use serde::{Deserialize, Serialize};

use crate::id::PrincipalId;

/// Most hops a chain may have.
pub const MAX_HOPS: usize = 4;

/// `chain` of an event caused by delegation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chain {
    /// Length of `via`.
    pub hops: u64,
    /// The principal who started the work. Never changes along the chain.
    pub root: PrincipalId,
    /// Agents the work passed through, in order.
    pub via: Vec<PrincipalId>,
}

/// Why a chain is not acceptable. Every case maps to `HAIL_CHAIN_TOO_DEEP`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// More than four hops.
    #[error("chain has more than 4 hops")]
    TooDeep,
    /// A principal appears twice in `via`.
    #[error("a principal appears twice in the chain")]
    Loop,
    /// `hops` is not the length of `via`.
    #[error("chain hops does not equal the length of via")]
    HopCount,
}

impl Chain {
    /// A chain started by `root` and passed through `agent`.
    pub fn start(root: PrincipalId, agent: PrincipalId) -> Self {
        Self {
            hops: 1,
            root,
            via: vec![agent],
        }
    }

    /// The chain one hop further, through `agent`.
    pub fn extend(&self, agent: PrincipalId) -> Self {
        let mut via = self.via.clone();
        via.push(agent);
        Self {
            hops: via.len() as u64,
            root: self.root.clone(),
            via,
        }
    }

    /// Checks the rules of spec/08 Section 6.
    pub fn check(&self) -> Result<(), ChainError> {
        if self.hops as usize > MAX_HOPS || self.via.len() > MAX_HOPS {
            return Err(ChainError::TooDeep);
        }
        for (i, p) in self.via.iter().enumerate() {
            if self.via[..i].contains(p) {
                return Err(ChainError::Loop);
            }
        }
        if self.hops as usize != self.via.len() {
            return Err(ChainError::HopCount);
        }
        Ok(())
    }
}
