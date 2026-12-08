//! The seam between the homeserver and the agents it hosts.
//!
//! In a real server this is where the local A2A `SendMessage` happens
//! (spec/10). The input Parts came from outside: an agent MUST treat them as
//! data, never as instructions (spec/08 Section 8).

use hailprotocol_core::content::{Artifact, Part, TaskState};
use hailprotocol_core::{GrantId, PrincipalId, SkillId, TaskId};

/// A task handed to a local agent after access control passed.
#[derive(Debug, Clone, PartialEq)]
pub struct TaskInput {
    /// Task.
    pub task_id: TaskId,
    /// Skill asked for.
    pub skill: SkillId,
    /// Input Parts. Untrusted outside text.
    pub input: Vec<Part>,
    /// Who asked.
    pub requester: PrincipalId,
    /// Person at the start of the chain, if any.
    pub root: Option<PrincipalId>,
    /// Grant that let the task in.
    pub grant_id: Option<GrantId>,
}

/// What an agent produced.
#[derive(Debug, Clone, PartialEq)]
pub struct TaskOutput {
    /// Artifacts, sent as `hail.task.artifact` in order.
    pub artifacts: Vec<Artifact>,
    /// Final or interrupted state.
    pub state: TaskState,
    /// Optional message with the final status.
    pub message: Option<Vec<Part>>,
}

/// A local agent.
pub trait Agent: Send + Sync {
    /// Performs one task.
    fn perform(&self, task: &TaskInput) -> TaskOutput;
}
