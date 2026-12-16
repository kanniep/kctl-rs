//! Generic tool-calling agent loop (provider-agnostic; no GCP knowledge).
//!
//! The loop calls chat with a tool registry, executes any requested tool calls
//! through a [`ToolExecutor`], feeds the results back as Tool messages, and
//! repeats until the model answers without tool calls (or the turn budget is
//! exhausted). Gating read vs mutating tools is the executor's responsibility.

use serde_json::Value;

use crate::error::AiError;
use crate::provider::Client;
use crate::types::{Message, ToolCall, ToolDef};

/// The result of executing one tool call.
#[derive(Debug, Clone)]
pub struct ToolOutcome {
    /// Text/JSON fed back to the model as the tool result.
    pub output: String,
    /// True when the tool was blocked (e.g. a mutating tool without --apply).
    pub blocked: bool,
}

impl ToolOutcome {
    /// A successfully executed tool result.
    pub fn ok(output: impl Into<String>) -> Self {
        Self {
            output: output.into(),
            blocked: false,
        }
    }
    /// A blocked tool (dry-run preview / requires approval); output explains why.
    pub fn blocked(output: impl Into<String>) -> Self {
        Self {
            output: output.into(),
            blocked: true,
        }
    }
}

/// Executes tool calls requested by the model. Implementations own the safety
/// policy: read tools run directly; mutating tools must gate behind --apply.
pub trait ToolExecutor {
    /// Execute one tool call, returning the result to feed back to the model.
    fn execute(&mut self, call: &ToolCall) -> impl std::future::Future<Output = ToolOutcome>;
}

/// Progress events emitted as the loop runs (for streaming UIs).
#[derive(Debug, Clone)]
pub enum AgentProgress {
    /// Assistant text (may accompany tool calls).
    Assistant(String),
    /// The model requested a tool invocation.
    ToolCall { name: String, arguments: Value },
    /// A tool finished (blocked = dry-run / denied).
    ToolResult {
        name: String,
        output: String,
        blocked: bool,
    },
}

/// Loop knobs.
#[derive(Debug, Clone, Copy)]
pub struct AgentOptions {
    /// Maximum tool-calling turns before aborting.
    pub max_turns: usize,
}

impl Default for AgentOptions {
    fn default() -> Self {
        Self { max_turns: 8 }
    }
}

/// One executed tool action recorded in the report (audit trail).
#[derive(Debug, Clone)]
pub struct ExecutedAction {
    pub name: String,
    pub arguments: Value,
    pub output: String,
    pub blocked: bool,
}

/// The final agent outcome.
#[derive(Debug, Clone)]
pub struct AgentReport {
    /// The model's final answer (no further tool calls).
    pub final_text: String,
    /// Number of tool-calling turns taken.
    pub turns: usize,
    /// Every tool action executed, in order.
    pub actions: Vec<ExecutedAction>,
}

/// Run the tool-calling loop to completion.
///
/// `on_progress` is invoked synchronously at each step so a UI can stream turns.
/// Returns the final report, or an error (transport / HTTP / turn limit).
pub async fn run_agent<E: ToolExecutor>(
    client: &Client,
    mut messages: Vec<Message>,
    tools: &[ToolDef],
    executor: &mut E,
    opts: AgentOptions,
    mut on_progress: impl FnMut(AgentProgress),
) -> Result<AgentReport, AiError> {
    let mut actions = Vec::new();
    let mut turns = 0;
    loop {
        let resp = client.chat(&messages, tools).await?;
        if !resp.content.is_empty() {
            on_progress(AgentProgress::Assistant(resp.content.clone()));
        }
        if resp.tool_calls.is_empty() {
            return Ok(AgentReport {
                final_text: resp.content,
                turns,
                actions,
            });
        }
        messages.push(Message::assistant_with_tool_calls(
            resp.content.clone(),
            resp.tool_calls.clone(),
        ));
        for call in &resp.tool_calls {
            on_progress(AgentProgress::ToolCall {
                name: call.name.clone(),
                arguments: call.arguments.clone(),
            });
            let outcome = executor.execute(call).await;
            on_progress(AgentProgress::ToolResult {
                name: call.name.clone(),
                output: outcome.output.clone(),
                blocked: outcome.blocked,
            });
            actions.push(ExecutedAction {
                name: call.name.clone(),
                arguments: call.arguments.clone(),
                output: outcome.output.clone(),
                blocked: outcome.blocked,
            });
            messages.push(Message::tool(call.id.clone(), outcome.output));
        }
        turns += 1;
        if turns >= opts.max_turns {
            return Err(AiError::TurnLimit(opts.max_turns));
        }
    }
}
