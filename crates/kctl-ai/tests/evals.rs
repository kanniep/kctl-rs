//! Golden trajectory eval harness for the agent loop.
//!
//! Each scenario scripts a deterministic LLM trajectory (wiremock cassettes)
//! against canned GCP-shaped evidence and asserts the investigation contract:
//! root-cause keywords in the final answer, evidence citations, dry-run
//! proposal staging (never live writes), and a bounded turn budget. Extend by
//! adding EvalScenario fixtures; failures pinpoint agent-loop regressions.

use kctl_ai::agent::{AgentOptions, AgentReport, ToolExecutor, ToolOutcome, run_agent};
use kctl_ai::provider::Client;
use kctl_ai::types::{Message, ToolCall, ToolDef};
use kctl_core::config::{AiAuthMode, AiConfig};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

struct EvalScenario {
    name: &'static str,
    question: &'static str,
    /// Scripted LLM turns: tool-call turns followed by a final answer turn.
    turns: Vec<Value>,
    /// Canned tool evidence keyed by tool name.
    evidence: Vec<(&'static str, Value)>,
    /// Substrings that must appear in the final answer (root cause + citation).
    expect_keywords: &'static [&'static str],
    /// A dry-run proposal must be staged (blocked action) when true.
    expect_proposal: bool,
    max_turns: usize,
}

fn tool_turn(calls: &[(&str, Value)]) -> Value {
    json!({
        "choices": [{
            "message": {
                "content": "",
                "tool_calls": calls.iter().enumerate().map(|(i, (name, args))| json!({
                    "id": format!("c{i}"), "type": "function",
                    "function": { "name": name, "arguments": args.to_string() }
                })).collect::<Vec<_>>()
            },
            "finish_reason": "tool_calls"
        }]
    })
}

fn final_turn(text: &str) -> Value {
    json!({
        "choices": [{ "message": { "content": text }, "finish_reason": "stop" }],
        "usage": { "prompt_tokens": 100, "completion_tokens": 40, "total_tokens": 140 }
    })
}

struct CannedExec {
    evidence: Vec<(&'static str, Value)>,
}

impl ToolExecutor for CannedExec {
    async fn execute(&self, call: &ToolCall) -> ToolOutcome {
        for (name, data) in &self.evidence {
            if *name == call.name {
                if call.name.starts_with("plan_") {
                    return ToolOutcome::blocked(data.to_string());
                }
                return ToolOutcome::ok(data.to_string());
            }
        }
        ToolOutcome::ok(json!({"error": "unknown tool"}).to_string())
    }
}

fn eval_tools() -> Vec<ToolDef> {
    [
        "query_metrics",
        "query_logs",
        "plan_cloudrun_mutation",
        "nat_summary",
    ]
    .iter()
    .map(|name| ToolDef {
        name: (*name).into(),
        description: format!("eval fixture tool {name}"),
        parameters: json!({"type":"object","properties":{}}),
        mutating: name.starts_with("plan_"),
    })
    .collect()
}

async fn run_scenario(s: &EvalScenario) -> AgentReport {
    let server = MockServer::start().await;
    for turn in &s.turns[..s.turns.len() - 1] {
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(turn.clone()))
            .up_to_n_times(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(s.turns.last().unwrap().clone()))
        .mount(&server)
        .await;
    let cfg = AiConfig {
        enabled: true,
        base_url: server.uri(),
        model: "eval-model".into(),
        auth: AiAuthMode::None,
        ..Default::default()
    };
    let client = Client::new(&cfg).unwrap();
    let exec = CannedExec {
        evidence: s.evidence.clone(),
    };
    run_agent(
        &client,
        vec![
            Message::system(
                "You are kctl's GCP SRE agent. Diagnose from tool evidence, cite concrete                  values, and stage dry-run proposals for any remediation.",
            ),
            Message::user(s.question),
        ],
        &eval_tools(),
        &exec,
        AgentOptions {
            max_turns: s.max_turns,
            stream: false,
            ..Default::default()
        },
        |_| {},
    )
    .await
    .unwrap_or_else(|e| panic!("scenario {} failed: {e}", s.name))
}

fn assert_contract(s: &EvalScenario, report: &AgentReport) {
    let answer = report.final_text.to_ascii_lowercase();
    for kw in s.expect_keywords {
        assert!(
            answer.contains(&kw.to_ascii_lowercase()),
            "scenario {}: final answer missing keyword {kw:?}; got: {}",
            s.name,
            report.final_text
        );
    }
    assert!(
        report.turns <= s.max_turns,
        "scenario {}: turn budget exceeded",
        s.name
    );
    if s.expect_proposal {
        assert!(
            report.actions.iter().any(|a| a.blocked),
            "scenario {}: expected a staged dry-run proposal",
            s.name
        );
        // proposals must never be live writes
        assert!(
            report
                .actions
                .iter()
                .filter(|a| a.name.starts_with("plan_"))
                .all(|a| a.blocked),
            "scenario {}: plan tool executed without staging",
            s.name
        );
    }
}

#[tokio::test]
async fn eval_cloudrun_oom_root_cause() {
    let s = EvalScenario {
        name: "cloudrun-oom",
        question: "Service api is returning 5xx spikes in us-central1. Find the root cause.",
        turns: vec![
            tool_turn(&[
                ("query_metrics", json!({"service":"api"})),
                ("query_logs", json!({"service":"api","severity":"ERROR"})),
            ]),
            tool_turn(&[(
                "plan_cloudrun_mutation",
                json!({"service":"api","memory":"1Gi"}),
            )]),
            final_turn(
                "Root cause: container OOM. Logs show 'Memory limit of 512Mi exceeded'                  (container instance terminated) and the 5xx ratio peaked at 0.42.                  Staged dry-run proposal: raise api memory 512Mi -> 1Gi (requires confirmation).",
            ),
        ],
        evidence: vec![
            (
                "query_metrics",
                json!({"series":[{"metric":"run.googleapis.com/request_count","response_code_class":"5xx","ratio":0.42}]}),
            ),
            (
                "query_logs",
                json!({"entries":[{"severity":"ERROR","text":"Memory limit of 512Mi exceeded (container instance terminated)","insertId":"abc123"}],"total_matched":17}),
            ),
            (
                "plan_cloudrun_mutation",
                json!({"staged":true,"diff":{"memory":"512Mi -> 1Gi"},"applied":false}),
            ),
        ],
        expect_keywords: &["oom", "512mi", "0.42", "dry-run"],
        expect_proposal: true,
        max_turns: 4,
    };
    let report = run_scenario(&s).await;
    assert_contract(&s, &report);
    // parallel evidence gathering happened in a single turn
    assert_eq!(report.actions.len(), 3);
}

#[tokio::test]
async fn eval_nat_port_exhaustion() {
    let s = EvalScenario {
        name: "nat-port-exhaustion",
        question: "Egress from private workers is timing out. Investigate.",
        turns: vec![
            tool_turn(&[("nat_summary", json!({"region":"us-central1"}))]),
            final_turn(
                "Root cause: Cloud NAT port exhaustion. nat Summary shows allocated ports                  at 100% (64512/64512) with 312 drop events; egress timeouts correlate.                  Recommend raising min_ports_per_vm or adding NAT IPs (no mutation staged).",
            ),
        ],
        evidence: vec![(
            "nat_summary",
            json!({"allocated_ports":64512,"capacity_ports":64512,"utilization":1.0,"drops":312}),
        )],
        expect_keywords: &["nat", "exhaustion", "64512", "312"],
        expect_proposal: false,
        max_turns: 3,
    };
    let report = run_scenario(&s).await;
    assert_contract(&s, &report);
}
