//! Conservative verification of externally visible tool effects.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt;
pub mod mcp;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolKind {
    Read,
    Write,
    Send,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ToolDefinition {
    pub name: String,
    pub kind: ToolKind,
    #[serde(default)]
    pub observable: bool,
    #[serde(default)]
    pub inverse: Option<String>,
    #[serde(default)]
    pub input_schema: Value,
    #[serde(default)]
    pub output_schema: Value,
    #[serde(default)]
    pub risk: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ToolCatalog {
    pub tools: Vec<ToolDefinition>,
}

impl ToolCatalog {
    pub fn from_mcp(value: &Value) -> Result<Self, String> {
        let tools = value
            .get("tools")
            .and_then(Value::as_array)
            .ok_or("MCP tools/list missing tools")?;
        let mut definitions = Vec::new();
        for tool in tools {
            let name = tool
                .get("name")
                .and_then(Value::as_str)
                .ok_or("MCP tool missing name")?;
            let annotations = tool.get("annotations").and_then(Value::as_object);
            let read_hint = annotations
                .and_then(|value| value.get("readOnlyHint"))
                .and_then(Value::as_bool);
            let destructive = annotations
                .and_then(|value| value.get("destructiveHint"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let kind = match read_hint {
                Some(true) => ToolKind::Read,
                Some(false)
                    if name_words(name, &["send", "email", "message", "notify", "publish"]) =>
                {
                    ToolKind::Send
                }
                Some(false) => ToolKind::Write,
                None if name_words(
                    name,
                    &[
                        "get", "read", "fetch", "find", "lookup", "list", "query", "search",
                        "inspect",
                    ],
                ) =>
                {
                    ToolKind::Read
                }
                None if name_words(name, &["send", "email", "message", "notify", "publish"]) => {
                    ToolKind::Send
                }
                None if name_words(
                    name,
                    &[
                        "create", "update", "set", "write", "edit", "delete", "remove", "patch",
                        "put",
                    ],
                ) =>
                {
                    ToolKind::Write
                }
                None => ToolKind::Unknown,
            };
            definitions.push(ToolDefinition {
                name: name.into(),
                kind,
                observable: tool
                    .get("x-observable")
                    .and_then(Value::as_bool)
                    .unwrap_or(kind == ToolKind::Read),
                inverse: tool
                    .get("x-inverse")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                input_schema: tool.get("inputSchema").cloned().unwrap_or(Value::Null),
                output_schema: tool.get("outputSchema").cloned().unwrap_or(Value::Null),
                risk: if destructive {
                    "high".into()
                } else {
                    "low".into()
                },
            });
        }
        Ok(Self { tools: definitions })
    }
    pub fn tool(&self, name: &str) -> Option<&ToolDefinition> {
        self.tools.iter().find(|tool| tool.name == name)
    }

    pub fn pair(&self, write: &str) -> Pairing {
        let Some(tool) = self.tool(write) else {
            return Pairing::unknown(write);
        };
        if let Some(inverse) = &tool.inverse {
            return match self.tool(inverse) {
                Some(read) if read.kind == ToolKind::Read => Pairing {
                    write: write.to_owned(),
                    read: Some(inverse.clone()),
                    confidence: MatchConfidence::Declared,
                    ambiguity: None,
                },
                _ => Pairing {
                    write: write.to_owned(),
                    read: None,
                    confidence: MatchConfidence::None,
                    ambiguity: Some(format!(
                        "declared inverse {inverse:?} is absent or is not a read tool"
                    )),
                },
            };
        }

        let scored: Vec<_> = self
            .tools
            .iter()
            .filter(|candidate| candidate.kind == ToolKind::Read)
            .map(|candidate| (candidate, heuristic_score(tool, candidate)))
            .filter(|(_, score)| *score > 0)
            .collect();
        let Some(max) = scored.iter().map(|(_, score)| *score).max() else {
            return Pairing::unknown(write);
        };
        let best: Vec<_> = scored
            .iter()
            .filter(|(_, score)| *score == max)
            .map(|(tool, _)| tool.name.clone())
            .collect();
        if best.len() != 1 {
            return Pairing {
                write: write.to_owned(),
                read: None,
                confidence: MatchConfidence::Ambiguous,
                ambiguity: Some(format!("equally plausible read tools: {}", best.join(", "))),
            };
        }
        Pairing {
            write: write.to_owned(),
            read: Some(best[0].clone()),
            confidence: MatchConfidence::Heuristic,
            ambiguity: None,
        }
    }
}

fn words(name: &str) -> Vec<String> {
    name.split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .flat_map(|word| {
            let mut result = Vec::new();
            let mut start = 0;
            for (index, ch) in word.char_indices() {
                if index > start && ch.is_ascii_uppercase() {
                    result.push(word[start..index].to_ascii_lowercase());
                    start = index;
                }
            }
            result.push(word[start..].to_ascii_lowercase());
            result
        })
        .collect()
}

fn name_words(name: &str, candidates: &[&str]) -> bool {
    words(name)
        .iter()
        .any(|word| candidates.contains(&word.as_str()))
}

fn schema_keys(schema: &Value) -> Vec<String> {
    let Some(properties) = schema.get("properties") else {
        return Vec::new();
    };
    let Some(object) = properties.as_object() else {
        return Vec::new();
    };
    object.keys().cloned().collect()
}

fn heuristic_score(write: &ToolDefinition, read: &ToolDefinition) -> usize {
    const WRITE_VERBS: &[&str] = &["create", "update", "set", "write", "edit", "delete", "send"];
    const READ_VERBS: &[&str] = &["get", "read", "fetch", "find", "lookup", "list", "query"];
    let write_words = words(&write.name);
    let read_words = words(&read.name);
    if write_words.is_empty() || read_words.is_empty() {
        return 0;
    }
    let write_target: Vec<_> = write_words
        .iter()
        .filter(|word| !WRITE_VERBS.contains(&word.as_str()))
        .collect();
    let read_target: Vec<_> = read_words
        .iter()
        .filter(|word| !READ_VERBS.contains(&word.as_str()))
        .collect();
    if !write_target
        .iter()
        .any(|word| read_target.iter().any(|other| other == word))
    {
        return 0;
    }
    let has_read_verb = read_words
        .iter()
        .any(|word| READ_VERBS.contains(&word.as_str()));
    let matching: usize = write_target
        .iter()
        .filter(|word| read_target.iter().any(|other| *other == **word))
        .count();
    let score = matching * 10 + usize::from(has_read_verb);
    let write_schema = schema_keys(&write.input_schema);
    let read_schema = schema_keys(&read.input_schema);
    let shared_schema = read_schema
        .into_iter()
        .chain(schema_keys(&read.output_schema))
        .filter(|key| write_schema.contains(key))
        .count();
    score + shared_schema
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchConfidence {
    Declared,
    Heuristic,
    Ambiguous,
    None,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Pairing {
    pub write: String,
    pub read: Option<String>,
    pub confidence: MatchConfidence,
    pub ambiguity: Option<String>,
}

impl Pairing {
    fn unknown(write: &str) -> Self {
        Self {
            write: write.to_owned(),
            read: None,
            confidence: MatchConfidence::None,
            ambiguity: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CostPolicy {
    #[serde(default = "default_attempts")]
    pub max_read_attempts: usize,
    #[serde(default = "default_delay")]
    pub retry_delay_ms: u64,
    #[serde(default)]
    pub max_reads: Option<usize>,
    #[serde(default)]
    pub allowed_risks: Vec<String>,
    #[serde(default)]
    pub risk_limits: BTreeMap<String, RiskLimit>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct RiskLimit {
    #[serde(default)]
    pub max_read_attempts: Option<usize>,
    #[serde(default)]
    pub retry_delay_ms: Option<u64>,
    #[serde(default)]
    pub max_reads: Option<usize>,
}

const fn default_attempts() -> usize {
    2
}
const fn default_delay() -> u64 {
    250
}

impl Default for CostPolicy {
    fn default() -> Self {
        Self {
            max_read_attempts: default_attempts(),
            retry_delay_ms: default_delay(),
            max_reads: None,
            allowed_risks: Vec::new(),
            risk_limits: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WriteEvent {
    pub tool: String,
    pub input: Value,
    #[serde(default)]
    pub response: Option<Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ReadObservation {
    Error { error: ReadError },
    Value(Value),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadError {
    Timeout,
    Unreadable,
    NotFound,
    Failed,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VerificationRequest {
    pub catalog: ToolCatalog,
    pub event: WriteEvent,
    #[serde(default)]
    pub observations: Vec<ReadObservation>,
    #[serde(default)]
    pub policy: CostPolicy,
    #[serde(default)]
    pub task_type: Option<String>,
    #[serde(default)]
    pub confidence: Option<f64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Confirmed,
    Mismatch,
    Absent,
    Unconfirmed,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ItemResult {
    pub target: Value,
    pub status: VerificationStatus,
    pub mismatched_fields: Vec<String>,
    pub message: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct EscalationLabel {
    pub task_type: String,
    pub confidence: f64,
    pub correct: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VerificationReport {
    pub status: VerificationStatus,
    pub visible: bool,
    pub pairing: Pairing,
    pub read_attempts: usize,
    pub retry_delays_ms: Vec<u64>,
    pub write_retried: bool,
    pub items: Vec<ItemResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub escalation: Option<EscalationLabel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
    pub reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifyError {
    Policy(String),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for VerifyError {}

pub trait IndependentVerifier {
    fn verify(&self, expected: &Value, observed: &Value) -> Vec<ItemResult>;
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReadRequest {
    pub tool: String,
    pub target: Value,
}

pub trait ReadExecutor {
    type Error;
    fn read(&mut self, request: &ReadRequest) -> Result<Value, ReadError>;
    fn pause(&mut self, delay_ms: u64);
}

pub fn verify_with<V: IndependentVerifier, R: ReadExecutor>(
    verifier: &V,
    reader: &mut R,
    request: &VerificationRequest,
) -> Result<VerificationReport, VerifyError> {
    if request
        .confidence
        .is_some_and(|value| !value.is_finite() || !(0.0..=1.0).contains(&value))
    {
        return Err(VerifyError::Policy(
            "confidence must be between zero and one".into(),
        ));
    }
    if request
        .task_type
        .as_ref()
        .is_some_and(|value| value.trim().is_empty())
    {
        return Err(VerifyError::Policy("task_type cannot be empty".into()));
    }
    let pairing = request.catalog.pair(&request.event.tool);
    let mut retry_delays_ms = Vec::new();
    let risk_limit = request
        .catalog
        .tool(&request.event.tool)
        .and_then(|tool| request.policy.risk_limits.get(&tool.risk));
    let max_attempts = risk_limit
        .and_then(|limit| limit.max_read_attempts)
        .unwrap_or(request.policy.max_read_attempts);
    let retry_delay_ms = risk_limit
        .and_then(|limit| limit.retry_delay_ms)
        .unwrap_or(request.policy.retry_delay_ms);
    let max_reads = risk_limit
        .and_then(|limit| limit.max_reads)
        .or(request.policy.max_reads);
    if max_attempts == 0 {
        return Err(VerifyError::Policy(
            "max_read_attempts must be greater than zero".into(),
        ));
    }
    if let Some(max_reads) = max_reads {
        if max_reads == 0 {
            return Err(VerifyError::Policy(
                "max_reads must be greater than zero when set".into(),
            ));
        }
    }

    let Some(read_tool) = pairing.read.as_deref() else {
        return Ok(unverified_report(
            request,
            pairing,
            0,
            retry_delays_ms,
            VerificationStatus::Unknown,
            "no unambiguous read inverse is available",
        ));
    };
    let Some(read_definition) = request.catalog.tool(read_tool) else {
        return Ok(unverified_report(
            request,
            pairing,
            0,
            retry_delays_ms,
            VerificationStatus::Unknown,
            "the selected read tool is absent",
        ));
    };
    if !read_definition.observable {
        return Ok(unverified_report(
            request,
            pairing,
            0,
            retry_delays_ms,
            VerificationStatus::Unconfirmed,
            "the inverse cannot observe the external effect",
        ));
    }
    if request
        .catalog
        .tool(&request.event.tool)
        .is_some_and(|tool| tool.kind == ToolKind::Send && !tool.observable)
    {
        return Ok(unverified_report(
            request,
            pairing,
            0,
            retry_delays_ms,
            VerificationStatus::Unconfirmed,
            "external send delivery is not explicitly observable",
        ));
    }
    if !risk_allowed(&request.event.tool, &request.catalog, &request.policy) {
        return Ok(unverified_report(
            request,
            pairing,
            0,
            retry_delays_ms,
            VerificationStatus::Unknown,
            "the write risk is not allowed by the cost policy",
        ));
    }

    let read_target = target_from_write(&request.event.input);
    let read_request = ReadRequest {
        tool: read_tool.to_owned(),
        target: read_target,
    };
    let allowed_attempts = max_reads.map_or(max_attempts, |limit| max_attempts.min(limit));
    let mut attempts = 0;
    let mut terminal = ReadError::Failed;
    while attempts < allowed_attempts {
        attempts += 1;
        match reader.read(&read_request) {
            Ok(observed) => {
                let items = verifier.verify(&request.event.input, &observed);
                let status = aggregate_status(&items);
                return Ok(complete_report(
                    request,
                    pairing,
                    attempts,
                    retry_delays_ms,
                    status,
                    items,
                    report_reason(status),
                ));
            }
            Err(ReadError::Timeout) if attempts < allowed_attempts => {
                let delay = retry_delay_ms;
                retry_delays_ms.push(delay);
                reader.pause(delay);
                terminal = ReadError::Timeout;
            }
            Err(error) => {
                terminal = error;
                break;
            }
        }
    }
    let (status, reason) = match terminal {
        ReadError::NotFound => (
            VerificationStatus::Absent,
            "the read conclusively found no matching target",
        ),
        ReadError::Unreadable => (
            VerificationStatus::Unconfirmed,
            "the target was read but the external effect is not observable",
        ),
        ReadError::Timeout => (
            VerificationStatus::Unconfirmed,
            "all bounded read attempts timed out; the write was not retried",
        ),
        ReadError::Failed => (
            VerificationStatus::Unconfirmed,
            "the read failed; the write was not retried",
        ),
    };
    Ok(unverified_report(
        request,
        pairing,
        attempts,
        retry_delays_ms,
        status,
        reason,
    ))
}

fn risk_allowed(tool_name: &str, catalog: &ToolCatalog, policy: &CostPolicy) -> bool {
    if policy.allowed_risks.is_empty() {
        return true;
    }
    catalog
        .tool(tool_name)
        .is_some_and(|tool| policy.allowed_risks.contains(&tool.risk))
}

pub struct ExactVerifier;

impl IndependentVerifier for ExactVerifier {
    fn verify(&self, expected: &Value, observed: &Value) -> Vec<ItemResult> {
        let expected_items = expected_items(expected);
        let observed_items = observed_items(observed);
        expected_items
            .into_iter()
            .map(|expected_item| {
                let Some(expected_target) = expected_item.get("target").cloned() else {
                    return ItemResult {
                        target: Value::Null,
                        status: VerificationStatus::Unconfirmed,
                        mismatched_fields: Vec::new(),
                        message: "expected item has no exact target".into(),
                    };
                };
                let found = observed_items
                    .iter()
                    .find(|item| item.get("target") == Some(&expected_target));
                let Some(observed_item) = found else {
                    return ItemResult {
                        target: expected_target,
                        status: VerificationStatus::Absent,
                        mismatched_fields: Vec::new(),
                        message: "expected target was not present in the read result".into(),
                    };
                };
                let expected_fields = expected_item
                    .get("fields")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                if expected_fields.is_empty() {
                    return ItemResult {
                        target: expected_target,
                        status: VerificationStatus::Unconfirmed,
                        mismatched_fields: Vec::new(),
                        message:
                            "no expected fields were supplied; full effect cannot be confirmed"
                                .into(),
                    };
                }
                let observed_fields = observed_item
                    .get("fields")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let mut mismatched_fields = Vec::new();
                for (field, value) in expected_fields {
                    if observed_fields.get(&field) != Some(&value) {
                        mismatched_fields.push(field);
                    }
                }
                mismatched_fields.sort();
                if mismatched_fields.is_empty() {
                    ItemResult {
                        target: expected_target,
                        status: VerificationStatus::Confirmed,
                        mismatched_fields,
                        message: "target and all expected fields match".into(),
                    }
                } else {
                    ItemResult {
                        target: expected_target,
                        status: VerificationStatus::Mismatch,
                        mismatched_fields,
                        message: "one or more expected fields differ".into(),
                    }
                }
            })
            .collect()
    }
}

fn expected_items(value: &Value) -> Vec<&Value> {
    value
        .get("items")
        .and_then(Value::as_array)
        .map_or_else(|| vec![value], |items| items.iter().collect())
}

fn observed_items(value: &Value) -> Vec<&Value> {
    value
        .get("items")
        .and_then(Value::as_array)
        .map_or_else(|| vec![value], |items| items.iter().collect())
}

fn target_from_write(input: &Value) -> Value {
    if let Some(items) = input.get("items") {
        let targets = items
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.get("target").cloned())
                    .collect()
            })
            .unwrap_or_default();
        return Value::Array(targets);
    }
    input.get("target").cloned().unwrap_or(Value::Null)
}

fn aggregate_status(items: &[ItemResult]) -> VerificationStatus {
    if items.is_empty() {
        return VerificationStatus::Unconfirmed;
    }
    if items
        .iter()
        .any(|item| item.status == VerificationStatus::Mismatch)
    {
        VerificationStatus::Mismatch
    } else if items
        .iter()
        .any(|item| item.status == VerificationStatus::Absent)
    {
        VerificationStatus::Absent
    } else if items
        .iter()
        .all(|item| item.status == VerificationStatus::Confirmed)
    {
        VerificationStatus::Confirmed
    } else {
        VerificationStatus::Unconfirmed
    }
}

fn report_reason(status: VerificationStatus) -> &'static str {
    match status {
        VerificationStatus::Confirmed => "every item matched the exact target and expected fields",
        VerificationStatus::Mismatch => "at least one field did not match",
        VerificationStatus::Absent => "at least one expected target was absent",
        _ => "verification was inconclusive",
    }
}

#[allow(clippy::too_many_arguments)]
fn complete_report(
    request: &VerificationRequest,
    pairing: Pairing,
    attempts: usize,
    retry_delays_ms: Vec<u64>,
    status: VerificationStatus,
    items: Vec<ItemResult>,
    reason: &str,
) -> VerificationReport {
    VerificationReport {
        status,
        visible: true,
        pairing,
        read_attempts: attempts,
        retry_delays_ms,
        write_retried: false,
        items,
        escalation: escalation(request, status),
        proof: None,
        reason: reason.into(),
    }
}

fn unverified_report(
    request: &VerificationRequest,
    pairing: Pairing,
    attempts: usize,
    retry_delays_ms: Vec<u64>,
    status: VerificationStatus,
    reason: &str,
) -> VerificationReport {
    complete_report(
        request,
        pairing,
        attempts,
        retry_delays_ms,
        status,
        Vec::new(),
        reason,
    )
}

fn escalation(
    request: &VerificationRequest,
    status: VerificationStatus,
) -> Option<EscalationLabel> {
    let task_type = request.task_type.as_ref()?;
    let confidence = request.confidence?;
    let correct = match status {
        VerificationStatus::Confirmed => true,
        VerificationStatus::Mismatch | VerificationStatus::Absent => false,
        VerificationStatus::Unconfirmed | VerificationStatus::Unknown => return None,
    };
    Some(EscalationLabel {
        task_type: task_type.clone(),
        confidence,
        correct,
    })
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalDisposition {
    Done,
    Blocked,
}

#[derive(Clone, Debug, Serialize)]
pub struct FinalReport {
    pub disposition: FinalDisposition,
    pub statuses: BTreeMap<String, VerificationStatus>,
    pub confirmed: usize,
    pub unconfirmed: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub duplicate_names: Vec<String>,
}

pub fn final_report(items: &[(String, VerificationReport)]) -> FinalReport {
    let mut names = std::collections::BTreeSet::new();
    let mut duplicate_names = std::collections::BTreeSet::new();
    for (name, _) in items {
        if !names.insert(name) {
            duplicate_names.insert(name.clone());
        }
    }
    let statuses: BTreeMap<_, _> = items
        .iter()
        .map(|(name, report)| (name.clone(), report.status))
        .collect();
    let confirmed = items
        .iter()
        .filter(|(_, report)| {
            report.status == VerificationStatus::Confirmed
                && report.visible
                && report.proof.as_ref().is_some_and(|proof| !proof.is_empty())
                && !report.items.is_empty()
                && report
                    .items
                    .iter()
                    .all(|item| item.status == VerificationStatus::Confirmed)
        })
        .count();
    let unconfirmed = items.len().saturating_sub(confirmed);
    FinalReport {
        disposition: if !items.is_empty() && unconfirmed == 0 && duplicate_names.is_empty() {
            FinalDisposition::Done
        } else {
            FinalDisposition::Blocked
        },
        statuses,
        confirmed,
        unconfirmed,
        duplicate_names: duplicate_names.into_iter().collect(),
    }
}

pub fn sign_report(report: &mut VerificationReport, key: &str) -> Result<(), VerifyError> {
    if key.trim().is_empty() {
        return Err(VerifyError::Policy("proof key cannot be empty".into()));
    }
    report.proof = None;
    let bytes =
        serde_json::to_vec(report).map_err(|error| VerifyError::Policy(error.to_string()))?;
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_bytes())
        .map_err(|error| VerifyError::Policy(error.to_string()))?;
    mac.update(&bytes);
    report.proof = Some(
        mac.finalize()
            .into_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    );
    Ok(())
}

pub fn verify_report(report: &VerificationReport, key: &str) -> Result<(), VerifyError> {
    let Some(expected) = &report.proof else {
        return Err(VerifyError::Policy(
            "report has no independent proof signature".into(),
        ));
    };
    let mut copy = report.clone();
    sign_report(&mut copy, key)?;
    if copy.proof.as_ref() != Some(expected) {
        return Err(VerifyError::Policy(
            "report proof signature does not match".into(),
        ));
    }
    Ok(())
}

pub fn final_report_verified(
    items: &[(String, VerificationReport)],
    key: &str,
) -> Result<FinalReport, VerifyError> {
    for (name, report) in items {
        verify_report(report, key)
            .map_err(|error| VerifyError::Policy(format!("{name}: {error}")))?;
    }
    Ok(final_report(items))
}

pub struct SequenceReader {
    observations: std::collections::VecDeque<ReadObservation>,
    pub pauses: Vec<u64>,
}

impl SequenceReader {
    pub fn new(observations: Vec<ReadObservation>) -> Self {
        Self {
            observations: observations.into(),
            pauses: Vec::new(),
        }
    }
}

impl ReadExecutor for SequenceReader {
    type Error = ReadError;

    fn read(&mut self, _request: &ReadRequest) -> Result<Value, ReadError> {
        match self.observations.pop_front() {
            Some(ReadObservation::Value(value)) => Ok(value),
            Some(ReadObservation::Error { error }) => Err(error),
            None => Err(ReadError::Timeout),
        }
    }

    fn pause(&mut self, delay_ms: u64) {
        self.pauses.push(delay_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn catalog() -> ToolCatalog {
        ToolCatalog {
            tools: vec![
                ToolDefinition {
                    name: "update_record".into(),
                    kind: ToolKind::Write,
                    observable: true,
                    inverse: Some("get_record".into()),
                    input_schema: json!({}),
                    output_schema: json!({}),
                    risk: "low".into(),
                },
                ToolDefinition {
                    name: "get_record".into(),
                    kind: ToolKind::Read,
                    observable: true,
                    inverse: None,
                    input_schema: json!({}),
                    output_schema: json!({}),
                    risk: "low".into(),
                },
            ],
        }
    }

    fn request() -> VerificationRequest {
        VerificationRequest {
            catalog: catalog(),
            event: WriteEvent {
                tool: "update_record".into(),
                input: json!({"target":{"id":"r1"},"fields":{"name":"Ada"}}),
                response: None,
            },
            observations: vec![],
            policy: CostPolicy::default(),
            task_type: None,
            confidence: None,
        }
    }

    #[test]
    fn wrong_target_is_not_confirmed() {
        let req = request();
        let mut reader = SequenceReader::new(vec![ReadObservation::Value(json!({
            "target":{"id":"other"},"fields":{"name":"Ada"}
        }))]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert_eq!(report.status, VerificationStatus::Absent);
    }

    #[test]
    fn partial_batch_reports_each_item() {
        let mut req = request();
        req.event.input = json!({"items":[
            {"target":{"id":"a"},"fields":{"name":"A"}},
            {"target":{"id":"b"},"fields":{"name":"B"}}
        ]});
        let mut reader = SequenceReader::new(vec![ReadObservation::Value(json!({"items":[
            {"target":{"id":"a"},"fields":{"name":"A"}},
            {"target":{"id":"b"},"fields":{"name":"wrong"}}
        ]}))]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert_eq!(report.status, VerificationStatus::Mismatch);
        assert_eq!(report.items[0].status, VerificationStatus::Confirmed);
        assert_eq!(report.items[1].mismatched_fields, vec!["name"]);
    }

    #[test]
    fn heuristic_inverse_ambiguity_is_visible() {
        let mut req = request();
        req.catalog.tools[0].inverse = None;
        req.catalog.tools.push(ToolDefinition {
            name: "lookup_record".into(),
            kind: ToolKind::Read,
            observable: true,
            inverse: None,
            input_schema: json!({}),
            output_schema: json!({}),
            risk: "low".into(),
        });
        assert_eq!(
            req.catalog.pair("update_record").confidence,
            MatchConfidence::Ambiguous
        );
    }

    #[test]
    fn unique_heuristic_inverse_reports_heuristic_confidence() {
        let mut req = request();
        req.catalog.tools[0].inverse = None;
        req.catalog.tools.remove(1);
        req.catalog.tools.push(ToolDefinition {
            name: "fetch_record".into(),
            kind: ToolKind::Read,
            observable: true,
            inverse: None,
            input_schema: json!({"properties":{"target":{}}}),
            output_schema: json!({"properties":{"target":{}}}),
            risk: "low".into(),
        });
        req.catalog.tools[0].input_schema = json!({"properties":{"target":{}}});
        let pairing = req.catalog.pair("update_record");
        assert_eq!(pairing.confidence, MatchConfidence::Heuristic);
        assert_eq!(pairing.read.as_deref(), Some("fetch_record"));
    }

    #[test]
    fn unreadable_external_send_stays_unconfirmed() {
        let mut req = request();
        req.catalog.tools[0].kind = ToolKind::Send;
        req.catalog.tools[1].observable = false;
        req.event.tool = "send_email".into();
        req.catalog.tools[0].name = "send_email".into();
        let mut reader = SequenceReader::new(vec![]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert_eq!(report.status, VerificationStatus::Unconfirmed);
        assert_eq!(report.read_attempts, 0);
        assert!(report.escalation.is_none());
    }

    #[test]
    fn lost_write_response_never_retries_write() {
        let req = request();
        let mut reader = SequenceReader::new(vec![ReadObservation::Value(json!({
            "target":{"id":"r1"},"fields":{"name":"Ada"}
        }))]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert!(req.event.response.is_none());
        assert!(!report.write_retried);
        assert_eq!(report.status, VerificationStatus::Confirmed);
    }

    #[test]
    fn timeout_retries_are_bounded_and_read_only() {
        let req = request();
        let mut reader = SequenceReader::new(vec![
            ReadObservation::Error {
                error: ReadError::Timeout,
            },
            ReadObservation::Value(json!({
                "target":{"id":"r1"},"fields":{"name":"Ada"}
            })),
        ]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert_eq!(report.read_attempts, 2);
        assert_eq!(reader.pauses, vec![250]);
        assert!(!report.write_retried);
    }

    #[test]
    fn terminal_read_failure_is_never_retried() {
        let req = request();
        let mut reader = SequenceReader::new(vec![
            ReadObservation::Error {
                error: ReadError::Failed,
            },
            ReadObservation::Value(json!({
                "target":{"id":"r1"},"fields":{"name":"Ada"}
            })),
        ]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert_eq!(report.status, VerificationStatus::Unconfirmed);
        assert_eq!(report.read_attempts, 1);
        assert!(reader.pauses.is_empty());
    }

    #[test]
    fn absent_write_target_remains_unconfirmed() {
        let mut req = request();
        req.event.input = json!({"fields":{"name":"Ada"}});
        let mut reader = SequenceReader::new(vec![ReadObservation::Value(json!({
            "target":{"id":"r1"},"fields":{"name":"Ada"}
        }))]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert_eq!(report.status, VerificationStatus::Unconfirmed);
        assert_eq!(report.items.len(), 1);
    }

    #[test]
    fn risk_policy_can_block_readback() {
        let mut req = request();
        req.policy.allowed_risks = vec!["high".into()];
        let mut reader = SequenceReader::new(vec![]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert_eq!(report.status, VerificationStatus::Unknown);
        assert_eq!(report.read_attempts, 0);
    }

    #[test]
    fn per_risk_cost_limit_caps_reads() {
        let mut req = request();
        req.policy.max_read_attempts = 3;
        req.policy.risk_limits.insert(
            "low".into(),
            RiskLimit {
                max_read_attempts: Some(1),
                retry_delay_ms: Some(500),
                max_reads: None,
            },
        );
        let mut reader = SequenceReader::new(vec![
            ReadObservation::Error {
                error: ReadError::Timeout,
            },
            ReadObservation::Value(json!({
                "target":{"id":"r1"},"fields":{"name":"Ada"}
            })),
        ]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert_eq!(report.status, VerificationStatus::Unconfirmed);
        assert_eq!(report.read_attempts, 1);
        assert!(reader.pauses.is_empty());
    }

    #[test]
    fn empty_final_input_is_blocked() {
        let report = final_report(&[]);
        assert_eq!(report.disposition, FinalDisposition::Blocked);
        assert_eq!(report.confirmed, 0);
        assert_eq!(report.unconfirmed, 0);
    }

    #[test]
    fn escalation_label_is_only_emitted_for_conclusive_results() {
        let mut req = request();
        req.task_type = Some("record-update".into());
        req.confidence = Some(0.8);
        let mut reader = SequenceReader::new(vec![ReadObservation::Value(json!({
            "target":{"id":"other"},"fields":{"name":"Ada"}
        }))]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        let label = report.escalation.unwrap();
        assert!(!label.correct);
        assert_eq!(label.task_type, "record-update");
        assert_eq!(label.confidence, 0.8);
    }
}
