//! Conservative verification of externally visible tool effects.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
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
        let mut names = std::collections::BTreeSet::new();
        for tool in tools {
            let name = tool
                .get("name")
                .and_then(Value::as_str)
                .ok_or("MCP tool missing name")?;
            if name.trim().is_empty() {
                return Err("MCP tool name cannot be empty".into());
            }
            if !names.insert(name) {
                return Err(format!("MCP tools/list contains duplicate tool {name:?}"));
            }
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
        if !matches!(tool.kind, ToolKind::Write | ToolKind::Send) {
            return Pairing::unknown(write);
        }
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
        if tool.kind == ToolKind::Send {
            return Pairing::unknown(write);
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

fn heuristic_score(write: &ToolDefinition, read: &ToolDefinition) -> usize {
    const WRITE_VERBS: &[&str] = &[
        "create", "update", "set", "write", "edit", "delete", "remove", "patch", "put", "send",
    ];
    const READ_VERBS: &[&str] = &[
        "get", "read", "fetch", "find", "lookup", "list", "query", "search", "inspect",
    ];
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
    if write_target.len() != read_target.len()
        || !write_target
            .iter()
            .any(|word| read_target.iter().any(|other| other == word))
        || !write_target
            .iter()
            .all(|word| read_target.iter().any(|other| other == word))
        || !schemas_compatible_for_target(&write.input_schema, &read.input_schema)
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
    let shared_schema = matching_target_keys(&write.input_schema, &read.input_schema);
    score + shared_schema
}

fn target_schema(schema: &Value) -> Option<&Value> {
    let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
        return schema.is_object().then_some(schema);
    };
    properties
        .get("target")
        .or_else(|| {
            properties
                .get("targets")
                .and_then(|schema| schema.get("items"))
        })
        .or(Some(schema))
}

fn schemas_compatible_for_target(write_schema: &Value, read_schema: &Value) -> bool {
    let Some(write_target) = target_schema(write_schema) else {
        return false;
    };
    let Some(read_target) = target_schema(read_schema) else {
        return false;
    };
    let write_properties = write_target.get("properties").and_then(Value::as_object);
    let read_properties = read_target.get("properties").and_then(Value::as_object);
    match (write_properties, read_properties) {
        (Some(left), Some(right)) => left.keys().any(|key| {
            right.get(key).is_some_and(|right_schema| {
                schemas_accept_same_type(left.get(key).expect("key came from map"), right_schema)
            })
        }),
        _ => false,
    }
}

fn matching_target_keys(write_schema: &Value, read_schema: &Value) -> usize {
    let Some(write_target) = target_schema(write_schema) else {
        return 0;
    };
    let Some(read_target) = target_schema(read_schema) else {
        return 0;
    };
    let Some(write_properties) = write_target.get("properties").and_then(Value::as_object) else {
        return 0;
    };
    let Some(read_properties) = read_target.get("properties").and_then(Value::as_object) else {
        return 0;
    };
    write_properties
        .iter()
        .filter(|(key, schema)| {
            read_properties
                .get(*key)
                .is_some_and(|read_schema| schemas_accept_same_type(schema, read_schema))
        })
        .count()
}

fn schemas_accept_same_type(left: &Value, right: &Value) -> bool {
    match (
        left.get("type").and_then(Value::as_str),
        right.get("type").and_then(Value::as_str),
    ) {
        (Some(left), Some(right)) => left == right,
        (None, None) => true,
        _ => false,
    }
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
    #[serde(default)]
    pub require_prediction: bool,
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
            require_prediction: false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WriteEvent {
    #[serde(default)]
    pub action_id: Option<String>,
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
    #[serde(default)]
    pub prediction: Option<SignedPrediction>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PredictionRequest {
    pub action_id: String,
    pub tool: String,
    pub expected_input: Value,
    #[serde(default)]
    pub task_type: Option<String>,
    #[serde(default)]
    pub confidence: Option<f64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SignedPrediction {
    pub prediction_id: String,
    pub action_id: String,
    pub tool: String,
    pub expected_input: Value,
    #[serde(default)]
    pub task_type: Option<String>,
    #[serde(default)]
    pub confidence: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub field_differences: Vec<FieldDifference>,
    pub message: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FieldDifference {
    pub target: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub expected: Value,
    pub observed: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CorrectionSignal {
    pub prediction_id: String,
    pub action_id: String,
    pub status: VerificationStatus,
    pub details: Vec<FieldDifference>,
    pub requires_correction: bool,
    pub auto_corrected: bool,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prediction_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correction: Option<CorrectionSignal>,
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

pub fn capture_prediction(
    request: &PredictionRequest,
    key: &str,
) -> Result<SignedPrediction, VerifyError> {
    validate_prediction_request(request)?;
    validate_key(key)?;
    let mut prediction = SignedPrediction {
        prediction_id: String::new(),
        action_id: request.action_id.clone(),
        tool: request.tool.clone(),
        expected_input: request.expected_input.clone(),
        task_type: request.task_type.clone(),
        confidence: request.confidence,
        proof: None,
    };
    prediction.prediction_id = prediction_id(&prediction)?;
    sign_prediction(&mut prediction, key)?;
    Ok(prediction)
}

pub fn verify_prediction(prediction: &SignedPrediction, key: &str) -> Result<(), VerifyError> {
    validate_key(key)?;
    validate_prediction_request(&PredictionRequest {
        action_id: prediction.action_id.clone(),
        tool: prediction.tool.clone(),
        expected_input: prediction.expected_input.clone(),
        task_type: prediction.task_type.clone(),
        confidence: prediction.confidence,
    })?;
    if prediction.prediction_id != prediction_id(prediction)? {
        return Err(VerifyError::Policy(
            "prediction_id does not match prediction content".into(),
        ));
    }
    let Some(expected) = &prediction.proof else {
        return Err(VerifyError::Policy("prediction has no signature".into()));
    };
    let mut copy = prediction.clone();
    copy.proof = None;
    let bytes =
        serde_json::to_vec(&copy).map_err(|error| VerifyError::Policy(error.to_string()))?;
    if !signature_matches(&bytes, key, expected)? {
        return Err(VerifyError::Policy(
            "prediction signature does not match".into(),
        ));
    }
    Ok(())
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
    if request.prediction.is_some() {
        return Err(VerifyError::Policy(
            "signed predictions require verify_with_prediction".into(),
        ));
    }
    if request.policy.require_prediction {
        return Err(VerifyError::Policy(
            "policy requires a signed pre-tool prediction".into(),
        ));
    }
    verify_unbound_with(verifier, reader, request)
}

pub fn verify_with_prediction<V: IndependentVerifier, R: ReadExecutor>(
    verifier: &V,
    reader: &mut R,
    request: &VerificationRequest,
    key: &str,
) -> Result<VerificationReport, VerifyError> {
    let Some(prediction) = request.prediction.as_ref() else {
        return if request.policy.require_prediction {
            Err(VerifyError::Policy(
                "policy requires a signed pre-tool prediction".into(),
            ))
        } else {
            verify_unbound_with(verifier, reader, request)
        };
    };
    verify_prediction(prediction, key)?;
    if request.event.action_id.as_deref() != Some(prediction.action_id.as_str()) {
        return Err(VerifyError::Policy(
            "post-tool action_id does not match prediction".into(),
        ));
    }
    if request.event.tool != prediction.tool {
        return Err(VerifyError::Policy(
            "post-tool tool does not match prediction".into(),
        ));
    }
    if request.event.input != prediction.expected_input {
        return Err(VerifyError::Policy(
            "post-tool input does not exactly match predicted input".into(),
        ));
    }

    let mut bound_request = request.clone();
    bound_request.task_type = prediction.task_type.clone();
    bound_request.confidence = prediction.confidence;
    let mut report = verify_unbound_with(verifier, reader, &bound_request)?;
    report.prediction_id = Some(prediction.prediction_id.clone());
    report.correction = correction_signal(prediction, &report);
    Ok(report)
}

fn verify_unbound_with<V: IndependentVerifier, R: ReadExecutor>(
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
            "send observability was not explicitly declared",
        ));
    }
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

    let read_target = match target_for_read(
        &request.event.input,
        &read_definition.input_schema,
        pairing.confidence,
    ) {
        Ok(target) => target,
        Err(reason) => {
            return Ok(unverified_report(
                request,
                pairing,
                0,
                retry_delays_ms,
                VerificationStatus::Unknown,
                &reason,
            ));
        }
    };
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
    let items = if status == VerificationStatus::Absent {
        verifier.verify(&request.event.input, &serde_json::json!({"items": []}))
    } else {
        Vec::new()
    };
    Ok(complete_report(
        request,
        pairing,
        attempts,
        retry_delays_ms,
        status,
        items,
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
                        field_differences: Vec::new(),
                        message: "expected item has no exact target".into(),
                    };
                };
                let found = observed_items
                    .iter()
                    .find(|item| item.get("target") == Some(&expected_target));
                let Some(observed_item) = found else {
                    return ItemResult {
                        target: expected_target.clone(),
                        status: VerificationStatus::Absent,
                        mismatched_fields: Vec::new(),
                        field_differences: vec![FieldDifference {
                            target: expected_target.clone(),
                            field: None,
                            expected: expected_item.clone(),
                            observed: Value::Null,
                        }],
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
                        field_differences: Vec::new(),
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
                let mut field_differences = Vec::new();
                for (field, value) in expected_fields {
                    if observed_fields.get(&field) != Some(&value) {
                        mismatched_fields.push(field.clone());
                        field_differences.push(FieldDifference {
                            target: expected_target.clone(),
                            field: Some(field.clone()),
                            expected: value,
                            observed: observed_fields.get(&field).cloned().unwrap_or(Value::Null),
                        });
                    }
                }
                mismatched_fields.sort();
                field_differences.sort_by(|left, right| left.field.cmp(&right.field));
                if mismatched_fields.is_empty() {
                    ItemResult {
                        target: expected_target,
                        status: VerificationStatus::Confirmed,
                        mismatched_fields,
                        field_differences,
                        message: "target and all expected fields match".into(),
                    }
                } else {
                    ItemResult {
                        target: expected_target,
                        status: VerificationStatus::Mismatch,
                        mismatched_fields,
                        field_differences,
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

fn target_for_read(
    input: &Value,
    read_schema: &Value,
    confidence: MatchConfidence,
) -> Result<Value, String> {
    if let Some(items) = input.get("items") {
        let items = items
            .as_array()
            .ok_or_else(|| "batch input items must be an array".to_owned())?;
        if items.is_empty() {
            return Err("batch input requires at least one item".into());
        }
        let mut targets = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            targets.push(
                item.get("target")
                    .cloned()
                    .ok_or_else(|| format!("batch item {index} has no exact target"))?,
            );
        }
        return map_batch_targets_to_schema(&targets, read_schema, confidence);
    }
    let target = input
        .get("target")
        .cloned()
        .ok_or_else(|| "write input has no exact target".to_owned())?;
    map_target_to_schema(&target, read_schema, confidence)
}

fn map_batch_targets_to_schema(
    targets: &[Value],
    schema: &Value,
    confidence: MatchConfidence,
) -> Result<Value, String> {
    let values = targets
        .iter()
        .map(|target| map_target_value(target, schema, confidence))
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(arguments) = read_targets_argument(&values, schema) {
        return Ok(arguments);
    }
    if confidence == MatchConfidence::Heuristic || schema_is_constrained(schema) {
        return Err(
            "the selected read inverse cannot map the batch targets to its input schema".into(),
        );
    }
    Ok(Value::Array(values))
}

fn map_target_to_schema(
    target: &Value,
    schema: &Value,
    confidence: MatchConfidence,
) -> Result<Value, String> {
    if let Some(arguments) = read_target_argument(target, schema) {
        return Ok(arguments);
    }
    if confidence == MatchConfidence::Heuristic || schema_is_constrained(schema) {
        return Err("the selected read inverse cannot map the target to its input schema".into());
    }
    Ok(target.clone())
}

fn map_target_value(
    target: &Value,
    schema: &Value,
    confidence: MatchConfidence,
) -> Result<Value, String> {
    if let Some(target) = read_target_schema(schema)
        .and_then(|target_schema| map_object_to_schema(target, target_schema))
    {
        return Ok(target);
    }
    if confidence == MatchConfidence::Heuristic || schema_is_constrained(schema) {
        Err("batch target is incompatible with the selected read schema".into())
    } else {
        Ok(target.clone())
    }
}

fn read_target_argument(target: &Value, schema: &Value) -> Option<Value> {
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        if let Some(target_schema) = properties.get("target") {
            let mapped = map_object_to_schema(target, target_schema)?;
            return Some(serde_json::json!({"target":mapped}));
        }
    }
    let mapped = map_object_to_schema(target, schema)?;
    Some(mapped)
}

fn read_targets_argument(targets: &[Value], schema: &Value) -> Option<Value> {
    let properties = schema.get("properties")?.as_object()?;
    let item_schema = properties
        .get("targets")
        .and_then(|targets| targets.get("items"))?;
    if targets
        .iter()
        .any(|target| !schema_accepts(target, item_schema))
    {
        return None;
    }
    Some(serde_json::json!({"targets":targets}))
}

fn read_target_schema(schema: &Value) -> Option<&Value> {
    let properties = schema.get("properties").and_then(Value::as_object)?;
    properties.get("target").or_else(|| {
        properties
            .get("targets")
            .and_then(|targets| targets.get("items"))
    })
}

fn schema_is_constrained(schema: &Value) -> bool {
    schema
        .get("properties")
        .and_then(Value::as_object)
        .is_some_and(|properties| !properties.is_empty())
        || schema
            .get("required")
            .and_then(Value::as_array)
            .is_some_and(|required| !required.is_empty())
}

fn map_object_to_schema(target: &Value, schema: &Value) -> Option<Value> {
    if schema.as_object().is_some_and(serde_json::Map::is_empty) {
        return Some(target.clone());
    }
    let target = target.as_object()?;
    let properties = schema.get("properties")?.as_object()?;
    let mut mapped = serde_json::Map::new();
    for key in properties.keys() {
        if let Some(value) = target.get(key) {
            mapped.insert(key.clone(), value.clone());
        }
    }
    if mapped.is_empty() {
        return None;
    }
    let mapped = Value::Object(mapped);
    schema_accepts(&mapped, schema).then_some(mapped)
}

fn schema_accepts(value: &Value, schema: &Value) -> bool {
    if let Some(expected_type) = schema.get("type").and_then(Value::as_str) {
        let matches_type = match expected_type {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "number" => value.is_number(),
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "boolean" => value.is_boolean(),
            "null" => value.is_null(),
            _ => true,
        };
        if !matches_type {
            return false;
        }
    }
    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        let Some(object) = value.as_object() else {
            return false;
        };
        if required
            .iter()
            .filter_map(Value::as_str)
            .any(|key| !object.contains_key(key))
        {
            return false;
        }
    }
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        let Some(object) = value.as_object() else {
            return false;
        };
        for (key, value) in object {
            if let Some(property_schema) = properties.get(key) {
                if !schema_accepts(value, property_schema) {
                    return false;
                }
            } else if schema.get("additionalProperties") == Some(&Value::Bool(false)) {
                return false;
            }
        }
    }
    true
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
        prediction_id: None,
        correction: None,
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
    validate_key(key)?;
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
    copy.proof = None;
    let bytes =
        serde_json::to_vec(&copy).map_err(|error| VerifyError::Policy(error.to_string()))?;
    if !signature_matches(&bytes, key, expected)? {
        return Err(VerifyError::Policy(
            "report proof signature does not match".into(),
        ));
    }
    Ok(())
}

fn validate_key(key: &str) -> Result<(), VerifyError> {
    if key.trim().is_empty() {
        return Err(VerifyError::Policy("proof key cannot be empty".into()));
    }
    Ok(())
}

fn signature_matches(payload: &[u8], key: &str, encoded: &str) -> Result<bool, VerifyError> {
    validate_key(key)?;
    if encoded.len() != 64 || !encoded.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(false);
    }
    let bytes = (0..32)
        .map(|index| {
            let offset = index * 2;
            u8::from_str_radix(&encoded[offset..offset + 2], 16)
                .expect("validated hexadecimal signature")
        })
        .collect::<Vec<_>>();
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_bytes())
        .map_err(|error| VerifyError::Policy(error.to_string()))?;
    mac.update(payload);
    Ok(mac.verify_slice(&bytes).is_ok())
}

fn validate_prediction_request(request: &PredictionRequest) -> Result<(), VerifyError> {
    if request.action_id.trim().is_empty() {
        return Err(VerifyError::Policy("action_id cannot be empty".into()));
    }
    if request.tool.trim().is_empty() {
        return Err(VerifyError::Policy("tool cannot be empty".into()));
    }
    if request
        .task_type
        .as_ref()
        .is_some_and(|value| value.trim().is_empty())
    {
        return Err(VerifyError::Policy("task_type cannot be empty".into()));
    }
    if request
        .confidence
        .is_some_and(|value| !value.is_finite() || !(0.0..=1.0).contains(&value))
    {
        return Err(VerifyError::Policy(
            "confidence must be between zero and one".into(),
        ));
    }
    let items = expected_items(&request.expected_input);
    if items.is_empty() {
        return Err(VerifyError::Policy(
            "predicted input requires at least one item".into(),
        ));
    }
    for item in items {
        if item.get("target").is_none() {
            return Err(VerifyError::Policy(
                "predicted input item requires an exact target".into(),
            ));
        }
        if item
            .get("fields")
            .and_then(Value::as_object)
            .is_none_or(|fields| fields.is_empty())
        {
            return Err(VerifyError::Policy(
                "predicted input item requires at least one expected field".into(),
            ));
        }
    }
    Ok(())
}

fn prediction_id(prediction: &SignedPrediction) -> Result<String, VerifyError> {
    let mut canonical = prediction.clone();
    canonical.prediction_id.clear();
    canonical.proof = None;
    let bytes =
        serde_json::to_vec(&canonical).map_err(|error| VerifyError::Policy(error.to_string()))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn sign_prediction(prediction: &mut SignedPrediction, key: &str) -> Result<(), VerifyError> {
    validate_key(key)?;
    prediction.proof = None;
    let bytes =
        serde_json::to_vec(prediction).map_err(|error| VerifyError::Policy(error.to_string()))?;
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_bytes())
        .map_err(|error| VerifyError::Policy(error.to_string()))?;
    mac.update(&bytes);
    prediction.proof = Some(
        mac.finalize()
            .into_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    );
    Ok(())
}

fn correction_signal(
    prediction: &SignedPrediction,
    report: &VerificationReport,
) -> Option<CorrectionSignal> {
    if !matches!(
        report.status,
        VerificationStatus::Mismatch | VerificationStatus::Absent
    ) {
        return None;
    }
    let mut details: Vec<_> = report
        .items
        .iter()
        .flat_map(|item| item.field_differences.clone())
        .collect();
    if details.is_empty() {
        details = expected_items(&prediction.expected_input)
            .into_iter()
            .filter_map(|item| {
                Some(FieldDifference {
                    target: item.get("target")?.clone(),
                    field: None,
                    expected: item.clone(),
                    observed: Value::Null,
                })
            })
            .collect();
    }
    Some(CorrectionSignal {
        prediction_id: prediction.prediction_id.clone(),
        action_id: prediction.action_id.clone(),
        status: report.status,
        details,
        requires_correction: true,
        auto_corrected: false,
    })
}

pub fn final_report_verified(
    items: &[(String, VerificationReport)],
    key: &str,
) -> Result<FinalReport, VerifyError> {
    let mut prediction_ids = std::collections::BTreeSet::new();
    for (name, report) in items {
        verify_report(report, key)
            .map_err(|error| VerifyError::Policy(format!("{name}: {error}")))?;
        if let Some(prediction_id) = &report.prediction_id {
            if !prediction_ids.insert(prediction_id) {
                return Err(VerifyError::Policy(format!(
                    "prediction receipt replayed in {name}: {prediction_id}"
                )));
            }
        }
    }
    Ok(final_report(items))
}

pub struct SequenceReader {
    observations: std::collections::VecDeque<ReadObservation>,
    pub pauses: Vec<u64>,
    pub requests: Vec<ReadRequest>,
}

impl SequenceReader {
    pub fn new(observations: Vec<ReadObservation>) -> Self {
        Self {
            observations: observations.into(),
            pauses: Vec::new(),
            requests: Vec::new(),
        }
    }
}

impl ReadExecutor for SequenceReader {
    type Error = ReadError;

    fn read(&mut self, request: &ReadRequest) -> Result<Value, ReadError> {
        self.requests.push(request.clone());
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
                action_id: None,
                tool: "update_record".into(),
                input: json!({"target":{"id":"r1"},"fields":{"name":"Ada"}}),
                response: None,
            },
            observations: vec![],
            policy: CostPolicy::default(),
            task_type: None,
            confidence: None,
            prediction: None,
        }
    }

    fn prediction_request() -> PredictionRequest {
        PredictionRequest {
            action_id: "action-1".into(),
            tool: "update_record".into(),
            expected_input: json!({"target":{"id":"r1"},"fields":{"name":"Ada"}}),
            task_type: Some("record-update".into()),
            confidence: Some(0.8),
        }
    }

    struct NoRead;

    impl ReadExecutor for NoRead {
        type Error = ReadError;

        fn read(&mut self, _request: &ReadRequest) -> Result<Value, ReadError> {
            panic!("independent read ran before prediction binding succeeded");
        }

        fn pause(&mut self, _delay_ms: u64) {}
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
    fn declared_read_maps_target_to_schema_arguments() {
        let mut req = request();
        req.catalog.tools[1].input_schema = json!({
            "type":"object",
            "properties":{
                "target":{
                    "type":"object",
                    "properties":{"id":{"type":"string"}},
                    "required":["id"],
                    "additionalProperties":false
                }
            },
            "required":["target"],
            "additionalProperties":false
        });
        req.event.input["target"]["tenant"] = json!("north");
        let mut reader = SequenceReader::new(vec![ReadObservation::Value(req.event.input.clone())]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert_eq!(report.status, VerificationStatus::Confirmed);
        assert_eq!(reader.requests[0].target, json!({"target":{"id":"r1"}}));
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
    fn partial_batch_readback_reports_missing_item_as_absent() {
        let mut req = request();
        req.event.input = json!({"items":[
            {"target":{"id":"a"},"fields":{"name":"A"}},
            {"target":{"id":"b"},"fields":{"name":"B"}}
        ]});
        let mut reader = SequenceReader::new(vec![ReadObservation::Value(json!({"items":[
            {"target":{"id":"a"},"fields":{"name":"A"}}
        ]}))]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert_eq!(report.status, VerificationStatus::Absent);
        assert_eq!(report.items.len(), 2);
        assert_eq!(report.items[0].status, VerificationStatus::Confirmed);
        assert_eq!(report.items[1].status, VerificationStatus::Absent);
    }

    #[test]
    fn heuristic_target_value_mismatch_does_not_call_read() {
        let mut req = request();
        req.catalog.tools[0].inverse = None;
        req.catalog.tools[0].input_schema = json!({
            "type":"object",
            "properties":{"target":{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}}
        });
        req.catalog.tools[1].input_schema = json!({
            "type":"object",
            "properties":{"id":{"type":"string"}},
            "required":["id"]
        });
        req.event.input = json!({"target":{"record_id":"r1"},"fields":{"name":"Ada"}});
        let mut reader = SequenceReader::new(vec![]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert_eq!(report.status, VerificationStatus::Unknown);
        assert_eq!(report.read_attempts, 0);
        assert!(report.reason.contains("cannot map the target"));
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
            input_schema: json!({"properties":{"id":{"type":"string"}}}),
            output_schema: json!({}),
            risk: "low".into(),
        });
        req.catalog.tools[0].input_schema =
            json!({"properties":{"target":{"properties":{"id":{"type":"string"}}}}});
        req.catalog.tools[1].input_schema = json!({"properties":{"id":{"type":"string"}}});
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
            input_schema: json!({"properties":{"id":{"type":"string"}}}),
            output_schema: json!({"properties":{"target":{}}}),
            risk: "low".into(),
        });
        req.catalog.tools[0].input_schema =
            json!({"properties":{"target":{"properties":{"id":{"type":"string"}}}}});
        let pairing = req.catalog.pair("update_record");
        assert_eq!(pairing.confidence, MatchConfidence::Heuristic);
        assert_eq!(pairing.read.as_deref(), Some("fetch_record"));
    }

    #[test]
    fn wrong_semantic_inverse_falls_back_to_unknown() {
        let mut req = request();
        req.catalog.tools[0].inverse = None;
        req.catalog.tools[1].name = "get_profile".into();
        req.event.tool = "update_record".into();
        let mut reader = SequenceReader::new(vec![]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert_eq!(report.status, VerificationStatus::Unknown);
        assert_eq!(report.pairing.confidence, MatchConfidence::None);
        assert_eq!(report.read_attempts, 0);
    }

    #[test]
    fn heuristic_target_schema_mismatch_refuses_pairing() {
        let mut req = request();
        req.catalog.tools[0].inverse = None;
        req.catalog.tools[0].input_schema = json!({
            "type":"object",
            "properties":{"target":{"type":"object","properties":{"record_id":{"type":"string"}}}}
        });
        req.catalog.tools[1].input_schema = json!({
            "type":"object",
            "properties":{"id":{"type":"string"}}
        });
        let pairing = req.catalog.pair("update_record");
        assert_eq!(pairing.confidence, MatchConfidence::None);
        assert!(pairing.read.is_none());
    }

    #[test]
    fn missing_target_schema_falls_back_to_unknown() {
        let mut req = request();
        req.catalog.tools[0].inverse = None;
        let mut reader = SequenceReader::new(vec![]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert_eq!(report.pairing.confidence, MatchConfidence::None);
        assert_eq!(report.status, VerificationStatus::Unknown);
        assert_eq!(report.read_attempts, 0);
    }

    #[test]
    fn send_needs_declared_inverse_and_explicit_observability() {
        let mut req = request();
        req.catalog.tools[0].kind = ToolKind::Send;
        req.catalog.tools[0].name = "send_email".into();
        req.catalog.tools[0].inverse = None;
        req.event.tool = "send_email".into();
        assert_eq!(
            req.catalog.pair("send_email").confidence,
            MatchConfidence::None
        );

        req.catalog.tools[0].inverse = Some("get_record".into());
        req.catalog.tools[0].observable = false;
        let mut reader = SequenceReader::new(vec![]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert_eq!(report.status, VerificationStatus::Unconfirmed);
        assert_eq!(report.read_attempts, 0);
        assert!(report.reason.contains("explicitly declared"));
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
    fn absent_write_target_falls_back_to_unknown_without_reading() {
        let mut req = request();
        req.event.input = json!({"fields":{"name":"Ada"}});
        let mut reader = SequenceReader::new(vec![ReadObservation::Value(json!({
            "target":{"id":"r1"},"fields":{"name":"Ada"}
        }))]);
        let report = verify_with(&ExactVerifier, &mut reader, &req).unwrap();
        assert_eq!(report.status, VerificationStatus::Unknown);
        assert!(report.items.is_empty());
        assert_eq!(report.read_attempts, 0);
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

    #[test]
    fn signed_prediction_binds_pre_and_post_action() {
        let key = "host-only-key";
        let prediction = capture_prediction(&prediction_request(), key).unwrap();
        let mut req = request();
        req.event.action_id = Some(prediction.action_id.clone());
        req.prediction = Some(prediction.clone());
        let mut reader = SequenceReader::new(vec![ReadObservation::Value(req.event.input.clone())]);
        let report = verify_with_prediction(&ExactVerifier, &mut reader, &req, key).unwrap();
        assert_eq!(report.status, VerificationStatus::Confirmed);
        assert_eq!(report.prediction_id, Some(prediction.prediction_id));
        assert!(report.correction.is_none());
    }

    #[test]
    fn tampered_prediction_is_rejected_before_read() {
        let key = "host-only-key";
        let mut prediction = capture_prediction(&prediction_request(), key).unwrap();
        prediction.proof = Some("00".into());
        let mut req = request();
        req.event.action_id = Some(prediction.action_id.clone());
        req.prediction = Some(prediction);
        let error = verify_with_prediction(&ExactVerifier, &mut NoRead, &req, key).unwrap_err();
        assert!(error.to_string().contains("signature does not match"));
    }

    #[test]
    fn changed_post_action_is_rejected_before_read() {
        let key = "host-only-key";
        let prediction = capture_prediction(&prediction_request(), key).unwrap();
        let mut req = request();
        req.event.action_id = Some("different-action".into());
        req.prediction = Some(prediction);
        let error = verify_with_prediction(&ExactVerifier, &mut NoRead, &req, key).unwrap_err();
        assert!(error.to_string().contains("action_id does not match"));
    }

    #[test]
    fn changed_post_input_is_rejected_before_read() {
        let key = "host-only-key";
        let prediction = capture_prediction(&prediction_request(), key).unwrap();
        let mut req = request();
        req.event.action_id = Some(prediction.action_id.clone());
        req.event.input["fields"]["name"] = json!("Grace");
        req.prediction = Some(prediction);
        let error = verify_with_prediction(&ExactVerifier, &mut NoRead, &req, key).unwrap_err();
        assert!(error.to_string().contains("input does not exactly match"));
    }

    #[test]
    fn required_prediction_cannot_be_skipped() {
        let mut req = request();
        req.policy.require_prediction = true;
        let error = verify_with_prediction(&ExactVerifier, &mut NoRead, &req, "key").unwrap_err();
        assert!(error
            .to_string()
            .contains("requires a signed pre-tool prediction"));
    }

    #[test]
    fn mismatch_emits_non_correcting_expected_observed_signal() {
        let key = "host-only-key";
        let prediction = capture_prediction(&prediction_request(), key).unwrap();
        let mut req = request();
        req.event.action_id = Some(prediction.action_id.clone());
        req.prediction = Some(prediction);
        let mut reader = SequenceReader::new(vec![ReadObservation::Value(json!({
            "target":{"id":"r1"},"fields":{"name":"Grace"}
        }))]);
        let report = verify_with_prediction(&ExactVerifier, &mut reader, &req, key).unwrap();
        assert_eq!(report.status, VerificationStatus::Mismatch);
        let correction = report.correction.unwrap();
        assert!(correction.requires_correction);
        assert!(!correction.auto_corrected);
        assert_eq!(correction.details[0].field.as_deref(), Some("name"));
        assert_eq!(correction.details[0].expected, json!("Ada"));
        assert_eq!(correction.details[0].observed, json!("Grace"));
    }

    #[test]
    fn conclusive_absence_emits_target_correction_detail() {
        let key = "host-only-key";
        let prediction = capture_prediction(&prediction_request(), key).unwrap();
        let mut req = request();
        req.event.action_id = Some(prediction.action_id.clone());
        req.prediction = Some(prediction);
        let mut reader = SequenceReader::new(vec![ReadObservation::Error {
            error: ReadError::NotFound,
        }]);
        let report = verify_with_prediction(&ExactVerifier, &mut reader, &req, key).unwrap();
        assert_eq!(report.status, VerificationStatus::Absent);
        let correction = report.correction.unwrap();
        assert_eq!(correction.details.len(), 1);
        assert_eq!(correction.details[0].field, None);
        assert_eq!(
            correction.details[0].expected,
            json!({"target":{"id":"r1"},"fields":{"name":"Ada"}})
        );
        assert_eq!(correction.details[0].observed, Value::Null);
        assert!(!correction.auto_corrected);
    }
}
