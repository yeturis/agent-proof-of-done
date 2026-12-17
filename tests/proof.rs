use agent_proof_of_done::*;
use serde_json::json;

fn request() -> VerificationRequest {
    VerificationRequest {
        catalog: ToolCatalog {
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
        },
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

fn confirmed() -> VerificationReport {
    let mut reader = SequenceReader::new(vec![ReadObservation::Value(
        json!({"target":{"id":"r1"},"fields":{"name":"Ada"}}),
    )]);
    verify_with(&ExactVerifier, &mut reader, &request()).unwrap()
}

#[test]
fn final_rejects_unsigned_and_tampered_confirmation() {
    let mut report = confirmed();
    assert_eq!(
        final_report(&[("r".into(), report.clone())]).disposition,
        FinalDisposition::Blocked
    );
    assert!(final_report_verified(&[("r".into(), report.clone())], "key").is_err());
    sign_report(&mut report, "key").unwrap();
    assert_eq!(
        final_report_verified(&[("r".into(), report.clone())], "key")
            .unwrap()
            .disposition,
        FinalDisposition::Done
    );
    report.items[0].target = json!({"id":"wrong"});
    assert!(final_report_verified(&[("r".into(), report)], "key").is_err());
}

#[test]
fn duplicate_names_cannot_hide_a_failure() {
    let mut report = confirmed();
    sign_report(&mut report, "key").unwrap();
    let mut mismatch = report.clone();
    mismatch.status = VerificationStatus::Mismatch;
    sign_report(&mut mismatch, "key").unwrap();
    let final_report =
        final_report_verified(&[("same".into(), report), ("same".into(), mismatch)], "key")
            .unwrap();
    assert_eq!(final_report.disposition, FinalDisposition::Blocked);
    assert_eq!(final_report.duplicate_names, ["same"]);
}

#[test]
fn cli_read_error_json_retries_instead_of_becoming_an_observation() {
    let observation: ReadObservation = serde_json::from_value(json!({"error":"timeout"})).unwrap();
    assert!(matches!(
        observation,
        ReadObservation::Error {
            error: ReadError::Timeout
        }
    ));
}

#[test]
fn missing_expected_fields_cannot_prove_full_completion() {
    let mut request = request();
    request.event.input = json!({"target":{"id":"r1"}});
    let mut reader =
        SequenceReader::new(vec![ReadObservation::Value(json!({"target":{"id":"r1"}}))]);
    assert_eq!(
        verify_with(&ExactVerifier, &mut reader, &request)
            .unwrap()
            .status,
        VerificationStatus::Unconfirmed
    );
}

#[test]
fn discovers_mcp_catalog_and_reads_over_real_stdio() {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_proof-mcp-fixture"));
    let mut reader = agent_proof_of_done::mcp::McpReader::spawn(&mut command).unwrap();
    let catalog = reader.catalog().unwrap();
    assert_eq!(catalog.tools[0].kind, ToolKind::Read);
    let mut request = request();
    request.catalog = catalog;
    request.catalog.tools.push(ToolDefinition {
        name: "update_record".into(),
        kind: ToolKind::Write,
        observable: true,
        inverse: Some("get_record".into()),
        input_schema: json!({}),
        output_schema: json!({}),
        risk: "low".into(),
    });
    assert_eq!(
        verify_with(&ExactVerifier, &mut reader, &request)
            .unwrap()
            .status,
        VerificationStatus::Confirmed
    );
}

#[test]
fn cli_final_hook_requires_host_signed_report() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    fn invoke(command: &str, input: &serde_json::Value, key: Option<&str>) -> std::process::Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_agent-proof-of-done"));
        child
            .arg(command)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(key) = key {
            child.env("AGENT_PROOF_KEY", key);
        } else {
            child.env_remove("AGENT_PROOF_KEY");
        }
        let mut child = child.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.to_string().as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }
    let mut request = request();
    request.observations = vec![ReadObservation::Value(
        json!({"target":{"id":"r1"},"fields":{"name":"Ada"}}),
    )];
    let input = serde_json::to_value(request).unwrap();
    let unsigned = invoke("post-tool", &input, None);
    assert!(unsigned.status.success());
    let unsigned: VerificationReport = serde_json::from_slice(&unsigned.stdout).unwrap();
    assert!(unsigned.proof.is_none());
    assert!(!invoke(
        "final-hook",
        &json!({"reports":[{"name":"r","report":unsigned}]}),
        Some("test-key")
    )
    .status
    .success());
    let signed = invoke("post-tool", &input, Some("test-key"));
    assert!(signed.status.success());
    let signed: VerificationReport = serde_json::from_slice(&signed.stdout).unwrap();
    let final_output = invoke(
        "final-hook",
        &json!({"reports":[{"name":"r","report":signed}]}),
        Some("test-key"),
    );
    assert!(final_output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&final_output.stdout).unwrap()["disposition"],
        "done"
    );
}
