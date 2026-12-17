use agent_proof_of_done::{
    final_report, final_report_verified, sign_report, verify_with, ExactVerifier, SequenceReader,
    ToolCatalog, VerificationReport, VerificationRequest,
};
use serde::Deserialize;
use serde_json::json;
use std::io::{self, Read};

#[derive(Debug, Deserialize)]
struct FinalInput {
    #[serde(default)]
    reports: Vec<NamedReport>,
}

#[derive(Debug, Deserialize)]
struct NamedReport {
    name: String,
    report: VerificationReport,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let command = std::env::args().nth(1).unwrap_or_else(|| "help".into());
    match command.as_str() {
        "discover" => {
            let value: serde_json::Value = read_json()?;
            write_json(&ToolCatalog::from_mcp(&value)?)
        }
        "post-tool" => {
            let request: VerificationRequest = read_json()?;
            let mut reader = SequenceReader::new(request.observations.clone());
            let mut report = verify_with(&ExactVerifier, &mut reader, &request)
                .map_err(|error| error.to_string())?;
            if let Ok(key) = std::env::var("AGENT_PROOF_KEY") {
                sign_report(&mut report, &key).map_err(|error| error.to_string())?;
            }
            write_json(&report)
        }
        "final-hook" => {
            let input: FinalInput = read_json()?;
            if input.reports.is_empty() {
                return write_json(&final_report(&[]));
            }
            let key = std::env::var("AGENT_PROOF_KEY")
                .map_err(|_| "final-hook requires host-owned AGENT_PROOF_KEY")?;
            let reports: Vec<_> = input
                .reports
                .into_iter()
                .map(|item| (item.name, item.report))
                .collect();
            write_json(&final_report_verified(&reports, &key).map_err(|error| error.to_string())?)
        }
        "help" | "--help" | "-h" => print_help(),
        _ => Err(format!("unknown command {command:?}; use --help")),
    }
}

fn read_json<T: for<'de> Deserialize<'de>>() -> Result<T, String> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|error| format!("could not read stdin: {error}"))?;
    serde_json::from_str(&input).map_err(|error| format!("invalid JSON input: {error}"))
}

fn write_json<T: serde::Serialize>(value: &T) -> Result<(), String> {
    serde_json::to_writer_pretty(io::stdout(), value)
        .map_err(|error| format!("could not write JSON: {error}"))?;
    println!();
    Ok(())
}

fn print_help() -> Result<(), String> {
    write_json(&json!({
        "commands": {
            "discover": "Convert MCP tools/list JSON to a tool catalog",
            "post-tool": "Read VerificationRequest JSON from stdin; emit VerificationReport JSON",
            "final-hook": "Read reports from stdin; emit final done/blocked status"
        },
        "safety": [
            "The CLI performs no write calls.",
            "Only supplied timeout read observations are retried.",
            "No retry occurs for terminal read errors."
        ]
    }))
}
