use crate::{ReadError, ReadExecutor, ReadRequest};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver},
    time::{Duration, Instant},
};

pub struct McpReader {
    child: Child,
    input: ChildStdin,
    output: Receiver<String>,
    id: u64,
    timeout: Duration,
}

impl McpReader {
    pub fn spawn(command: &mut Command) -> Result<Self, String> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|error| error.to_string())?;
        let input = child.stdin.take().ok_or("MCP stdin unavailable")?;
        let output = child.stdout.take().ok_or("MCP stdout unavailable")?;
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut output = BufReader::new(output);
            loop {
                let mut line = String::new();
                match output.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if sender.send(line).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let mut reader = Self {
            child,
            input,
            output: receiver,
            id: 0,
            timeout: Duration::from_secs(5),
        };
        let _: Value = reader.request("initialize", json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"agent-proof-of-done","version":"0.1.0"}}))?;
        reader.send(json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}))?;
        Ok(reader)
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn send(&mut self, value: Value) -> Result<(), String> {
        let line = serde_json::to_string(&value).map_err(|error| error.to_string())?;
        writeln!(self.input, "{line}")
            .and_then(|()| self.input.flush())
            .map_err(|error| error.to_string())
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.id += 1;
        let id = self.id;
        self.send(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))?;
        let started = Instant::now();
        loop {
            let remaining = self.timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err("MCP read timed out".into());
            }
            let line = self
                .output
                .recv_timeout(remaining)
                .map_err(|error| match error {
                    mpsc::RecvTimeoutError::Timeout => "MCP read timed out".to_owned(),
                    mpsc::RecvTimeoutError::Disconnected => "MCP stdout closed".to_owned(),
                })?;
            let value: Value = serde_json::from_str(&line).map_err(|error| error.to_string())?;
            if value.get("id") != Some(&json!(id)) {
                continue;
            }
            if let Some(error) = value.get("error") {
                return Err(error.to_string());
            }
            return value
                .get("result")
                .cloned()
                .ok_or_else(|| "MCP result missing".into());
        }
    }

    pub fn catalog(&mut self) -> Result<crate::ToolCatalog, String> {
        crate::ToolCatalog::from_mcp(&self.request("tools/list", json!({}))?)
    }
}

impl Drop for McpReader {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl ReadExecutor for McpReader {
    type Error = ReadError;

    fn read(&mut self, request: &ReadRequest) -> Result<Value, ReadError> {
        let arguments = match &request.target {
            Value::Object(_) => request.target.clone(),
            Value::Array(_) => json!({"targets":request.target}),
            Value::Null => json!({}),
            _ => json!({"target":request.target}),
        };
        let result = self
            .request(
                "tools/call",
                json!({"name":request.tool,"arguments":arguments}),
            )
            .map_err(|error| {
                if error == "MCP read timed out" {
                    ReadError::Timeout
                } else {
                    ReadError::Failed
                }
            })?;
        if result.get("isError") == Some(&Value::Bool(true)) {
            return Err(ReadError::Failed);
        }
        if let Some(value) = result.get("structuredContent") {
            return Ok(value.clone());
        }
        result
            .pointer("/content/0/text")
            .and_then(Value::as_str)
            .and_then(|text| serde_json::from_str(text).ok())
            .ok_or(ReadError::Unreadable)
    }

    fn pause(&mut self, delay_ms: u64) {
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
    }
}
