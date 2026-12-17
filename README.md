# Agent proof of done

An offline Rust SDK and JSON CLI that independently verifies tool effects before an agent reports completion. It never retries a write.

## Behavior

- Declared inverse tools are preferred. Automatic write/read pairing requires the same non-verb resource name and a schema-compatible target shape; tied candidates are `ambiguous` and are never used.
- Automatic pairing does not infer send inverses. A send requires a declared read inverse and `observable: true` on the write definition; MCP discovery requires `x-observable: true`.
- Read requests map the exact target, or every batch target, into the read tool's input schema. Missing or incompatible targets fall back to `unknown` without reading.
- `discover` converts MCP `tools/list` output into a catalog from names, schemas, and annotations. The Rust `McpReader` can call discovered reads over stdio without per-tool code.
- An `IndependentVerifier` checks exact targets, expected fields, and every batch item. Agents do not supply the verdict.
- `pre-tool` captures and signs the exact predicted action with the host key. `post-tool` verifies the signature and binds `action_id`, tool, and expected input before performing any independent read.
- Predictions are optional by default. Set `policy.require_prediction` to `true` to reject post-tool events without a valid signed prediction.
- On `mismatch` or `absent`, a prediction-bound report includes expected and observed differences plus `requires_correction: true`. It never auto-corrects or retries a write.
- Only read timeouts are retried. `max_read_attempts`, `max_reads`, delay, allowed risks, and optional `risk_limits` bound verification cost. A `risk_limits` entry overrides the global read limit and delay for that tool risk.
- Unobservable sends and uncertain outcomes remain `unconfirmed` or `unknown`. They are not reported as success.
- A final hook returns `done` only when every named report is `confirmed`.

This is conservative evidence, not a guarantee. An external email tool can often prove API acceptance but cannot prove recipient delivery without a trustworthy delivery readback.

## JSON hooks

First, the host calls `pre-tool` with `AGENT_PROOF_KEY` set:

```json
{
  "action_id": "action-1",
  "tool": "update_record",
  "expected_input": {
    "target": {"id": "r1"},
    "fields": {"name": "Ada"}
  },
  "task_type": "record-update",
  "confidence": 0.8
}
```

The result contains the captured fields, a `prediction_id`, and host signature `proof`. The agent cannot create or alter this signature. Keep the key in host-only configuration and never pass it in JSON.

Then `agent-proof-of-done post-tool` reads the following request and writes one visible report:

```json
{
  "catalog": {
    "tools": [
      {"name":"update_record","kind":"write","observable":true,"inverse":"get_record"},
      {"name":"get_record","kind":"read","observable":true}
    ]
  },
  "event": {
    "action_id": "action-1",
    "tool": "update_record",
    "input": {"target":{"id":"r1"},"fields":{"name":"Ada"}}
  },
  "prediction": {
    "prediction_id": "<pre-tool prediction_id>",
    "action_id": "action-1",
    "tool": "update_record",
    "expected_input": {
      "target": {"id": "r1"},
      "fields": {"name": "Ada"}
    },
    "task_type": "record-update",
    "confidence": 0.8,
    "proof": "<pre-tool proof>"
  },
  "observations": [
    {"target":{"id":"r1"},"fields":{"name":"Ada"}}
  ],
  "policy": {
    "max_read_attempts": 2,
    "retry_delay_ms": 250,
    "require_prediction": true
  }
}
```

The prediction is checked before readback. A changed action, tool, input, prediction content, key, or signature fails the command without calling the read tool. Exact JSON input equality is required; fields are not inferred or normalized.

`agent-proof-of-done final-hook` accepts complete `post-tool` output records. The host must set `AGENT_PROOF_KEY` when prediction binding is used and when signing reports for the final hook. `post-tool` also signs legacy, prediction-free reports when the key is present. `final-hook` always requires the key and rejects missing or altered report signatures.

```json
{"reports":[{"name":"record update","report":{"status":"confirmed","visible":true,"pairing":{"write":"update_record","read":"get_record","confidence":"declared","ambiguity":null},"read_attempts":1,"retry_delays_ms":[],"write_retried":false,"items":[{"target":{"id":"r1"},"status":"confirmed","mismatched_fields":[],"message":"target and all expected fields match"}],"proof":"<signature emitted by post-tool>","reason":"every item matched the exact target and expected fields"}}]}
```

The manifest at `plugin/manifest.json` declares pre-tool, post-tool, and final hooks. Empty or non-confirmed final input is `blocked`, never `done`. Duplicate report names, replayed prediction receipts in one final batch, and unsigned or tampered reports are rejected. MCP discovery also rejects duplicate tool names instead of resolving one arbitrarily. The SDK exposes `capture_prediction`, `verify_prediction`, `verify_with_prediction`, `sign_report`, `verify_report`, and `final_report_verified`.

## SDK integration

Implement `ReadExecutor` in the host and use `verify_with_prediction` for prediction-bound actions. `verify_with` remains available for backward-compatible, prediction-free integrations and refuses a request that unexpectedly contains a prediction. The SDK generates the read request and never exposes a write executor.

When a prediction is present, signed `task_type` and `confidence` values drive escalation data. A confirmed report emits `{"task_type":...,"confidence":...,"correct":true}`; conclusive `mismatch` or `absent` emits `correct:false`. `unconfirmed` and `unknown` emit no label. These values do not come from agent self-report.

## Limitations

- The CLI consumes read observations; it does not call arbitrary external tools. Host integration must implement `ReadExecutor` and schedule reads.
- A signed prediction proves what was expected before the tool call, not that the tool received those bytes. The host must bind the pre-tool and post-tool calls to the same `action_id` and actual argument object.
- HMAC signatures require host custody of `AGENT_PROOF_KEY`. If the agent can read or replace the key, the binding provides no security.
- Prediction IDs are deterministic for their signed payload. A verified final batch rejects reuse of one prediction receipt, but the stateless CLI cannot detect replay across separate batches; a host that needs one-use actions must track consumed prediction IDs.
- The SDK's `McpReader` is a generic stdio adapter. Schema-derived target or batch wrappers are passed as arguments; unconstrained declared reads retain the legacy direct object or `targets` mapping. Servers requiring semantic argument renaming need an explicit host adapter.
- Automatic pairing is conservative name/schema matching, not a universal inverse claim. A declared inverse remains the strongest pairing contract, and a read can still observe only what that tool exposes.
- A matching read proves only what that tool observes. Eventual consistency, authorization, retention, redaction, and side effects outside the read result remain outside the verdict.
- A `send_email` result can be verified as accepted or stored only if a declared read observes that exact state and the write declares `observable: true` (MCP `x-observable: true`). No generic inverse proves recipient delivery; automatic send pairing is disabled.
- `not_found` is treated as conclusive absence. Hosts must map that error only when the read actually distinguishes absence from access failure or other errors.
- Read retries happen only after `timeout`, with the configured bounded count and delay. They cannot detect a timeout's unknown side effect on a read, but no write is retried.
- Exact verification does not infer field names, normalize values, or resolve aliases. It compares JSON values at declared `target` and `fields` paths.

## Related work

[AgentX](https://github.com/studivox/agentx) requires declared verifiers for complex APIs. [MCP Rig](https://github.com/marketplace/actions/mcp-rig) uses explicit verify steps. This project instead attempts conservative automatic inverse discovery, but only offers stronger certainty when a read can independently observe the exact effect. The external paper [When Tools Fail, Agents Fabricate](https://arxiv.org/abs/2611.28341) reports 2,100 faulted runs; it is contextual evidence, not this project's benchmark or validation.

## Build

```text
cargo fmt --check
cargo test --offline
cargo clippy --all-targets --all-features --offline -- -D warnings
```

`Cargo.lock` pins `serde` to 1.0.228 so the checked lockfile reproduces the same dependency graph offline.

MIT licensed. See [LICENSE](LICENSE).
