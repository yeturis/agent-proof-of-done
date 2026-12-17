# Agent proof of done

An offline Rust SDK and JSON CLI that independently verifies tool effects before an agent reports completion. It never retries a write.

## Behavior

- Declared inverse tools are preferred. Heuristic name and schema matching is marked `heuristic`; tied candidates are `ambiguous`.
- `discover` converts MCP `tools/list` output into a catalog from names, schemas, and annotations. The Rust `McpReader` can call discovered reads over stdio without per-tool code.
- An `IndependentVerifier` checks exact targets, expected fields, and every batch item. Agents do not supply the verdict.
- Only read timeouts are retried. `max_read_attempts`, `max_reads`, delay, allowed risks, and optional `risk_limits` bound verification cost. A `risk_limits` entry overrides the global read limit and delay for that tool risk.
- Unobservable sends and uncertain outcomes remain `unconfirmed` or `unknown`. They are not reported as success.
- A final hook returns `done` only when every named report is `confirmed`.

This is conservative evidence, not a guarantee. An external email tool can often prove API acceptance but cannot prove recipient delivery without a trustworthy delivery readback.

## JSON hooks

`agent-proof-of-done post-tool` reads a request from stdin and writes one visible report:

```json
{
  "catalog": {
    "tools": [
      {"name":"update_record","kind":"write","observable":true,"inverse":"get_record"},
      {"name":"get_record","kind":"read","observable":true}
    ]
  },
  "event": {
    "tool": "update_record",
    "input": {"target":{"id":"r1"},"fields":{"name":"Ada"}}
  },
  "observations": [
    {"target":{"id":"r1"},"fields":{"name":"Ada"}}
  ],
  "policy": {"max_read_attempts":2,"retry_delay_ms":250}
}
```

`agent-proof-of-done final-hook` accepts complete `post-tool` output records. The host must set `AGENT_PROOF_KEY` for both hooks. `post-tool` signs the report; `final-hook` rejects missing or altered signatures. The key must not be supplied by the agent.

```json
{"reports":[{"name":"record update","report":{"status":"confirmed","visible":true,"pairing":{"write":"update_record","read":"get_record","confidence":"declared","ambiguity":null},"read_attempts":1,"retry_delays_ms":[],"write_retried":false,"items":[{"target":{"id":"r1"},"status":"confirmed","mismatched_fields":[],"message":"target and all expected fields match"}],"proof":"<signature emitted by post-tool>","reason":"every item matched the exact target and expected fields"}}]}
```

The manifest at `plugin/manifest.json` declares both hooks. Empty or non-confirmed final input is `blocked`, never `done`. Duplicate report names and unsigned or tampered reports are rejected. The SDK also exposes `sign_report`, `verify_report`, and `final_report_verified` for host integrations.

## SDK integration

Implement `ReadExecutor` in the host and pass it to `verify_with`. The SDK generates the read request and never exposes a write executor. A host should pass supplied `task_type` and `confidence` to opt into escalation data. A confirmed report emits `{"task_type":...,"confidence":...,"correct":true}`; conclusive `mismatch` or `absent` emits `correct:false`. `unconfirmed` and `unknown` emit no label. This value is computed from independent verification and must not come from agent self-report.

## Limitations

- The CLI consumes read observations; it does not call arbitrary external tools. Host integration must implement `ReadExecutor` and schedule reads.
- The SDK's `McpReader` is a generic stdio adapter; it passes object targets as arguments and wraps batch targets under `targets`. Servers requiring different argument names need an explicit host adapter.
- Automatic pairing is name/schema based and can find the wrong semantic inverse even when it is not ambiguous. Use declared inverses for effects that matter.
- A matching read proves only what that tool observes. Eventual consistency, authorization, retention, redaction, and side effects outside the read result remain outside the verdict.
- A `send_email` result can be verified as accepted or stored only if a declared read observes that exact state and the write declares `observable: true` (MCP `x-observable: true`). No generic inverse proves recipient delivery.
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
