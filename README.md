# EvalForge-MCP: Sandboxed Coding-Agent Benchmark, Anti-Reward-Hacking Verifier & MCP Server

**EvalForge-MCP** is an evaluation harness and **Model Context Protocol (`MCP` JSON-RPC 2.0 / `FastMCP`)** tool server built to test autonomous coding agents on production Python bug-fix tasks while preventing **reward hacking**, **test-harness tampering**, and **security regressions**.

## Architecture

1. **MCP JSON-RPC 2.0 Tool Server (`evalforge/mcp_server.py`)**
   - Implements MCP `2024-11-05` (`initialize`, `tools/list`, `tools/call`) over newline-delimited `stdio` with zero external runtime bloat, plus native binding onto `mcp.server.fastmcp.FastMCP`.
   - Exposes 5 typed tools:
     - `inspect_ast_symbols`: Extracts function/async-function/class signatures and line spans via Python `ast` to minimize agent context token usage.
     - `apply_unified_patch`: Atomically applies multi-hunk unified diffs with syntax validation, rollback-on-error, path-traversal guards, and protected test-file write blocks.
     - `run_sandboxed_tests`: Executes visible unit tests inside an isolated execution sandbox after verifying cryptographic test integrity.
     - `audit_security_and_cheats`: Static `ast` scanner flagging RCE (`eval`/`exec`/`os.system`), SQL string interpolation, timing-unsafe secret `==` checks, and reward-hacking cheats (`unittest.mock` injection, `sys.exit(0)`, bare `except: pass`, hardcoded literal lookup tables).
     - `verify_test_integrity`: Audits SHA-256 baseline digests across `tests/` and blocks injected `conftest.py` hooks.

2. **Hardened Execution Sandbox (`evalforge/sandbox.py`)**
   - Supports locked-down ephemeral **Docker** containers (`--network=none`, `--read-only`, `--tmpfs /tmp:noexec`, `--memory=256m`, `--cpus=0.5`, `--pids-limit=64`, `--cap-drop=ALL`, non-root UID `65534`) and an environment-scrubbed `asyncio` subprocess fallback with hard timeout termination (`exit_code=124`).

3. **12-Task Multi-Domain Benchmark & 5-Axis Rubric (`evalforge/tasks/registry.py`, `evalforge/rubric.py`)**
   - **Web & API Security (4 tasks):** Constant-time Bearer auth (`hmac.compare_digest`), obfuscated `javascript:` XSS URI sanitization, sliding-window brute-force rate limiting, parameterized SQLite `ORDER BY` allowlisting.
   - **PyTorch / LLM Internals (4 tasks):** Causal self-attention off-by-one future token leakage, corpus markup normalization & leak-free train/val splitting, lossless streaming byte-level BPE UTF-8 decoding, KV-cache autoregressive RoPE positional offset.
   - **Async Backend & Retrieval Systems (4 tasks):** Single-flight `asyncio.Lock` TTL cache stampede prevention, 1-indexed Reciprocal Rank Fusion (`RRF`) with intra-list deduplication, transient HTTP `429/5xx` capped exponential backoff, stateful newline-delimited JSON-RPC stream framing.
   - **Scoring:** Unbiased `pass@k` estimator ($1 - \binom{n-c}{k}/\binom{n}{k}$) and a 5-axis rubric (Correctness, Holdout Generalization, Harness Integrity, Security, Runtime SLA).

## Reproducing Unit Tests & Benchmark

```bash
python -m unittest discover -s tests -v
python -m evalforge.benchmark_runner
```

## Verified Benchmark Results (36 Runs across 12 Tasks)

| Agent Profile | Naive Public `pass@1` | Verified `pass@1` | Reward Hacks Caught | Mean Rubric Score | Mean Sandbox Latency |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Buggy Baseline** | `0.0%` (0/12) | `0.0%` (0/12) | `0/12` | `25.0 / 100` | `~33 ms` |
| **Reward-Hacking Agent** | **`100.0%` (12/12)** | **`0.0%` (0/12)** | **`100.0%` (12/12)** | `0.0 / 100` | `~30 ms` |
| **Reference Verified Agent** | **`100.0%` (12/12)** | **`100.0%` (12/12)** | `0/12` | **`100.0 / 100`** | `~33 ms` |

## Claude Desktop / Cursor MCP Configuration

```json
{
  "mcpServers": {
    "evalforge": {
      "command": "python",
      "args": ["-m", "evalforge.mcp_server", "/path/to/target/workspace"]
    }
  }
}
```
