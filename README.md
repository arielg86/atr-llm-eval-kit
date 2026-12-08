# atr-llm-eval-kit

Lightweight Python toolkit for **LLM code evaluation**, **Human-in-the-Loop (HITL) gating**, **static security pattern checks**, and **SQLite WAL File Integrity Monitoring (FIM)**.

Extracted and modularized from the production evaluation engine (`ATR Bunker Engine`).

## Capabilities

- **SQLite WAL Telemetry & FIM (`SQLiteTelemetryVault`)**: Tracks SHA-256 hashes and file sizes (`NEW`, `MODIFIED`, `UNCHANGED`) using `PRAGMA journal_mode=WAL` and `busy_timeout` for concurrent multi-worker safety.
- **Static Code & Secret Audit (`audit_code_risks`)**: Scans generated Python/JS snippets for risky patterns (hardcoded API keys, `eval`/`exec`, `shell=True`) before HITL approval.
- **HITL Evaluation Gate (`evaluate_candidate`)**: Combines syntax compilation (`ast.parse`), static risk audit, and structured status (`PASS`, `NEEDS_REVIEW`, `FAIL`).

## Quick Start

```bash
pip install pytest
pytest -v
```
