import os

from atr_eval_kit import SQLiteTelemetryVault, audit_code_risks, evaluate_candidate


def test_sqlite_vault_wal_and_fim_states(tmp_path):
    db_file = os.path.join(tmp_path, "telemetry.db")
    vault = SQLiteTelemetryVault(db_file)

    conn = vault._connect()
    mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    conn.close()
    assert mode.lower() == "wal"

    assert vault.check_and_update_file("app.py", b"print('v1')") == "NEW"
    assert vault.check_and_update_file("app.py", b"print('v1')") == "UNCHANGED"
    assert vault.check_and_update_file("app.py", b"print('v2')") == "MODIFIED"


def test_evaluate_candidate_passes_clean_code(tmp_path):
    vault = SQLiteTelemetryVault(os.path.join(tmp_path, "t.db"))
    code = "def greet(name: str) -> str:\n    return f'Hello, {name}'\n"
    res = evaluate_candidate(code, file_path="greet.py", vault=vault)
    assert res.status == "PASS"
    assert res.syntax_ok is True
    assert res.findings == []


def test_evaluate_candidate_flags_syntax_error():
    res = evaluate_candidate("def broken(:\n    pass\n")
    assert res.status == "FAIL"
    assert res.syntax_ok is False
    assert "SyntaxError" in (res.error or "")


def test_audit_code_risks_flags_shell_and_secret():
    risky = (
        "import subprocess\n"
        "api_key = 'sk_live_1234567890abcdef'\n"
        "subprocess.run('ls', shell=True)\n"
    )
    findings = audit_code_risks(risky)
    assert len(findings) == 2
    res = evaluate_candidate(risky)
    assert res.status == "NEEDS_REVIEW"
