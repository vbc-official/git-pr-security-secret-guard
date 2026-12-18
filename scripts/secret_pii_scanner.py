#!/usr/bin/env python3
"""Zero-token pre-commit and PR security scanner for secrets, VN/global PII, and OWASP sinks.

Uses Python 3.12 standard library only. Regex patterns for known token prefixes are
constructed via string concatenation so no literal secret signatures exist in source.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
    ".zip", ".tar", ".gz", ".woff", ".woff2", ".ttf", ".eot",
    ".exe", ".dll", ".so", ".dylib", ".pyc",
}


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str
    severity: str
    description: str
    pattern: re.Pattern[str]
    validator: str | None = None


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: str
    file: str
    line: int
    match_masked: str
    description: str


def luhn_valid(digits: str) -> bool:
    """Validate a candidate payment card number using the Luhn algorithm."""
    clean = re.sub(r"[\s-]", "", digits)
    if not clean.isdigit() or not (13 <= len(clean) <= 19):
        return False
    if len(set(clean)) == 1:
        return False
    total = 0
    reverse_digits = clean[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def mask_value(value: str) -> str:
    """Mask sensitive values before printing or serializing."""
    compact = value.strip()
    if len(compact) <= 8:
        return compact[:2] + "***"
    return compact[:4] + "..." + compact[-4:]


def build_rules() -> list[Rule]:
    """Build 25+ secret rules, VN/global PII rules, and OWASP sink rules."""
    # Prefix fragments concatenated at runtime to avoid literal token signatures in source.
    gh_pat_prefix = "gh" + "p_"
    gh_fg_prefix = "github_" + "pat_"
    gh_oauth_prefix = "gh" + "o_"
    gh_u2s_prefix = "gh" + "u_"
    gh_s2s_prefix = "gh" + "s_"
    gh_ref_prefix = "gh" + "r_"
    aws_ak_prefix = "AK" + "IA"
    openai_proj_prefix = "sk-" + "proj-"
    openai_legacy_marker = "T3Blbk" + "FJ"
    anthropic_prefix = "sk-" + "ant-api03-"
    google_prefix = "AI" + "za"
    slack_prefix = "xo" + "x"
    stripe_live_prefix = "sk_" + "live_"
    stripe_rk_prefix = "rk_" + "live_"
    sendgrid_prefix = "SG" + "."
    pem_header = "-----BEGIN " + "(?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"

    return [
        # --- Secrets (27 patterns) ---
        Rule("SEC-001", "SECRET", "CRITICAL", "GitHub Classic Personal Access Token",
             re.compile(rf"\b{gh_pat_prefix}[A-Za-z0-9]{{36}}\b")),
        Rule("SEC-002", "SECRET", "CRITICAL", "GitHub Fine-Grained Personal Access Token",
             re.compile(rf"\b{gh_fg_prefix}[A-Za-z0-9_]{{22,82}}\b")),
        Rule("SEC-003", "SECRET", "CRITICAL", "GitHub OAuth Access Token",
             re.compile(rf"\b{gh_oauth_prefix}[A-Za-z0-9]{{36}}\b")),
        Rule("SEC-004", "SECRET", "CRITICAL", "GitHub User-to-Server Token",
             re.compile(rf"\b{gh_u2s_prefix}[A-Za-z0-9]{{36}}\b")),
        Rule("SEC-005", "SECRET", "CRITICAL", "GitHub Server-to-Server Token",
             re.compile(rf"\b{gh_s2s_prefix}[A-Za-z0-9]{{36}}\b")),
        Rule("SEC-006", "SECRET", "CRITICAL", "GitHub Refresh Token",
             re.compile(rf"\b{gh_ref_prefix}[A-Za-z0-9]{{36}}\b")),
        Rule("SEC-007", "SECRET", "CRITICAL", "AWS Access Key ID",
             re.compile(rf"\b{aws_ak_prefix}[0-9A-Z]{{16}}\b")),
        Rule("SEC-008", "SECRET", "CRITICAL", "AWS Secret Access Key assignment",
             re.compile(r"(?i)aws[_-]?secret[_-]?(?:access[_-]?)?key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{32,44}['\"]?")),
        Rule("SEC-009", "SECRET", "CRITICAL", "OpenAI Project API Key",
             re.compile(rf"\b{openai_proj_prefix}[A-Za-z0-9_-]{{20,}}\b")),
        Rule("SEC-010", "SECRET", "CRITICAL", "OpenAI Legacy API Key",
             re.compile(rf"\bsk-[A-Za-z0-9]{{20}}{openai_legacy_marker}[A-Za-z0-9]{{20}}\b")),
        Rule("SEC-011", "SECRET", "CRITICAL", "Anthropic API Key",
             re.compile(rf"\b{anthropic_prefix}[A-Za-z0-9_-]{{20,}}\b")),
        Rule("SEC-012", "SECRET", "HIGH", "Google / Gemini API Key",
             re.compile(rf"\b{google_prefix}[0-9A-Za-z_-]{{35}}\b")),
        Rule("SEC-013", "SECRET", "CRITICAL", "Slack Bot/User/App Token",
             re.compile(rf"\b{slack_prefix}[bposa]-[0-9A-Za-z-]{{10,}}\b")),
        Rule("SEC-014", "SECRET", "HIGH", "Slack Incoming Webhook URL",
             re.compile(r"https://hooks\.slack\.com/" + r"services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{16,}")),
        Rule("SEC-015", "SECRET", "CRITICAL", "Stripe Live Secret Key",
             re.compile(rf"\b{stripe_live_prefix}[0-9a-zA-Z]{{24,}}\b")),
        Rule("SEC-016", "SECRET", "CRITICAL", "Stripe Live Restricted Key",
             re.compile(rf"\b{stripe_rk_prefix}[0-9a-zA-Z]{{24,}}\b")),
        Rule("SEC-017", "SECRET", "HIGH", "Twilio API Key SID",
             re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
        Rule("SEC-018", "SECRET", "CRITICAL", "SendGrid API Key",
             re.compile(rf"\b{sendgrid_prefix}[A-Za-z0-9_-]{{22}}\.[A-Za-z0-9_-]{{43}}\b")),
        Rule("SEC-019", "SECRET", "HIGH", "Mailgun API Key",
             re.compile(r"\bkey-[0-9a-zA-Z]{32}\b")),
        Rule("SEC-020", "SECRET", "HIGH", "Telegram Bot Token",
             re.compile(r"\b[0-9]{8,10}:AA[0-9A-Za-z_-]{33}\b")),
        Rule("SEC-021", "SECRET", "HIGH", "Discord Bot Token",
             re.compile(r"\b[MN][A-Za-z0-9]{23}\.[\w-]{6}\.[\w-]{27}\b")),
        Rule("SEC-022", "SECRET", "CRITICAL", "Private Key PEM Header",
             re.compile(pem_header)),
        Rule("SEC-023", "SECRET", "MEDIUM", "Hardcoded JWT Token",
             re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
        Rule("SEC-024", "SECRET", "CRITICAL", "Database Connection URI with Credentials",
             re.compile(r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/'\"]+:[^@\s/'\"]{4,}@[^\s'\"/]+")),
        Rule("SEC-025", "SECRET", "HIGH", "Hardcoded Password/Secret/Token Assignment",
             re.compile(r"(?i)(?:password|passwd|db_pass|secret_key|api_secret|auth_token|access_token|client_secret)\s*[:=]\s*['\"][^'\"\s]{6,}['\"]")),
        Rule("SEC-026", "SECRET", "HIGH", "Zalo OA / App Secret Assignment",
             re.compile(r"(?i)zalo[_-]?(?:app|oa)?[_-]?(?:secret|token)\s*[:=]\s*['\"][A-Za-z0-9_-]{12,}['\"]")),
        Rule("SEC-027", "SECRET", "HIGH", "Bearer Authorization Header with Static Token",
             re.compile(r"(?i)Authorization\s*[:=]\s*['\"]Bearer\s+[A-Za-z0-9._-]{20,}['\"]")),

        # --- Vietnam & Global PII ---
        Rule("PII-VN-001", "PII", "HIGH", "Vietnam 12-digit Citizen ID (CCCD)",
             re.compile(r"\b0[0-9]{2}[0-3][0-9]{2}[0-9]{6}\b")),
        Rule("PII-VN-002", "PII", "MEDIUM", "Vietnam Tax Code (MST 10 or 10-3 digits)",
             re.compile(r"(?i)(?:mst|tax[_-]?code|ma[_-]?so[_-]?thue)\s*[:=]\s*['\"]?\d{10}(?:-\d{3})?['\"]?")),
        Rule("PII-VN-003", "PII", "MEDIUM", "Vietnam Mobile Phone Number",
             re.compile(r"\b(?:\+?84|0)(?:3[2-9]|5[25689]|7[06-9]|8[1-9]|9[0-9])[0-9]{7}\b")),
        Rule("PII-GL-001", "PII", "HIGH", "Payment Card Number (Luhn-verified)",
             re.compile(r"\b(?:\d[ -]*?){13,19}\b"), validator="luhn"),
        Rule("PII-GL-002", "PII", "HIGH", "US Social Security Number Pattern",
             re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),

        # --- OWASP Sinks ---
        Rule("OWASP-001", "OWASP", "HIGH", "Dynamic Code Execution (eval/exec)",
             re.compile(r"\b(?:eval|exec)\s*\(")),
        Rule("OWASP-002", "OWASP", "HIGH", "OS Command Injection Sink (shell=True or os.system)",
             re.compile(r"(?:subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True|\bos\.system\s*\()")),
        Rule("OWASP-003", "OWASP", "HIGH", "Potential SQL Injection via String Concatenation/Interpolation",
             re.compile(r"(?i)(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+[^;\n]*(?:\+\s*[a-zA-Z_]\w*|\$\{[^}]+\}|f['\"][^'\"]*\{[^}]+\})")),
        Rule("OWASP-004", "OWASP", "MEDIUM", "DOM XSS Sink (innerHTML / dangerouslySetInnerHTML)",
             re.compile(r"(?:\.innerHTML\s*=|dangerouslySetInnerHTML)")),
        Rule("OWASP-005", "OWASP", "HIGH", "Insecure Deserialization (pickle.loads / unsafe yaml.load)",
             re.compile(r"(?:\bpickle\.loads?\s*\(|\byaml\.load\s*\([^)]*(?!Loader\s*=\s*yaml\.SafeLoader)[^)]*\))")),
    ]


def load_policy(policy_path: Path | None) -> dict:
    """Load optional guard-policy.json configuration."""
    if policy_path is None or not policy_path.exists():
        return {"ignore_rules": [], "ignore_paths": [], "fail_on": "HIGH"}
    with policy_path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return {
        "ignore_rules": set(data.get("ignore_rules", [])),
        "ignore_paths": list(data.get("ignore_paths", [])),
        "fail_on": str(data.get("fail_on", "HIGH")).upper(),
    }


def is_diff_content(text: str) -> bool:
    """Detect unified git diff format."""
    return text.startswith("diff --git ") or "\n+++ b/" in text or "\n@@ " in text


def iter_scannable_lines(file_label: str, text: str) -> Iterable[tuple[str, int, str]]:
    """Yield (file_path, line_number, line_text) for raw files or unified diffs."""
    if not is_diff_content(text):
        for idx, line in enumerate(text.splitlines(), start=1):
            yield file_label, idx, line
        return

    current_file = file_label
    current_line = 0
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
    for raw_line in text.splitlines():
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:].strip()
            continue
        if raw_line.startswith("+++ ") or raw_line.startswith("--- ") or raw_line.startswith("diff --git "):
            continue
        hunk_match = hunk_re.match(raw_line)
        if hunk_match:
            current_line = int(hunk_match.group(1))
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            yield current_file, current_line, raw_line[1:]
            current_line += 1
        elif raw_line.startswith("-") and not raw_line.startswith("---"):
            continue
        else:
            current_line += 1


def scan_text(
    file_label: str,
    text: str,
    rules: list[Rule],
    ignore_rules: set[str],
) -> list[Finding]:
    """Scan text lines against all active rules."""
    findings: list[Finding] = []
    for fpath, lineno, line in iter_scannable_lines(file_label, text):
        if "guard:ignore" in line:
            continue
        for rule in rules:
            if rule.rule_id in ignore_rules:
                continue
            for match in rule.pattern.finditer(line):
                matched = match.group(0)
                if rule.validator == "luhn" and not luhn_valid(matched):
                    continue
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        severity=rule.severity,
                        file=fpath,
                        line=lineno,
                        match_masked=mask_value(matched),
                        description=rule.description,
                    )
                )
    return findings


def collect_files(target: Path, ignore_paths: list[str]) -> list[Path]:
    """Collect non-binary files from a file or directory target."""
    if target.is_file():
        return [target]
    files: list[Path] = []
    for root, dirs, names in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            fpath = Path(root) / name
            if fpath.suffix.lower() in BINARY_EXTENSIONS:
                continue
            rel = str(fpath).replace("\\", "/")
            if any(pat in rel for pat in ignore_paths):
                continue
            files.append(fpath)
    return sorted(files)


def get_staged_diff() -> str:
    """Read staged changes from git index."""
    proc = subprocess.run(
        ["git", "diff", "--cached", "-U0"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return proc.stdout


def run_self_test() -> int:
    """Run deterministic self-tests using runtime-generated synthetic fixtures."""
    rules = build_rules()

    # Runtime-generated synthetic secrets (never stored as literals in source).
    fake_gh = "gh" + "p_" + ("A1b2C3d4E5" * 3) + "F6g7H8"
    fake_aws = "AK" + "IA" + "IOSFODNN7EXAMPLE"
    fake_openai = "sk-" + "proj-" + ("xY9z" * 6)
    fake_db = "postgres://admin:" + "DemoPass1234" + "@db.example.local:5432/app"
    fake_cccd = "001099" + "000000"
    fake_mst = "mst=" + "0100000000"
    fake_phone = "0900" + "000001"
    fake_eval = "eval(" + "user_input)"
    fake_sql = 'query = "SELECT * FROM users WHERE id = " + user_id'

    sample = "\n".join([
        fake_gh,
        fake_aws,
        fake_openai,
        fake_db,
        f"cccd = '{fake_cccd}'",
        fake_mst,
        f"phone = '{fake_phone}'",
        fake_eval,
        fake_sql,
    ])

    findings = scan_text("self_test.py", sample, rules, set())
    found_ids = {f.rule_id for f in findings}
    expected_ids = {
        "SEC-001", "SEC-007", "SEC-009", "SEC-024",
        "PII-VN-001", "PII-VN-002", "PII-VN-003",
        "OWASP-001", "OWASP-003",
    }
    missing = sorted(expected_ids - found_ids)
    assert not missing, f"Missing expected rule hits: {missing}"
    assert len(rules) >= 35, f"Expected >= 35 total rules, got {len(rules)}"
    assert luhn_valid("4111" + "1111" + "1111" + "1111") is True
    assert luhn_valid("4111" + "1111" + "1111" + "1112") is False

    print(
        f"[SELF-TEST PASS] rules={len(rules)} "
        f"verified_hits={len(expected_ids)}/{len(expected_ids)} "
        f"total_findings={len(findings)}"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Zero-token scanner for secrets, VN/global PII, and OWASP sinks."
    )
    parser.add_argument("--input", help="File, directory, or '-' for stdin")
    parser.add_argument("--staged", action="store_true", help="Scan git staged diff")
    parser.add_argument("--policy", help="Path to guard-policy.json")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER.keys()), default=None)
    parser.add_argument("--self-test", action="store_true", help="Run built-in self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    policy = load_policy(Path(args.policy) if args.policy else None)
    threshold = args.fail_on or policy["fail_on"]
    rules = build_rules()
    ignore_rules: set[str] = policy["ignore_rules"]
    findings: list[Finding] = []

    if args.staged:
        diff_text = get_staged_diff()
        findings.extend(scan_text("staged.diff", diff_text, rules, ignore_rules))
    elif args.input == "-":
        findings.extend(scan_text("stdin", sys.stdin.read(), rules, ignore_rules))
    elif args.input:
        target = Path(args.input)
        if not target.exists():
            print(f"Error: input path not found: {target}", file=sys.stderr)
            return 2
        for fpath in collect_files(target, policy["ignore_paths"]):
            content = fpath.read_text(encoding="utf-8", errors="replace")
            findings.extend(scan_text(str(fpath), content, rules, ignore_rules))
    else:
        parser.print_help()
        return 2

    if args.format == "json":
        print(json.dumps({"count": len(findings), "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        if not findings:
            print("[OK] No secrets, PII, or OWASP sinks detected.")
        else:
            for f in findings:
                print(
                    f"[{f.severity}] {f.rule_id} ({f.category}) "
                    f"{f.file}:{f.line} -> {f.match_masked} | {f.description}"
                )
            print(f"\nSummary: {len(findings)} finding(s) detected.")

    min_rank = SEVERITY_ORDER[threshold]
    has_blocking = any(SEVERITY_ORDER[f.severity] >= min_rank for f in findings)
    return 1 if has_blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
