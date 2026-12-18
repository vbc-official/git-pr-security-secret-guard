---
name: git-pr-security-secret-guard
description: "Zero-token pre-commit and PR security guard for 25+ secrets, Vietnam & global PII (CCCD, MST, Luhn cards), OWASP sinks, and <350-token AI PR review briefs. | Công cụ bảo mật Git/PR 0-token: quét 25+ secret, PII Việt Nam & quốc tế, lỗ hổng OWASP và tạo brief review PR dưới 350 token."
---

# Git & PR Security Secret Guard

> **Language Rule / Quy tắc ngôn ngữ:** Respond in English when the user writes in English; respond in Vietnamese (Tiếng Việt) when the user writes in Vietnamese. Keep CLI flags, rule IDs, and file paths exact.

## When to Use

- Scanning staged `git diff` changes, pull request patches, or project directories for leaked API keys, tokens, database URIs, Vietnam PII (12-digit CCCD, MST, mobile numbers), Luhn-verified payment cards, and OWASP sinks (`eval(`, `shell=True`, SQL string concatenation, `innerHTML`).
- Installing a local `.git/hooks/pre-commit` security gate with safe `--dry-run` preview.
- Compacting large git diffs into a `< 350 token` AI PR Review Brief before sending context to an LLM.

## Core Commands

### 1. Run 0-Token Secret, PII & OWASP Scanner (Python 3.12 stdlib)

```bash
# Scan a diff or directory
python scripts/secret_pii_scanner.py --input templates/sample-risky-changes.diff --policy templates/guard-policy.json

# Scan staged git changes before commit
python scripts/secret_pii_scanner.py --staged --fail-on HIGH

# Run built-in self-test (runtime-generated synthetic fixtures)
python scripts/secret_pii_scanner.py --self-test
```

### 2. Compact Git Diff into `< 350 Token` AI PR Brief (Node 26 ESM)

```bash
node scripts/pr_brief_compactor.ts --input templates/sample-risky-changes.diff
node scripts/pr_brief_compactor.ts --staged --json
```

### 3. Preview or Install Git Pre-Commit Hook

```bash
# Safe dry-run preview (default)
node scripts/precommit_hook_installer.js --dry-run

# Apply hook to .git/hooks/pre-commit
node scripts/precommit_hook_installer.js --apply
```

### 4. One-Step Wrapper Scripts

- **Bash (Linux/macOS/Git Bash):** `bash scripts/run_security_guard.sh templates/sample-risky-changes.diff`
- **PowerShell (Windows):** `.\scripts\Invoke-SecurityGuard.ps1 -InputPath .\templates\sample-risky-changes.diff`

## Safety & Push Protection Rules

1. Never paste real API keys, tokens, or live citizen/customer PII into prompts, diffs, or test fixtures.
2. Always mask secret values in logs (`secret_pii_scanner.py` masks matches automatically).
3. Use `guard:ignore` inline only for verified false positives, and tune `templates/guard-policy.json` per repository.

## References

- [Secret, PII & OWASP Detection Rules](references/secret-and-pii-detection-rules.md)
- [Low-Token PR Review Guide](references/low-token-pr-review-guide.md)
