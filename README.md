<p align="center">
  <img src="assets/icon.svg" alt="git-pr-security-secret-guard logo" width="96" height="96" />
</p>

# Git & PR Security Secret Guard

**English:** Zero-token pre-commit & PR security guard for 25+ secret patterns, Vietnam & global PII (12-digit CCCD, MST, VN mobile, Luhn payment cards), OWASP code sinks, and `< 350 token` AI PR review briefs.

**Tiếng Việt:** Công cụ bảo mật Git & Pull Request **0-token**: quét hơn 25 mẫu secret, dữ liệu cá nhân PII Việt Nam & quốc tế (CCCD 12 số, MST, SĐT Việt Nam, thẻ thanh toán chuẩn Luhn), lỗ hổng OWASP phổ biến và nén diff thành bản tóm tắt AI PR Review Brief dưới `350 token`.

---

## Key Capabilities / Tính năng chính

- **Zero-Token Secret Scanner (`scripts/secret_pii_scanner.py`)**: Pure Python 3.12 standard library. Detects 27 secret patterns (GitHub, AWS, OpenAI, Anthropic, Gemini, Slack, Stripe, SendGrid, Telegram, Discord, Zalo OA, Private Keys, JWT, DB URIs), Vietnam & global PII, and OWASP sinks (`eval(`, `shell=True`, SQL string concatenation, `innerHTML`, `pickle.loads`).
- **Low-Token AI PR Brief Compactor (`scripts/pr_brief_compactor.ts`)**: Node.js 26 ESM type-stripping compatible script that summarizes changed files, line deltas, and risk tags into `< 350` tokens.
- **Safe Pre-Commit Hook Installer (`scripts/precommit_hook_installer.js`)**: Previews `.git/hooks/pre-commit` in `--dry-run` mode by default before writing with `--apply`.
- **Cross-Platform Wrappers**: `scripts/run_security_guard.sh` (Bash) and `scripts/Invoke-SecurityGuard.ps1` (PowerShell).
- **Push-Protection Safe**: Regexes for known token prefixes are concatenated at runtime, and `--self-test` generates synthetic fixtures dynamically so no literal secret signatures ever live in the repository.

---

## Quick Start / Bắt đầu nhanh

### 1. Run the 0-Token Scanner

```bash
python scripts/secret_pii_scanner.py --self-test
python scripts/secret_pii_scanner.py --input templates/sample-risky-changes.diff --policy templates/guard-policy.json
```

### 2. Generate a `< 350 Token` AI PR Review Brief

```bash
node scripts/pr_brief_compactor.ts --input templates/sample-risky-changes.diff
```

### 3. Preview & Install Pre-Commit Hook

```bash
node scripts/precommit_hook_installer.js --dry-run
node scripts/precommit_hook_installer.js --apply
```

### 4. Run Full Guard Wrapper

```bash
# Linux / macOS / Git Bash
bash scripts/run_security_guard.sh templates/sample-risky-changes.diff
```

```powershell
# Windows PowerShell
.\scripts\Invoke-SecurityGuard.ps1 -InputPath .\templates\sample-risky-changes.diff
```

---

## Repository Layout / Cấu trúc thư mục

- `SKILL.md` & `skills/git-pr-security-secret-guard/SKILL.md`: Agent skill definition (bilingual EN/VI).
- `scripts/secret_pii_scanner.py`: Python 3.12 stdlib scanner + `--self-test`.
- `scripts/pr_brief_compactor.ts`: Node 26 ESM `< 350 token` PR brief compactor.
- `scripts/precommit_hook_installer.js`: Safe `--dry-run` default pre-commit hook CLI.
- `scripts/run_security_guard.sh` & `scripts/Invoke-SecurityGuard.ps1`: End-to-end runners.
- `templates/sample-risky-changes.diff` & `templates/guard-policy.json`: Synthetic diff fixture and policy template.
- `references/secret-and-pii-detection-rules.md` & `references/low-token-pr-review-guide.md`: Detailed rule and workflow docs.

## License

MIT License - Copyright (c) 2026 VBC (`vbc-official`). See [LICENSE](LICENSE).
