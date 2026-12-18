# Low-Token PR Review Guide (<350 Tokens)

> How to combine local 0-token scanning with `< 350 token` AI PR briefs.
> Hướng dẫn kết hợp quét cục bộ 0-token với bản tóm tắt PR `< 350 token` cho AI review.

## Why 2-Stage PR Security Works

Sending raw `git diff` patches directly to an LLM wastes thousands of tokens on lockfiles, formatting, and boilerplate, and risks leaking secrets into external prompt logs.

1. **Stage 1 (0 Tokens, Local)**: Run `scripts/secret_pii_scanner.py` locally (or in `pre-commit` / CI) to block secrets, Vietnam/global PII, and OWASP sinks before any AI call happens.
2. **Stage 2 (<350 Tokens, Compact Brief)**: Run `scripts/pr_brief_compactor.ts` to produce a structured summary containing only:
   - Total files changed and `+added / -removed` line counts
   - Aggregated risk tags (`auth`, `secret-var`, `sql`, `exec-sink`, `xss-sink`, `vn-pii`, `db-uri`)
   - Per-file line deltas with automatic truncation so total output stays strictly under `350` tokens

## Recommended Workflow

```bash
# 1. Scan staged changes locally (0 tokens)
python scripts/secret_pii_scanner.py --staged --policy templates/guard-policy.json

# 2. Generate <350-token PR brief for AI review
node scripts/pr_brief_compactor.ts --staged
```

## Policy Tuning (`templates/guard-policy.json`)

- `fail_on`: Minimum blocking severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`). Default is `HIGH`.
- `ignore_rules`: Array of rule IDs (e.g. `["SEC-023"]`) if a repo intentionally stores test fixtures.
- `ignore_paths`: Substrings to skip during directory scans.
- `pr_brief.max_tokens`: Token budget cap (clamped `< 350`).
