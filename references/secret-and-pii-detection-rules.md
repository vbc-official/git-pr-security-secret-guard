# Secret, PII & OWASP Detection Rules Reference

> Zero-token deterministic ruleset enforced by `scripts/secret_pii_scanner.py`.
> Bộ quy tắc quét cục bộ 0-token được thực thi bởi `scripts/secret_pii_scanner.py`.

## 1. Secret Detection Rules (27 Patterns)

All regexes for known provider prefixes are constructed dynamically in Python via string concatenation so no literal token signatures exist in the repository.

| Rule ID | Severity | Target | Notes |
| --- | --- | --- | --- |
| `SEC-001` to `SEC-006` | `CRITICAL` | GitHub Tokens | Classic PAT, Fine-grained PAT, OAuth, User-to-Server, Server-to-Server, Refresh |
| `SEC-007` to `SEC-008` | `CRITICAL` | AWS Credentials | Access Key ID (`AKIA` prefix + 16 chars) and Secret Access Key assignments |
| `SEC-009` to `SEC-011` | `CRITICAL` | AI Provider Keys | OpenAI Project/Legacy keys and Anthropic API keys |
| `SEC-012` | `HIGH` | Google / Gemini API Key | 39-char API key pattern |
| `SEC-013` to `SEC-014` | `CRITICAL`/`HIGH` | Slack Tokens & Webhooks | Bot/User/App tokens and Incoming Webhook URLs |
| `SEC-015` to `SEC-016` | `CRITICAL` | Stripe Live Keys | Live Secret and Restricted keys |
| `SEC-017` to `SEC-021` | `HIGH`/`CRITICAL` | Messaging & Email Keys | Twilio, SendGrid, Mailgun, Telegram Bot, Discord Bot |
| `SEC-022` | `CRITICAL` | Private Key PEM Headers | RSA, EC, DSA, OPENSSH, PGP private key headers |
| `SEC-023` | `MEDIUM` | Hardcoded JWT | Three-segment base64url JWTs |
| `SEC-024` | `CRITICAL` | Database URIs with Passwords | `postgres://`, `mysql://`, `mongodb://`, `redis://`, `amqp://` |
| `SEC-025` to `SEC-027` | `HIGH` | Generic & Zalo Secrets | Password/secret assignments, Zalo OA/App secrets, static Bearer tokens |

## 2. Vietnam & Global PII Rules

- **`PII-VN-001` (`HIGH`)**: Vietnam 12-digit Citizen ID (CCCD), e.g., synthetic `001099000000`.
- **`PII-VN-002` (`MEDIUM`)**: Vietnam Tax Code (MST, 10 or 10-3 digits) in `mst`, `tax_code`, or `ma_so_thue` assignments, e.g., synthetic `0100000000`.
- **`PII-VN-003` (`MEDIUM`)**: Vietnam mobile phone numbers (`+84` or `0` prefix with valid carrier prefixes), e.g., synthetic `0900000001`.
- **`PII-GL-001` (`HIGH`)**: Payment card numbers (13-19 digits) verified with the **Luhn checksum** to minimize false positives.
- **`PII-GL-002` (`HIGH`)**: US SSN format (`XXX-XX-XXXX` excluding invalid ranges).

## 3. OWASP Code Sinks

- **`OWASP-001` (`HIGH`)**: `eval(` and `exec(` dynamic execution sinks.
- **`OWASP-002` (`HIGH`)**: `subprocess.*(..., shell=True)` and `os.system(`.
- **`OWASP-003` (`HIGH`)**: SQL string concatenation or f-string/template interpolation in `SELECT`, `INSERT`, `UPDATE`, `DELETE`.
- **`OWASP-004` (`MEDIUM`)**: DOM XSS sinks (`innerHTML =`, `dangerouslySetInnerHTML`).
- **`OWASP-005` (`HIGH`)**: Insecure deserialization (`pickle.loads`, `yaml.load` without `SafeLoader`).

## 4. Inline Suppression

Use `guard:ignore` on a specific line only for verified false positives:

```python
example_var = "non_sensitive_placeholder"  # guard:ignore
```
