# Changelog

## 0.3.0

On 2026-12-24 a review got one answer from five panelists. Three seats were retired or
unreachable, nothing acted on it, and a one-seat review still printed like a review. This
release makes the panel heal itself and widens where it can heal from.

### Auto-replace dead panelists

Before every review, a seat that is **retired** (410, first failure) or **not found / degraded /
unreachable** (3 failures in a row) is replaced with a model that answered a real test prompt.
Busy, mis-keyed and unpaid seats are never swapped. The replacement keeps role and limits and is
logged to `health.json["replacements"]`. `--auto-replace` runs it now; `--no-auto-replace` or
`"auto_replace": false` turns it off; `--only` skips it.

### Search every free provider, not just the seat's own

A dead NVIDIA seat could only be refilled from NVIDIA, which on 2026-12-24 seated two Nemotrons —
one lineage counted twice. The search now covers every provider with a key that is free to probe.
Paid providers are never probed automatically.

### Four new free providers

Google AI Studio (Gemini), Groq, Mistral and Cerebras, all OpenAI-compatible. Default draw order:
NVIDIA, the direct free tiers, OpenRouter (50 requests a day at zero balance), OpenAI last.

### Strategy roles and `--roles`

Five roles for strategy questions — `status-quo-defender`, `overfitting-sceptic`,
`evidence-auditor`, `risk-of-ruin`, `execution-realist` — and `--roles` to apply any set for one
run without editing config.

### `--autopanel`

Discover a working panel from live catalogs instead of trusting a hand-written one. Dry run by
default; `--apply` writes it.

### Fixes

- `--suggest-swap` crashed with `KeyError: 'file'` when one candidate answered 400 "DEGRADED".
- 503 "high demand" and 529 are *overloaded*, 429 is *rate limited*, 402 is *billing* — previously
  "other". None of them triggers replacement.
- Dead models are recorded per gateway: NVIDIA retired `openai/gpt-oss-120b` while Groq still
  serves the same id.
- Lineage is inferred for ids with no vendor prefix (`llama-4-scout` on Cerebras is Meta, not
  "cerebras"), and vendor aliases fold together (`mistralai` = `mistral`).
- Probes used 1,200 tokens, which starved thinking models into empty answers; now 4,000.
- An OpenRouter seat no longer probes paid models when looking for a replacement.
- Non-chat models (speech, video, music, moderation, agent systems) are filtered from catalogs.

## 0.2.0

Three design flaws found by reviewers on Reddit within hours of publishing. All three were
real, and one was in the shipped default panel.

### Nothing inspected the prompt before fan-out

The diff went from file to payload verbatim, to every configured provider. Meanwhile the
README documented key handling in detail — fingerprints, mode 0600, Keychain — which implied
a care the data path did not have.

Dispatch now fails closed on credential-shaped material: private keys, AWS / GitHub / OpenAI
/ NVIDIA / Slack tokens, JWTs, bearer tokens, connection strings with inline passwords,
assigned secrets, Luhn-checked card numbers, and US SSNs. Reports line number and a redacted
excerpt, never echoes what it caught. `--allow-secrets` overrides.

Known limits are documented rather than papered over: base64-wrapped secrets, secrets split
across lines, and high-entropy strings with no prefix all get through. Line-by-line literal
matching cannot see them.

### Pattern matching cannot see proprietary data

A confidential algorithm or an unreleased strategy reads as ordinary code. Rather than grow
a worse detector inside a review tool, the pre-dispatch check is now a seam:

```json
"policy_hook": { "command": ["/usr/local/bin/your-guard"], "timeout": 60 }
```

stdin receives the exact bytes that would be dispatched; exit 0 allows, non-zero refuses and
stdout becomes the reason. Any DLP, guard, or in-house script satisfying that works. Fails
closed — a configured backend that is missing, hanging, or erroring blocks dispatch.

### Correlated panelists were counted as independent votes

The value of a panel is decorrelated blind spots, not headcount. Two models sharing a base
miss the same bug the same way and then agree, and naive majority logic promotes it.

Observed here: `gpt-oss` and `nemotron` independently asserted that `except Exception`
catches `KeyboardInterrupt`. It does not. Two votes, one error.

The shipped default panel had the flaw: `gpt-5.2` and `openai/gpt-oss-120b` are both OpenAI
lineage, so six seats were five perspectives. `--show` and every review now print a
CORRELATED PANELISTS block, and consensus means "2+ panelists of different lineage".

### Also

- Test suite no longer makes live API calls. It cleared the key env vars but resolution fell
  through to the Keychain, so on a machine with a real key the tests were billable. 123s → 3.2s.
- 30 tests, up from 13.

## 0.1.0

Initial release. Cross-vendor review over any OpenAI-compatible endpoint, nine review roles,
local configuration UI, reliability tracking with swap suggestions.
