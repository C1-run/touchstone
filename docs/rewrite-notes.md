# Touchstone-rs

Rust rewrite of `tools/touchstone`. It is a local, offline Stage 01 scope freezer
for C1 Factory. One binary, no runtime, no LLM call, no code execution, no
deployment, no telemetry.

The 100-buyer panel found the central objection: an operator-signed hash proves
the bytes did not change, not that the buyer agreed. This version keeps the
same proof chain and adds a **buyer co-signature path** that `check` can enforce.

## Why Rust

Measured on this machine, 20 runs each, median wall-clock including process start:

| command | Go | Rust | change |
| --- | ---: | ---: | --- |
| `check cosign-pilot` | 10.24 ms | 6.86 ms | ~1.5x faster |
| `check panel-100` (104 evidence items) | 13.21 ms | 8.72 ms | ~1.5x faster |

Release binary: **807 KB** vs **5.1 MB** for the Go binary. Release profile uses
`opt-level=3`, `lto=true`, `codegen-units=1`, `strip=true`, `panic=abort`.

These are startup-inclusive measurements, not throughput claims. There is no
server, so "fast" means a cheap one-shot CLI.

## Build and test

```sh
cd tools/touchstone-rs
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```

Rust 1.99+ is used here; the crate itself targets edition 2021. Dependencies are
`serde`, `serde_json`, `sha2`, and `ed25519-dalek`. CLI parsing, hex, and RFC3339
are implemented locally to keep the dependency surface small.

## Compatibility

Artifacts are byte-compatible with the Go implementation:

- Go `check` passes on a Rust-created engagement.
- Rust `check` passes on a Go-created engagement.
- Scope hashes and approval payloads use the same canonical JSON, including Go's
  HTML escaping (`<`, `>`, `&`, U+2028/U+2029).

The Go directory is kept as a reference implementation. Do not edit both copies
for the same change.

## Commands

All existing Go commands work:

```sh
touchstone-rs init acme
touchstone-rs agent-input acme --file agent.json
touchstone-rs intake acme --buyer ... --confidence 4
touchstone-rs evidence add acme --claim ... --source ... --date ... --stance supports
touchstone-rs prescreen acme
touchstone-rs scope init acme
touchstone-rs scope freeze acme
touchstone-rs keygen --out operator.key
touchstone-rs approve acme --key operator.key --role operator-researcher --name "C1 operator"
touchstone-rs check acme --pubkey operator.key.pub
touchstone-rs handoff acme --pubkey operator.key.pub
touchstone-rs report acme --pubkey operator.key.pub
touchstone-rs dispute acme --pubkey operator.key.pub --said ... --built ... --wanted ...
```

`--root <dir>`, `--allow-unsigned`, `--format all|markdown|html|mermaid`, and
`--version cr-001` behave as in the Go version. Add `--timing` anywhere to print
elapsed milliseconds on stderr.

## Buyer co-signature workflow

This is the product change driven by the panel.

```sh
# 1. Freeze and get an operator-approved scope (as before).
touchstone-rs approve acme --key operator.key --role operator-researcher --name "C1 operator"

# 2. Generate a one-page invitation for the real buyer.
touchstone-rs invite acme --pubkey operator.key.pub

# 3. The buyer generates their own key and signs the SAME scope hash.
touchstone-rs keygen --out buyer.key
touchstone-rs approve acme --key buyer.key --role buyer --name "Real Buyer" \
  --hash <scope-hash> --version v1

# 4. Operator pins both keys. check now fails unless a role=buyer approval
#    exists and verifies under buyer.key.pub.
touchstone-rs check acme --pubkey operator.key.pub --buyer-pubkey buyer.key.pub
touchstone-rs report acme --pubkey operator.key.pub --buyer-pubkey buyer.key.pub
```

`report.md`, `dashboard.html`, and `dispute.md` now show `Buyer co-signature:
PRESENT (key …)` or `ABSENT (operator-signed only)`. That status is computed
from verified signatures; it is never hardcoded.

Without `--buyer-pubkey`, behavior is identical to the Go version. Operator keys
still count as approvals, but they never count as buyer co-signatures.

## Quote, and why it lives inside the hash

A scope can carry a priced quote. It is rendered into `brief.md`, which is one of
the files in `SHA256SUMS`, so the price is covered by the same signature as the
scope:

```json
"quote": {
  "currency": "USD",
  "valid_until": "2026-12-23",
  "line_items": [
    {"item": "login + overview page", "days": "3", "rate": "450.00", "amount": "1350.00"},
    {"item": "CSV export", "days": "1", "rate": "450.00", "amount": "450.00"}
  ],
  "total": "1800.00",
  "payment_terms": "50% on signature, 50% on acceptance",
  "not_included": ["extra screens", "native app"]
}
```

Money is a decimal **string**, never a float: a float in a signed document cannot
be re-serialised byte-identically across platforms, which would make the hash
unstable. Amounts are validated against `days x rate` and the total against the
sum of the line items, so a quote cannot quietly disagree with itself.

Changing a rate therefore changes the scope hash, and the buyer's existing
signature stops covering it. That is the intended behaviour: a price move is a
scope move.

`Scope` and `AcceptanceCheck` use `deny_unknown_fields`, so a misspelled block
(`"quotation"`) is an error rather than something silently dropped on the way to
the hash.

## Diagram

`report` writes `diagram.mmd`, a Mermaid flowchart generated from the scope
itself: in-scope items solid, out-of-scope items dashed, both capped with a
`+N more` node. The previous version drew Touchstone's own pipeline, which was
useless to a buyer. Labels are stripped of quotes, brackets and arrows so a
scope item cannot break the Mermaid syntax.

## Signing in a browser instead of a CLI

A real client will not install a binary. `buyer-page` turns a verified request
packet into one self-contained HTML file that the buyer opens by double-click:

```sh
touchstone-rs buyer-request acme --key operator.key --out request.json
touchstone-rs buyer-page --request request.json --out approve.html
```

The page re-derives every hash, rebuilds `SHA256SUMS`, and verifies the
operator's Ed25519 signature with WebCrypto before it enables the approve
button. It then generates an Ed25519 keypair in the browser, signs the approval,
and offers three downloads: `approval.json`, `buyer.pub`, and `buyer.key` (the
private JWK, needed to approve later changes). Nothing is uploaded; the file
works offline from `file://`.

The resulting `approval.json` is byte-identical to what `buyer-sign` produces,
so the operator imports it unchanged:

```sh
touchstone-rs import-approval acme --file approval.json --pubkey buyer.pub
touchstone-rs check acme --pubkey operator.key.pub --buyer-pubkey buyer.pub
```

`assets/buyer-sign.js` holds the canonical JSON encoding shared by the page and
the Rust verifier. It reproduces Go's escaping, so a signature made in a browser
verifies on the operator's machine; a change to that encoding breaks both at
once instead of silently producing unverifiable approvals.

Limit worth stating: the page proves the packet is internally consistent and was
signed by the key it names. It cannot prove that key belongs to the person you
think it does. The buyer should compare the operator key id shown on the page
with the one the operator sent through a channel they already trust.

## OpenSpec overlay

`overlay-freeze` / `overlay-sign` / `overlay-check` sign an existing
`openspec/changes/<name>/` directory instead of a Touchstone scope:

```sh
touchstone-rs overlay-freeze openspec/changes/add-export --key operator.key --out request.json
touchstone-rs overlay-sign --request request.json --key buyer.key --name "Buyer" --out approval.json
touchstone-rs overlay-check openspec/changes/add-export \
  --request request.json --approval approval.json \
  --pubkey operator.key.pub --buyer-pubkey buyer.key.pub
```

Only `proposal.md` and `specs/**` are signed. `design.md` and `tasks.md` are
excluded on purpose: they change while the work is done, and signing them would
require a new signature on every edit. Nothing is written into the OpenSpec
tree; the packet embeds file content so the buyer can verify without the repo.
`overlay-check` re-reads the directory and reports drift if the signed content
changed after signing.

## Tests

39 tests pass, including prescreen rules, deterministic scope hashing, tamper
detection, wrong-key rejection, decision tamper, change-chain links, handoff,
dispute, agentic input mode, report PASS/FAIL, Go-compatible JSON escaping,
enforcement of buyer co-signature, portable buyer packets, `change --scope-file`
carrying real content, rejection of future timestamps, the OpenSpec overlay
(including that `design.md` edits are not drift), and page generation (including
that a scope containing `</script>` cannot break out of the embedded JSON),
the quote block (rendered into the signed brief, arithmetic checked, and a price
change producing a different hash), unknown scope fields being rejected, the
diagram being generated from the scope, and browser JWK private keys loading in
the CLI.
`cargo clippy --all-targets -- -D warnings` is clean.

## Honest limits

- Stage 01 only. Does not run Build, Verify, Ship, or Measure.
- No LLM call, no code execution, no deployment, no telemetry.
- Agentic input is a validated JSON payload, not autonomous decision-making.
- Local Ed25519 keys are operator/buyer-signed evidence, not legal identity
  verification or non-repudiation. A named role is process evidence.
- `check` verifies hashes, signatures, and chain links. It does not judge whether
  the scope is commercially sound or whether demand is real.
- A passing check with buyer co-signature is still not proof of willingness to
  pay. It only proves the right parties signed the right bytes.

See `../touchstone/README.md` for the original artifact layout and workflow
details.
