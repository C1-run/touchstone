# Touchstone

**This is a protocol and a reference implementation, not a product.** It is
published so that the format can be checked, reimplemented, and argued with. It
is not for sale, it has no pricing page, and there is no plan to add one.

The protocol answers one question: *given a directory of files, did this named
person approve these exact bytes, and has anything changed since?* The scope
hash covers the price and the definition of done, so changing either breaks
every existing signature until someone signs again.

## Why this is not a product

Written down here because it is the most useful thing in this repository, and
because it is easy to forget.

- **The category is already occupied, and by cheaper things.** Four live tools
  (ScopeCtrl, Fenscope, Clovert, ScopeShield) do the same pitch: client asks for
  extra work, you get an AI-drafted change order in 60 seconds. All of them have
  zero setup. This one requires a CLI, a keypair, and an approvals directory. In
  that category, cryptographic rigor is friction, not a feature. Their existence
  and positioning were checked in December 2026; their traction was not.
- **The layer above is occupied too.** in-toto and SLSA own software supply
  chains; Hedera, EQTY Lab, and zCloak's Agent Trust Protocol own cryptographic
  proof of agent actions. Their buyer is enterprise security, with a six-month
  procurement cycle and no interest in a command-line tool.
- **Cryptographic strength is not legal strength.** Under eIDAS this is at best
  a simple electronic signature: the key is under sole control and the artifact
  is tamper-evident, but there is no identity binding and no qualified
  certificate. Legally it is the same tier as clicking "I agree" in DocuSign —
  and DocuSign is easier to explain to a judge.
- **The gap is empty because nobody wants it.** The only buyer who needs
  non-repudiation is one facing a dispute large enough to litigate; at that size
  they already have lawyers and a real SOW. At the size where a freelancer would
  use this, a PDF is enough. An unoccupied position is usually unoccupied for a
  reason.
- **It is not yet a format.** There are two implementations, Go and Rust, and
  both were written by the same person. Interoperability between them proves the
  spec is unambiguous; it does not prove anyone else wants it.

So: keep it as a format. A spec that can be checked with `shasum` is worth more
than a product that cannot find a buyer. This is close to free in code, but not
literally free — the two implementations still have to stay byte-compatible.

## What the protocol does

- A frozen version is a directory plus `SHA256SUMS`.
- The **scope hash** is SHA-256 over the exact bytes of that manifest.
- An **approval** is an Ed25519 signature over the scope hash, the signer's
  role and name, and a timestamp.
- A **buyer co-signature** is the same object signed with the client's own key,
  which never leaves their machine.
- A **change** is a new version whose `brief.md` carries the previous hash. The
  link is inside the manifest, so it is covered by the change's own signature.

Full format, canonical JSON rules, and a test vector checkable without this
software: [SPEC.md](SPEC.md).

## What the signature actually covers

A frozen version hashes exactly **three** files:

| file | contains |
| --- | --- |
| `brief.md` | outcome, in-scope and out-of-scope items, acceptance checks, quote, version label, previous hash |
| `acceptance.yaml` | acceptance checks: id, pass condition, command, evaluator |
| `forbidden.paths` | forbidden path patterns |

`scope.json` is the working draft and is **not** hashed. `proposal.md` inside a
change directory is **not** hashed either — it holds the change title and reason,
which are deliberately outside the signed scope.

Two consequences that matter:

1. **A `change` must carry the new scope.** Without `--scope-file` the re-frozen
   content is identical to the parent except for the version label and the
   `Previous scope hash:` line, so the buyer would be signing an empty change.
   The reference CLI now refuses this with `--scope-file is required`. The
   protocol itself does not forbid such a version; the tool will not produce one.
2. **There is no attachment mechanism.** To put an XLSX inside the signed bytes,
   write its SHA-256 into a scope text field — for example an acceptance check's
   `pass_condition` — which then lands in `brief.md` and `acceptance.yaml`. The
   XLSX file itself is never hashed by Touchstone.

## What it looks like

The client asks for an XLSX deliverable. The dev writes `scope-v2.json` with a
new acceptance check whose pass condition contains the file's SHA-256.

```sh
$ touchstone change acme --title "add XLSX deliverable" --reason "client request" \
    --scope-file scope-v2.json --pubkey op.key.pub
cr-001 4f3e6a9c956d8ef3e7c6adf5a9f10798c581cadaa5cea2876f561b39306a80fb

# the new text is inside the two hashed files:
$ grep deadbeef acme/changes/cr-001/brief.md acme/changes/cr-001/acceptance.yaml
cr-001/brief.md: - AC-02: XLSX sha256 equals deadbeef...
cr-001/acceptance.yaml: "pass_condition": "XLSX sha256 equals deadbeef..."

$ touchstone check acme --pubkey op.key.pub
touchstone: cr-001 has no valid approval for its current hash

$ touchstone approve acme --key op.key --role operator --name "you"
you approved cr-001 4f3e6a9c956d8ef3e7c6adf5a9f10798c581cadaa5cea2876f561b39306a80fb

$ touchstone buyer-request acme --key op.key --out cr-001.json
$ touchstone buyer-page --request cr-001.json --out sign.html
# the client opens sign.html, clicks Approve, sends back approval.json

$ touchstone import-approval acme --file approval.json --pubkey buyer.key.pub
$ touchstone check acme --pubkey op.key.pub --buyer-pubkey buyer.key.pub
v1:     hashes ok, 1 valid approval(s), bef977cc...
cr-001: chain ok, 2 valid approval(s), 4f3e6a9c...
PASS
```

The client signs in a browser, on their machine, with a key that never leaves
it. The page re-hashes every file and re-verifies the operator signature before
enabling the Approve button, so a tampered packet cannot be signed.

## Verify without trusting this binary

The scope hash is plain SHA-256 over a manifest:

```sh
shasum -a 256 scope/v1/SHA256SUMS
```

If that does not equal the hash in the approval file, the approval is stale —
regardless of what any tool says. That property is the whole point, and it is
why the verifier is not allowed to be a black box.

Artifacts are byte-compatible with the Go implementation of the same protocol:
each implementation's `check` passes on the other's engagements. That proves the
spec is unambiguous, not that anyone else uses it.

## Reference implementation

```sh
cargo install --path cli
```

No network, no daemon, no database. Everything is files in a directory. Thirteen
commands: `init`, `intake`, `evidence`, `prescreen`, `scope`, `keygen`,
`approve`, `change`, `buyer-request`, `buyer-sign`, `import-approval`,
`buyer-page`, `check`.

`check` is the product — everything else exists to produce something `check` can
verify.

The private pilot spec (`founder/touchstone-claude-pilot-spec.md`, not part of
this repository) uses five authoring commands — `agent-input`, `invite`,
`handoff`, `dispute`, `report` — that live in `pro/`. It requires the default
build with those features enabled, and cannot be run with the open build above.
It is a historical pilot document, not a supported path for this artifact.

## What this does not do

- **It is not a contract.** It is evidence of what two parties said at a moment.
  Enforceability depends on the agreement around it, not on this format.
- **It does not prove the work was done.** It proves the definition of done has
  not changed since it was signed.
- **It does not verify identity.** `key_id` is a fingerprint, not a person.
- **It does not hash attachments.** See "What the signature actually covers".
- **It does not run code, deploy, or call an LLM.**
- **The Linux binary has never been executed on Linux** by its author.

## Stop condition

A format lives or dies by adoption, not by stars and not by revenue.
**Sixty days after publication: if there is no external reimplementation, no
issue from anyone other than the author, and no documented real use, archive the
repository and stop.** Published 2026-12-09, so the review date is **2027-02-07**.
Both current implementations come from one person, so "two implementations" is
not yet evidence of a format.

## Layout

```
core/    the protocol: canonical JSON, scope hash, Ed25519 approvals, version chain
cli/     the binary (thirteen commands)
pro/     authoring aids (reports, OpenSpec overlay, dispute packets), local only
docs/    design notes and the Go-to-Rust comparison
```

`core` and `cli` are the published artifact. `pro/` is local-only and will not be
published; it is opinionated and not part of the format. The OpenSpec overlay
lives there and is arguably the one piece with a possible audience — if that
turns out to be true, it is a separate decision that needs its own evidence.
Build without it:

```sh
cargo build -p touchstone --no-default-features
```

## Status

Version 0.1.0. 33 tests, `clippy -D warnings` clean. Dependencies: `serde`,
`serde_json`, `sha2`, `ed25519-dalek`. CLI parsing, hex, and RFC 3339 are
implemented locally to keep the dependency surface at four crates.

Design notes and the Go-to-Rust comparison are in
[docs/rewrite-notes.md](docs/rewrite-notes.md).

## License

MIT. See [LICENSE](LICENSE).
