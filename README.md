# Touchstone

**A scope-signing protocol and its reference implementation. Not a product.**

> Your client asks for "one more small thing" after the call. Can you show
> exactly which bytes were agreed to — including the price — and prove nothing
> changed since?

This is what `check` prints on a real engagement (recorded 2026-12-09):

```sh
$ touchstone check acme --pubkey op.key.pub --buyer-pubkey buyer.pub
decision: skipped (prescreen opt-out; verified against inputs)
v1: hashes ok, 1 valid approval(s), 3770d34dc682363c022560d177fadc8fae648f03cd4c95c6da5a60e6445fc068
v1: buyer co-signature verified, key 1a6c37077be43fbf
cr-001: chain ok, 1 valid approval(s), 76cea9d57fd7270772281ca7046aa3f7e2adf0f779bee89d5f08d11fcc947e8a
cr-001: buyer co-signature verified
PASS
```

The protocol answers one question: *given a directory of files, did this named
person approve these exact bytes, and has anything changed since?* The scope
hash covers the price and the definition of done, so changing either breaks
every existing signature until someone signs again. The format, canonical JSON
rules, and a test vector you can check with `shasum` alone are in
[SPEC.md](SPEC.md) (`draft v1`, published 2026-12-09).

## What the protocol does

- A frozen version is a directory plus `SHA256SUMS`.
- The **scope hash** is SHA-256 over the exact bytes of that manifest.
- An **approval** is an Ed25519 signature over an ordered JSON payload: the
  scope hash, the signer's role and name, a timestamp, and the signer's `key_id`.
- A **buyer co-signature** is the same object signed with the client's own key,
  which never leaves their machine. Pinning it with `--buyer-pubkey` makes
  `check` fail without it.
- A **change** is a new version whose `brief.md` carries the previous hash. The
  link is inside the manifest, so it is covered by the change's own signature.

## Where this sits next to projects with real stars

Star counts from `GET https://api.github.com/repos/{owner}/{repo}`, captured
**2026-12-09 18:40 GMT+8**; you can re-run that call yourself. They measure
attention, not technical merit; the comparison below is about what the projects
actually do, as described in their own READMEs. OPA and cosign were deliberately
left out: policy evaluation and container signing are different problems, and
putting them in the same table made the comparison weaker, not stronger.

| Project (stars) | What it actually does | Where Touchstone is weaker | Where Touchstone differs |
| --- | --- | --- | --- |
| [github/spec-kit](https://github.com/github/spec-kit) **(154,692)** | Spec-driven development with a coding agent: constitution → specify → plan → tasks → implement → converge; plus bug-fix and idea-assessment processes, extensions, presets, catalogs | Much weaker: no agent integration, no templates, no workflows, no community catalog, no docs site. It solves the "scoped thinking before code" problem far better. | Spec Kit artifacts are editable Markdown; Touchstone hashes three files, puts the quote inside the hash, and requires a new signature when anything changes. |
| [Fission-AI/OpenSpec](https://github.com/Fission-AI/OpenSpec) **(76,743)** | "Agree before you build": each change is a folder with `proposal.md` / `specs/` / `design.md` / `tasks.md`; 30+ agent integrations, dashboard, beta Stores | Much weaker: one CLI, no agents, no dashboard, no stores, no telemetry, no 30-tool ecosystem. Its change-folder shape is the one ours most resembles. | No buyer key, no hash lock, no chain signature in OpenSpec. A change there is a workflow; here it is a signed version. |
| [git/git](https://github.com/git/git) **(64,686)** | Signed commits and tags; `ssh-keygen -Y sign` signs arbitrary files. The cryptography is already installed on most machines | Weaker: git is everywhere, needs no new binary, and carries an SSH/GPG identity story. We cannot claim novelty in the signing primitive. | Git signs whatever filename you point at; Touchstone defines **which** three files constitute the agreement, who may sign (operator/buyer), and that each version's hash is carried inside the next one. |
| [docusealco/docuseal](https://github.com/docusealco/docuseal) **(19,301)** | Open-source DocuSign: create, fill and sign digital documents, with an audit trail and a server UI | Much weaker on the legal/UX side: no identity binding, no qualified certificate, no document templates, no audit UI. Under eIDAS both are at best simple electronic signatures. | Buyer needs no account and no server: one offline HTML file signs a hash with WebCrypto. It is evidence of agreed bytes, not a contract. |
| [slsa-framework/slsa](https://github.com/slsa-framework/slsa) **(1,979)** / [in-toto/in-toto](https://github.com/in-toto/in-toto) **(1,064)** | Supply-chain provenance levels and a signed-step integrity framework | Weaker: no standard, no tooling, no adopters. Our chain covers a scope, not a software supply chain. | A three-file hash chain you can check with `shasum`, rather than a framework requiring producers, consumers and layout metadata. |

The honest summary: **within this set, Touchstone is stronger at exactly one
thing** — a scope hash that includes the price, a buyer co-signature made in an
offline browser page, and a version chain where each link is covered by its own
signature. It is weaker at everything else: authoring UX, agent integration,
identity, ecosystem, and legal weight. None of the projects above implements
that exact scope-hash + buyer-co-signature + per-version-chain combination;
that is a narrow format gap, not a market. Our own repository had **0 stars** at
the same capture — at this scale ±1 star is noise either way.

## Who this is for

**No audience below is a proven buyer.** GitHub API on 2026-12-09 18:53 GMT+8:
0 stars, 0 forks, 0 issues, no releases. Everything here is a hypothesis about
where to test, not evidence of demand.

- **Most plausible users: teams running coding agents, and the operators who
  govern them.** A human signs the scope before an agent run; `check` can be run
  afterwards as a receipt. The approver can be an internal tech lead, so this
  does not require a client to agree to sign. Treat them as users or
  integrators, not as demonstrated payers.
- **Cheapest place to get real runs: an operator dogfooding with agents.** But
  signing as both operator and buyer proves nothing — a second approver with a
  different key is required for the buyer check to mean anything.
- **Weak: freelancers.** Email plus a written change order covers most of it.
  The one honest pitch is that the price is inside the hash, so the format also
  protects the client from price creep.
- **Wrong half: accelerators, venture builders, VCs.** Their interesting
  question is idea quality; `prescreen` only checks completeness. Claude (AI,
  cloud sandbox) confirmed on 2026-12-09 that it returns `proceed` even when
  every intake field is `...`, given two dated evidence items (one supporting,
  one opposing) and confidence 4/5. Do not present it as idea screening.
- **Not for anyone expecting delivery enforcement.** See the limits below:
  `forbidden_paths` is recorded, not enforced, and nothing diffs a deliverable
  against a scope.

## Try it

```sh
cargo install --git https://github.com/C1-run/touchstone
mkdir demo && cd demo
touchstone init acme
touchstone keygen --out op.key
touchstone scope init acme
```

`init` writes `touchstone/acme/intake.json`, `evidence.jsonl`, `NOTES.md`, and
`scope.json`. Edit `touchstone/acme/scope.json` — it must have an `outcome`, at
least one `in_scope` item, and at least one `acceptance_checks` item. Money is a
decimal string, not a float; a `quote` is rendered into `brief.md`, so the price
is inside the signed bytes. Then:

```sh
$ touchstone scope freeze acme --no-prescreen
3770d34dc682363c022560d177fadc8fae648f03cd4c95c6da5a60e6445fc068

$ touchstone approve acme --key op.key --role operator --name "C1 operator"
C1 operator approved v1 3770d34dc682363c022560d177fadc8fae648f03cd4c95c6da5a60e6445fc068

$ touchstone check acme --pubkey op.key.pub
decision: skipped (prescreen opt-out; verified against inputs)
v1: hashes ok, 1 valid approval(s), 3770d34dc682363c022560d177fadc8fae648f03cd4c95c6da5a60e6445fc068
PASS
```

`prescreen` is an **optional authoring aid**, not part of the signed bytes. If
you want it, fill `buyer`, `problem`, `workaround`, `fatal_assumption`,
`outcome`, confidence ≥3 and two dated evidence items (one supporting, one
opposing), then run `touchstone prescreen acme` before freezing. Without
`--no-prescreen`, `scope freeze` still requires a `proceed` verdict. The opt-out
writes `verdict: "skipped"` into `decision.json` — it never fakes a `proceed`,
and `check` re-derives that record from `intake.json` + `evidence.jsonl`.

### The buyer co-signs in a browser

```sh
$ touchstone buyer-request acme --key op.key --out request.json
request.json
$ touchstone buyer-page --request request.json --out sign.html
sign.html
```

Send `sign.html` to the client. They open it by double-click, read the scope,
type their name and click Approve. The page re-computes every hash and
re-verifies the operator's signature before enabling the button, then offers
`approval.json`, `buyer.pub`, and their private `buyer.key` as downloads. No
server, no CDN, no upload. Back on your machine:

```sh
$ touchstone import-approval acme --file approval.json --pubkey buyer.pub
./touchstone/acme/scope/v1/approvals/2026-12-09T09-32-54Z-buyer-imported-real-buyer.json
$ touchstone check acme --pubkey op.key.pub --buyer-pubkey buyer.pub
decision: skipped (prescreen opt-out; verified against inputs)
v1: hashes ok, 1 valid approval(s), 3770d34dc682363c022560d177fadc8fae648f03cd4c95c6da5a60e6445fc068
v1: buyer co-signature verified, key 1a6c37077be43fbf
PASS
```

`buyer-sign --request --key --name --out` is the CLI equivalent; it accepts the
browser's JWK `buyer.key`.

**Browser requirements.** The page uses WebCrypto Ed25519
(`generateKey`/`importKey`/`sign`/`verify`). Per MDN browser-compat-data the
first supporting versions are Chrome/Edge **137**, Firefox **129**, Safari **17**
(iOS mirrors Safari); Chrome for Android mirrors Chrome. The page was actually
clicked through end-to-end on **Chrome 158.0.8127.108 (macOS, `file://`)** on
2026-12-09: verification banner passed, Approve enabled, `approval.json`
imported and `check` passed. Firefox and Safari were not exercised here — their
versions above are compatibility data, not test results.

### A change that adds work

```sh
$ touchstone change acme --title "add XLSX deliverable" --reason "client request" \
    --scope-file scope-v2.json --pubkey op.key.pub --buyer-pubkey buyer.pub
cr-001 76cea9d57fd7270772281ca7046aa3f7e2adf0f779bee89d5f08d11fcc947e8a

$ touchstone check acme --pubkey op.key.pub --buyer-pubkey buyer.pub
touchstone: cr-001 has no valid approval for its current hash
```

The new text lands in the two hashed files:

```sh
$ grep -n "XLSX" touchstone/acme/changes/cr-001/brief.md touchstone/acme/changes/cr-001/acceptance.yaml
touchstone/acme/changes/cr-001/brief.md:13:- XLSX export
touchstone/acme/changes/cr-001/brief.md:29:| XLSX export | 1 | 450.00 | 450.00 |
touchstone/acme/changes/cr-001/brief.md:41:- AC-03: XLSX sha256 equals 9c1f2e...
touchstone/acme/changes/cr-001/acceptance.yaml:13:    "pass_condition": "XLSX sha256 equals 9c1f2e..."
```

Then `approve` (defaults to the newest version), a fresh `buyer-request` /
`buyer-page` or `buyer-sign`, `import-approval`, and `check` again. Full output
of that final check is the block at the top of this README.

## What the signature actually covers

A frozen version hashes exactly **three** files:

| file | contains |
| --- | --- |
| `brief.md` | outcome, in-scope and out-of-scope items, acceptance checks, quote, version label, previous hash |
| `acceptance.yaml` | acceptance checks: id, pass condition, command, evaluator |
| `forbidden.paths` | forbidden path patterns |

`scope.json` is the working draft and is **not** hashed. `proposal.md` inside a
change directory is **not** hashed either — it holds the change title and
reason, which are deliberately outside the signed scope. `decision.json` is
also context, not a protocol field.

Two consequences that matter:

1. **A `change` must carry the new scope.** Without `--scope-file` the re-frozen
   content is identical to the parent except for the version label and the
   `Previous scope hash:` line, so the buyer would be signing an empty change.
   The reference CLI refuses this with `--scope-file is required`. The protocol
   itself does not forbid such a version; the tool will not produce one.
2. **There is no attachment mechanism.** To put an XLSX inside the signed bytes,
   write its SHA-256 into a scope text field — for example an acceptance check's
   `pass_condition` — which then lands in `brief.md` and `acceptance.yaml`. The
   XLSX file itself is never hashed by Touchstone.

## Verify without trusting this binary

```sh
$ shasum -a 256 touchstone/acme/scope/v1/SHA256SUMS
3770d34dc682363c022560d177fadc8fae648f03cd4c95c6da5a60e6445fc068  touchstone/acme/scope/v1/SHA256SUMS
```

If that does not equal the hash in the approval file, the approval is stale —
regardless of what any tool says. [SPEC.md](SPEC.md) has two fixed vectors you
can reproduce without Touchstone: §9 (scope hash, `printf | shasum -a 256`) and
§10 (a deterministic Ed25519 approval with key, payload, and signature). They
are what make the format implementable by someone who has never seen this code.

Artifacts are byte-compatible with a separate Go implementation of the same
protocol: each implementation's `check` passes on the other's engagements. Both
implementations were written by the same person, so this proves the spec is
unambiguous, **not** that anyone else wants the format.

## Reference implementation

No network, no daemon, no database. Everything is files in a directory.
Thirteen commands: `init`, `intake`, `evidence`, `prescreen`, `scope`, `keygen`,
`approve`, `change`, `buyer-request`, `buyer-sign`, `import-approval`,
`buyer-page`, `check`. `check` is the point — everything else exists to produce
something `check` can verify.

A historical pilot spec (not part of this repository) uses five authoring
commands — `agent-input`, `invite`, `handoff`, `dispute`, `report` — that are not
in this artifact. It cannot be run with this binary and is not a supported path.

## What this does not do

- **It is not a contract.** It is evidence of what two parties said at a moment.
  Enforceability depends on the agreement around it, not on this format.
- **It does not prove the work was done.** It proves the definition of done has
  not changed since it was signed.
- **It does not verify identity.** `key_id` is a fingerprint, not a person.
- **It does not hash attachments.** See "What the signature actually covers".
- **It does not enforce the scope.** `forbidden_paths` is written into the
  signed brief; nothing stops a build from touching those paths, and no diff is
  compared to the scope. A team wanting enforcement must supply that check.
- **It does not run code, deploy, or call an LLM.**

## Why this is not a product

Kept here because it is the most useful conclusion in this repository — the
table above makes the same point with projects that have real adoption:

- **The category is occupied by cheaper things.** Spec Kit and OpenSpec make
  scope and change authoring a solved problem for people already using coding
  agents; Fenscope, ScopeCtrl, and Crept do the same for one-minute change
  orders with zero setup. This needs a CLI, a keypair, and an approvals
  directory. The latter three were checked for existence and positioning in
  December 2026; their traction was not.
- **The layer above is occupied too.** in-toto and SLSA own software supply
  chains, with real standards and tooling. Other enterprise attestation
  products exist, but none are named here: their names could not be verified
  from a citable source during this pass. Their buyer is enterprise security,
  not a CLI user.
- **Cryptographic strength is not legal strength.** Under eIDAS this is at best
  a simple electronic signature: no identity binding, no qualified
  certificate — the same tier as clicking "I agree" in DocuSign, and harder to
  explain to a judge.
- **The gap is empty because nobody pays there.** At freelancer-scale disputes
  a PDF wins; at litigation scale the client already has lawyers and a real SOW.
- **It is not yet a format.** Two implementations, one author, no external
  reimplementation. Close to free to keep, but not literally costless: the two
  implementations must stay byte-compatible.

## Status and stop condition

Version 0.1.0. One authoritative test run, `cargo test --workspace` on
**2026-12-09 18:50 GMT+8**: **29 passed, 0 failed** — 21 protocol tests in
`core/tests/`, 6 unit tests in `core/src`, 2 buyer-page tests in `cli/tests/`;
no doc tests. `cargo clippy --workspace --all-targets -- -D warnings` and
`cargo fmt --all -- --check` were clean in the same run. Dependencies: `serde`,
`serde_json`, `sha2`, `ed25519-dalek`; CLI parsing, hex, and RFC 3339 are
implemented locally. Earlier reports of 26 and 28 tests described older
revisions of the same day; they are superseded by the number above.

**Verification record (2026-12-09).** All verification so far was done by AI
agents, not by an independent human: Claude (AI) in a cloud sandbox built the
repository on Linux and executed the README commands, the `cargo install --git`
line, and the §9 test vector; this assistant ran the macOS end-to-end flow
shown above — browser co-signature, version chain, installed binary, and both
SPEC vectors. The 2026-12-09 signature vector was generated with Node's
standard-library Ed25519 implementation. The implementation and documentation
were produced with AI assistance. Nobody outside this project has reported an
independent reproduction.

A format lives or dies by adoption, not by stars or revenue. **Sixty days after
publication: if there is no external reimplementation, no issue from anyone
other than the author, and no documented real use, archive the repository and
stop.** Published 2026-12-09, so the review date is **2027-02-07**.

## Layout

```
core/        the protocol (Rust only): canonical JSON, scope hash, Ed25519, version chain
core/tests/  protocol tests
cli/src/     the binary, 13 commands, and the page renderer
cli/assets/  the offline buyer signing page, embedded at compile time
cli/tests/   buyer-page tests
```

The page assets are presentation, not protocol: `core` contains no HTML or
JavaScript, and a verifier never needs them. They are compiled into the binary
with `include_str!` and have no external dependencies, CDN, or build step.

## License

MIT. See [LICENSE](LICENSE).
