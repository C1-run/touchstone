# Touchstone scope protocol v1

Status: draft v1, published as a format on 2026-12-09. There is no service, no
pricing, and no product behind it. There is no external implementation yet, so
"frozen" would overstate its status: the format may change if an independent
implementer finds an ambiguity. This document is the thing worth keeping; the
code in this repository is one implementation of it.

This document describes the only part of Touchstone that must be reproduced
byte-for-byte: how a frozen scope is hashed, how an approval is signed, and how
a chain of versions is verified. It is written so that an implementation in any
language can interoperate with this one. Nothing here depends on Rust.

The protocol answers one question: **given a directory of files, did this named
person approve these exact bytes, and has anything changed since?**

It does not answer whether the scope is good, whether the price is fair, or
whether the work was delivered. Those are human judgments and are out of scope.

---

## 1. Directory layout

```
<engagement>/
  intake.json                     input frame (not hashed)
  evidence.jsonl                  one JSON object per line (not hashed)
  decision.json                   prescreen verdict (not hashed)
  scope.json                      working draft (not hashed)
  scope/
    v1/
      brief.md                    hashed
      acceptance.yaml             hashed
      forbidden.paths             hashed
      SHA256SUMS                  the manifest
      approvals/
        2026-12-08T13-26-00Z-operator-researcher-c1-operator.json
  changes/
    cr-001/
      brief.md                    hashed, carries the previous hash
      ...
      SHA256SUMS
      approvals/
```

Only files listed in `SHA256SUMS` are covered by the hash. Everything else is
context and can be edited without invalidating a signature. In particular,
`decision.json` records an optional authoring-stage prescreen; it may say
`skipped` when the operator bypasses it. It is context, not a protocol field:
§8 does not require it. The reference CLI additionally re-derives that record
from `intake.json` and `evidence.jsonl` so it cannot be silently forged.

A frozen version hashes exactly three files: `brief.md`, `acceptance.yaml`, and
`forbidden.paths`. `scope.json` is the working draft and is not hashed.
`proposal.md` in a change directory is not hashed either, so a change title and
reason are outside the signed scope. Therefore running `change` without a
replacement scope re-freezes identical scope content and only changes the
version label and the previous-hash line; the protocol has no way to express
"only the title changed" versus "only the scope changed" unless the scope text
itself is supplied. There is no attachment mechanism: to cover an external file,
put its SHA-256 into a scope text field such as an acceptance check's
`pass_condition`.

The format does not forbid a version whose scope content is unchanged, but the
reference CLI refuses to create one: `change` requires a replacement scope.
That is a tool-level guard, not a protocol rule, and another implementation is
free to be more permissive.

## 2. `SHA256SUMS`

One line per covered file, in ascending byte order of the file name:

```
<lowercase hex sha-256 of the file bytes><two spaces><file name>\n
```

Rules:

- exactly two spaces between hash and name
- names are relative to the version directory, no leading `./`, no directories
- the file ends with a newline after the last line
- no blank lines, no comments, no header

`brief.md` and `acceptance.yaml` are always present. `forbidden.paths` is
present when the scope declares forbidden paths. Any additional file is allowed
and must be listed.

## 3. Scope hash

```
scope_hash = lowercase_hex(SHA-256(exact bytes of SHA256SUMS))
```

The hash is over the manifest, not over the individual files. This means the
hash is stable across line-ending and file-order changes as long as the manifest
is stable, and it means a verifier only needs the manifest plus the files.

A scope is **frozen** once its `SHA256SUMS` exists and its hash has been
recorded by at least one approval.

## 4. Canonical JSON

Approval payloads are serialized with these rules, matching Go's
`encoding/json` defaults for compact output:

- no whitespace between tokens
- object keys in the order declared in this document (not sorted)
- strings escaped minimally: `"` and `\` escaped, control characters as
  `\u00XX`, and additionally `<` → `\u003c`, `>` → `\u003e`, `&` → `\u0026`,
  U+2028 → `\u2028`, U+2029 → `\u2029`
- UTF-8 output, no BOM
- numbers are not used; every numeric-looking value in this protocol is a string

Implementations must not reorder keys. If your language sorts object keys, build
the payload with an ordered structure.

## 5. Approval object

```json
{
  "slug": "cosign-pilot",
  "version": "v1",
  "hash": "656a91c5f5117239c2613741bc3fb8f71874dbc2531fdec89c635c1e5878613d",
  "role": "operator-researcher",
  "name": "C1 operator",
  "at": "2026-12-08T13:26:00Z",
  "approved": true,
  "key_id": "1fb8d9fc8ec4a099",
  "signature": "60da38d5...a48400"
}
```

| field | rule |
| --- | --- |
| `slug` | 2–64 chars, `[a-z0-9-]`, starts alphanumeric |
| `version` | `v1` or `cr-NNN` with at least three digits |
| `hash` | the scope hash the signer intends to approve |
| `role` | free text, ≤128 chars; `operator` or `operator-*` for the dev side, `buyer` or `buyer-*` for the client side |
| `name` | free text, ≤128 chars |
| `at` | RFC 3339 UTC, second precision, `YYYY-MM-DDTHH:MM:SSZ` |
| `approved` | must be `true`; a `false` approval is not a signature over a decision |
| `key_id` | first 16 hex chars of the raw 32-byte Ed25519 public key |
| `signature` | 64-byte Ed25519 signature, lowercase hex, 128 chars |

`signature` is not part of the signed payload; `key_id` **is** part of it (see
§6). Both fields are present in the file. Step 7 of §8 enforces this by
requiring `key_id` to match the pinned public key.

## 6. Signing input

The signed bytes are the canonical JSON of this object, **without** the
`signature` field and **with** `key_id`:

```json
{"slug":"cosign-pilot","version":"v1","hash":"656a91c5f5117239c2613741bc3fb8f71874dbc2531fdec89c635c1e5878613d","role":"operator-researcher","name":"C1 operator","at":"2026-12-08T13:26:00Z","approved":true,"key_id":"1fb8d9fc8ec4a099"}
```

```
signature = Ed25519_sign(private_key, utf8_bytes(that JSON))
```

The signature is stored as 64 raw bytes, hex encoded. It is not base64 and it is
not DER. The same rule applies to buyer co-signatures: a buyer approval is an
approval object with a `buyer` role and the buyer's own `key_id`.

## 7. Version chain

A change request lives at `changes/cr-NNN/` and is hashed by the same rules.

Every `brief.md` in a change directory contains a line, at any position:

```
Previous scope hash: <hash of the immediately preceding version>
```

For `cr-001` the preceding version is `v1`; for `cr-002` it is `cr-001`.

The chain is valid when, for every change in ascending numeric order, the
recorded previous hash equals the hash of the version before it, and each change
carries at least one valid operator approval over its own hash.

Because the previous hash is inside `brief.md`, and `brief.md` is inside
`SHA256SUMS`, and the manifest is what gets hashed, **the link is covered by the
change's own signature**. Removing or reordering a change breaks the chain.

## 8. Verification procedure

A verifier performs these checks in order and stops at the first failure:

1. `SHA256SUMS` exists and every listed file exists.
2. Every file's SHA-256 equals its recorded hash. Extra files that are not
   listed are ignored.
3. `scope_hash` is recomputed from the manifest bytes.
4. For the version being checked, at least one approval file exists whose
   `hash` equals `scope_hash`, whose `approved` is `true`, and whose signature
   verifies under the pinned public key.
5. If a buyer key is pinned, at least one such approval must have a `buyer*`
   role signed by that key. An operator-only approval does not satisfy a buyer
   requirement.
6. For each change in order: the previous-hash line matches the prior version's
   hash, the change's own hash matches its approvals, and the buyer requirement
   is applied to the newest version.
7. `key_id` in the approval equals the first 16 hex chars of the public key used
   to verify. A mismatch is a failure even if the signature is valid.

A verifier that cannot pin a key must say so explicitly. "Unverified" is a
distinct state from "verified" and must never be displayed as success.

## 9. Test vector

Input file `SHA256SUMS`, exactly 239 bytes, ending with a newline:

```
e632c1a2fc561456268933f6c5e5349a5297886567dfd8716cdca4c2bcc48a69  acceptance.yaml
35e9dcafd87c724ad27010bd360df0dd998cfc4c3a7a8b83d0ec6be9da6e1356  brief.md
759f0ef005e0c6871ab145b8f7d578238c6cad85659ab068c63a4b036c102b61  forbidden.paths
```

Expected scope hash:

```
656a91c5f5117239c2613741bc3fb8f71874dbc2531fdec89c635c1e5878613d
```

This can be checked without Touchstone:

```sh
printf '%s\n' \
  'e632c1a2fc561456268933f6c5e5349a5297886567dfd8716cdca4c2bcc48a69  acceptance.yaml' \
  '35e9dcafd87c724ad27010bd360df0dd998cfc4c3a7a8b83d0ec6be9da6e1356  brief.md' \
  '759f0ef005e0c6871ab145b8f7d578238c6cad85659ab068c63a4b036c102b61  forbidden.paths' \
  | shasum -a 256
```

If your implementation produces a different hash for this input, it is not
interoperable, and no amount of passing internal tests will change that.

## 10. Approval signature vector

A second vector fixes the signing side. It uses the 32-byte seed
`0101010101010101010101010101010101010101010101010101010101010101` (raw RFC 8032
seed, not a JWK). The derived raw public key and its first 16 hex chars are:

```
public:  8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c
key_id:  8a88e3dd7409f195
```

The exact signed bytes (compact canonical JSON, field order as in §6):

```
{"slug":"vector-01","version":"v1","hash":"656a91c5f5117239c2613741bc3fb8f71874dbc2531fdec89c635c1e5878613d","role":"operator","name":"Test Signer","at":"2026-12-09T00:00:00Z","approved":true,"key_id":"8a88e3dd7409f195"}
```

The expected 64-byte signature, lowercase hex:

```
a1039ac1d1759a32f8899d3cdc0635cc9a1527690bc1608a77f2f5c674b461275a7f2a60414b90c17c2c6b9d78a3053d7865e0c554fb34ae825c3079ace5a906
```

An approval file using this vector must pass §8 step 4 with the public key
pinned. Any RFC 8032 implementation should reproduce the signature; the Rust
reference implementation has a permanent test for it. This check needs no
Touchstone binary — for example, with Node.js 18+ and no packages:

```js
const crypto = require('node:crypto');
const key = crypto.createPrivateKey({
  key: Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'),
    Buffer.alloc(32, 1)
  ]),
  format: 'der', type: 'pkcs8'
});
// sign the exact JSON line above as UTF-8 with Ed25519 and compare hex.
```

## 11. What this protocol does not do

- It is not a contract. It is evidence of what two parties said at a moment.
  Whether that is enforceable depends on the agreement around it, not on this
  format.
- It does not prove the work was done. It proves the definition of done has not
  changed since it was signed.
- It does not prove who controls a key. `key_id` is a fingerprint, not an
  identity. Binding a key to a legal entity is out of scope.
- It does not timestamp against an external clock. `at` is asserted by the
  signer and is only bounded by the verifier's own tolerance.
