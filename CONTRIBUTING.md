# Contributing

This repository publishes a format, not a product. The contributions that
matter are the ones that show whether the format is real:

- An independent implementation that reproduces the test vector in `SPEC.md`
  byte-for-byte.
- An issue reporting an ambiguity or an error in `SPEC.md`.
- A documented real use of the format.

The `check` command must stay implementable without this binary: the scope hash
is SHA-256 over the exact bytes of `SHA256SUMS`, and `SPEC.md` contains a vector
you can verify with `shasum` alone.

To check the reference implementation:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Please open an issue before proposing changes to the format. Byte-stability of
existing artifacts takes priority over new fields.
