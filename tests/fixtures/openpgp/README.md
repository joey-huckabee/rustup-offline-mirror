# OpenPGP fixtures

Rust 1.10.0 and 1.40.0 manifests and their matching `.asc` files were fetched
unchanged from `https://static.rust-lang.org/dist/channel-rust-VERSION.toml`
on 2026-12-14. They test historical signatures and metadata replay without archive
downloads. Test code checks them under the compiled pinned Rust primary key.

`alice-test-secret.asc` and `bob-test-secret.asc` are publicly distributed upstream
rPGP test keys from `tests/autocrypt/{alice,bob}@autocrypt.example.sec.asc` at
revision `4113869140cae807474ce8c1be5a0618c35aeaee`, MIT OR Apache-2.0.
They are known test material, never production secrets. Tests use them in process
to produce genuine revocations, expiry bindings and signatures. No shell/GnuPG,
network or additional randomness dependency is needed. Production verification
still pins the Rust primary key and refuses these test keys.

`rsa-test-secret.asc` is the public RSA v4 test vector from RFC 9580, copied from
pgp 0.23.0 `tests/rfc9580/v4-rsa/tsk.asc` (the MIT/Apache-2.0 rPGP test suite).
It exercises hash-policy refusals with genuine test signatures. Like Alice and
Bob, it is public test material, never a production secret. All files in this
folder are excluded from the published rust-mirror crate.
