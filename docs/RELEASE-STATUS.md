# Release status

Release candidate: **0.7.0**, owner-authorized 2026-12-24; see
[notes and migration](releases/v0.7.0.md). Not yet published. Keep public-download
checks on v0.6.2 until the owner merges, tags and publication is verified.

Latest published release: **rust-mirror 0.6.2**, published 2026-12-15 UTC from
`ced1805c4e9e376026352b0ee79c6c909c760c3f`.

- [Release and ten assets](https://github.com/rustcommons/rust-mirror/releases/tag/v0.6.2),
  including the first `SHA256SUMS.asc`; [verification instructions](INSTALL.md).
- [Publication record](evals/2026-12-15-publication-0.6.2.md): registry checksum,
  tagged source bytes, docs.rs, fresh locked install and public native proofs.
- The original Trusted Publishing run failed its GNU registry path check after
  publication succeeded. The immutable crate includes one extra documentation
  file, `tests/corpus/README.md`; no yank. A commit-scoped check verifies those
  historical bytes. Future packages exclude it and share one exact allowlist.
- Public-download run `49472432267` passed GNU, musl and Windows. This is separate
  evidence and does not erase the original failed verify leg.

Earlier: [0.6.1 publication](evals/2026-11-22-publication-0.6.1.md).
