# Weekly corpus baseline review — 2026-12-15

The [scheduled run 49412698711](https://github.com/rustcommons/rust-mirror/actions/runs/49412698711)
qualified main `ced1805c4e9e376026352b0ee79c6c909c760c3f` with real Cargo.
Its 21 cases comprise 14 clean and seven confirmed upstream differences; none
is a regression or `upstream_needs_review`. All three native guards passed.
Frozen replay reproduced 100 roots and a 186-version union. Eight live archives
passed their index checksums: 2,791,944 payload bytes in 1.635 seconds, within the
32 MiB budget.

## Classification review

- `top-crates`: both rust-mirror and Cargo refuse the exact `serde =1.0.229`
  and `serde_derive =1.0.229` profiles. The report records both exact upstream
  yank flips, independently qualifies the other roots, and explicitly says
  "yanked upstream". This is causal refusal agreement, not a resolver exemption.
- `reqwest-declared`: upstream additions move selected dependency versions,
  including serde 1.0.230, Tokio 1.54.2, rustls 0.23.49 and their closure changes.
  Full and filtered Cargo conformance and the over-selection guard pass.
- `tokio-full`: selected mio moves 1.2.5 to 1.2.6 and socket2 moves 0.6.5 to
  0.6.7. The index records those additions and Cargo agrees.
- The four lock cases (`ripgrep-12-1-1`, `rust-analyzer-2020-06-01`,
  `ripgrep-15-1-0`, `fd-v10-4-2`) retain identical native results and pinned
  selections. Their upstream reports concern changed index observations only;
  the original imported locks and checksums remain authoritative.

Bot-owned [issue #90](https://github.com/rustcommons/rust-mirror/issues/90)
correctly remains open and was updated with this run's commit, classifications,
yank notes and archive results. Ownership was checked using the dedicated
`rust-mirror-corpus` label, `github-actions[bot]` creator and
`<!-- rust-mirror-crate-corpus -->` marker, excluding pull requests.
The production release gate accepts run 49412698711 for current main because
its commit matches exactly. That does not grant coverage to a later baseline
merge: corpus-watched changes require fresh release-head qualification.

## Reviewed profile overrides and new evidence

The crates.io version records for
[serde 1.0.230](https://crates.io/api/v1/crates/serde/1.0.230) and
[serde_derive 1.0.230](https://crates.io/api/v1/crates/serde_derive/1.0.230)
were checked on 2026-12-15: both are non-yanked; their 1.0.229 predecessors are
yanked. Advance only those maintained roots to the next non-yanked patch,
retaining names, order, declared features and defaults. Record the former/new
pins and rationale in `source.profile_overrides`. This is not a ranking refresh.

Do not adopt the refused top-crates aggregate as an expected baseline, or copy
the weekly's shared index bundle over the old pinned profile: that would make
its replay incoherent. Instead collect a fresh, successful full Cargo recording
with the replacement profiles, preserving all native-only allowances and
requiring the ordinary full run without recording to qualify the final data.
The isolated recording workflow is evidence only and must be absent from this
PR's history and final diff. The frozen fixture, bundle and expected document,
product, workflows, dependencies and version remain unchanged.

[Recording dispatch 49428229825](https://github.com/rustcommons/rust-mirror/actions/runs/49428229825)
at `06982cde41dc694e9833907b09e5c46ea206c161` successfully qualified all
21 cases and 219 Cargo profiles, all three native guards and a clean live archive
sample. Copy only its changed top-crates, reqwest and Tokio expectations plus
its coherent index bundle. All native-only allowances are preserved exactly.
The maintained top-crates cohort has 100 roots and a 200-version union; frozen
replay still has 100 roots and 186 versions. The four lock expectations remain
byte-identical. This recording is bootstrap evidence; ordinary fast and full
runs on the final data head are required, and their IDs are reported in the PR.
