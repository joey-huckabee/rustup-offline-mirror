# Weekly crate corpus triage, 2026-12-21

[Scheduled run 50807105885](https://github.com/rustcommons/rust-mirror/actions/runs/50807105885)
passed at `4d05bfc09ec6ff80c5df5b7bfe2a65bc3351186b`. Its full, non-recording
qualification checked 21 cases and 219 Cargo profiles: 14 clean cases, seven
upstream cases, no regressions and no `upstream_needs_review`. All three native
integrity guards passed. The frozen control reproduced 100 roots and its
186-version union. Eight current archives passed native fetch and independent
checksum checks: 4,518,696 payload bytes in 2.773 seconds, within the 32 MiB budget.

## Classification review

| Case | Classification and evidence |
| --- | --- |
| top-crates | Upstream: block-buffer 0.12.2 to 0.12.3, cc 1.14.0 to 1.15.0, jobserver 0.1.35 to 0.1.36, and Tokio 1.54.2 to 1.55.0; add selected libc 0.2.192 and smallvec 1.16.7 alongside versions still needed by pinned roots. Every added selection has a matching new index version. All 100 Cargo root oracles agree; union grows from 200 to 202. |
| reqwest-declared | Upstream: cc 1.15.0, hyper-rustls 0.27.11, libc 0.2.192, openssl 0.10.83, openssl-sys 0.9.119, smallvec 1.16.7 and Tokio 1.55.0 replace their earlier selected versions. Their index additions and exact Cargo agreement account for the changes; union remains 154. |
| tokio-full | Upstream: libc 0.2.191 to 0.2.192 and smallvec 1.16.6 to 1.16.7. Both new index versions are recorded and Cargo agrees; union remains 24. The declared Tokio root pin does not change. |
| lock-ripgrep-12-1-1 | Upstream index observations only; native selections, checksums and served selected lines are unchanged (55 versions). |
| lock-rust-analyzer-2020-06-01 | Upstream index observations only; native selections, checksums and served selected lines are unchanged (153 versions). |
| lock-ripgrep-15-1-0 | Upstream index observations only; native selections, checksums and served selected lines are unchanged (51 versions). |
| lock-fd-v10-4-2 | Upstream index observations only; native selections, checksums and served selected lines are unchanged (125 versions). |

Shared selected rows are unchanged in every affected case: there is no checksum,
dependency, identity or source-order mutation to waive. All changed real-root
profiles have exact Cargo agreement and zero native-only/Cargo-only selections.
The synthetic cases' existing deliberate over-selection allowances are preserved;
they are not expanded. Explanatory reason changes remain informational. Unselected
upstream additions (including a rustls prerelease) do not excuse selection changes.

## Tracking issue and release gate

The sole matching [issue #90](https://github.com/rustcommons/rust-mirror/issues/90)
correctly remains open. Its creator is `github-actions[bot]`, it carries label
`rust-mirror-corpus` and marker `<!-- rust-mirror-crate-corpus -->`, and it is not
a pull request. The tracking job updated it at 13:10:06 UTC with this run's exact
summary and commit. No unrelated issue was edited or closed during triage.

The production `release_check` function, using the live GitHub API, selects run
50807105885 for current main `4d05bfc09ec6ff80c5df5b7bfe2a65bc3351186b`: the
successful weekly ran on that exact commit. Baseline changes are watched paths;
a later merge containing this refresh needs fresh release-head qualification or
a subsequent qualifying weekly, rather than inheriting this result blindly.

## Reviewed baseline proposal

Adopt the successful full weekly's proposed top-crates, reqwest and Tokio
expectations and coherent sparse-index bundle. Preserve every root pin, declared
feature, default-feature choice, original project lock, synthetic expectation and
over-selection allowance. The four lock expectations remain byte-identical;
only their shared upstream index observations are refreshed. Keep all frozen
2026-11-13 inputs and expectations unchanged. This is not a ranking refresh, a
product/dependency change or an automatic merge.

Run ordinary fast PR and full dispatch qualification on the data branch; report
their run IDs in the PR before review. No release, tag or merge is authorized.
