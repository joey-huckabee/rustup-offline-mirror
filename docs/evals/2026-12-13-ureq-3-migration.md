# ureq 3 migration assessment

Scope: owner-authorized PR B, based on main `887e097` after the reviewed lock
refresh. No version bump or publication. Qualification below is pending until
exact-head hosted results are recorded in the PR.

## Existing use inventory and public API

The pre-migration inventory contains 36 lines mentioning ureq in eight product
source files (including one in an internal test). All uses were reviewed:

| File (base lines) | Uses | Migration boundary |
| --- | --- | --- |
| `src/network.rs` (13, 236, 617–652) | Rustls re-export, proxy URL parser, agent builders and sanitized errors | Direct existing Rustls dependency; explicit ring; HTTP URI/proxy parsing; custom TLS transport; typed errors |
| `src/publish.rs` (246–505) | Private Client agent/response, status handling, builder/private CA, destination parsing | Streaming `SendBody`, explicit status-response handling before any PUT; same preflight/GET validation |
| `src/resume.rs` (29, 44, 500) | Private HTTP Range helper, 416 restart and test agent | StatusCode and HTTP response-body reader; same offset/length/hash checks |
| `src/crates/source.rs` (43–134) | Private index/archive agents, request/response, retry status/header handling | Preserve Retry-After/report fields and attempts policy; keep status responses for bounded retry decisions |
| `src/crates/mirror.rs` (304) | Output-URL syntax validation | HTTP URI parse plus explicit malformed/zero-port refusal; no request |
| `src/crates/mod.rs` (31) | SparseIndex's private agent | Native request/response/body API; same metadata budget |
| `src/error.rs` (94–101) | Downcast/classify internal HTTP errors | StatusCode, Rustls/TLS and CONNECT auth errors; sanitized at boundary |
| `src/lib.rs` (86, 109) | HttpsSource's private tuple field and HEAD fallback | Agent remains private; 405/501 still mean unknown size |

**No ureq type occurs in an exported field, function/method parameter, return
type, type alias or re-export.** HttpsSource, SparseIndex and RegistrySource are
public wrappers with private agent fields. Client, transport helpers and the
new provider helper remain crate-internal. The public Result still returns a
boxed error; clients relying on undocumented concrete HTTP-error downcasts must
account for the dependency migration. This inventory does not authorize a release
version; that decision stays with the owner.

## TLS and HTTP compatibility

ureq 3.6 requires Rustls >=0.23.48 and defaults to AWS-LC. Disable default
features and enable rustls-no-provider/gzip; explicitly depend on the existing
Rustls crate with only ring/std/tls12/logging. One helper constructs ring, with
the owner-authorized item-level deprecation allowance. Rustls 0.23.49 also
deprecates implicit configuration builders; none is used. There is no process-wide
provider selection, new crypto implementation, trust exception or verification bypass.

ureq's high-level root options choose either Mozilla or specific DER
certificates, rather than extending Mozilla trust anchors. The internal TLS
transport adapter therefore passes the pre-existing Rustls ClientConfig to a
ClientConnection, over ureq's existing TCP/CONNECT transports. Rustls retains
chain/name/expiry/signature verification, the diagnostic verifier delegates to
WebPkiServerVerifier, and the same RootCertStore rules apply. Timeout forwarding
keeps the remaining connection-setup budget and resets read/write idle limits at
the socket operations. No global, call or response-body budget is configured.

HTTP status handling remains intentional: publishing sees statuses (including
404) for its all-files-absent preflight; crate retries see Retry-After with
429/503; ordinary transfers retain errors and typed 416 restarts. Requests keep
identity encoding and all existing response-length, range and hash checks.
Proxy credentials are passed through the proxy builder, not interpolated into a
credential-bearing URL; errors/events stay sanitized.

## Dependency graph

No new crypto crate or crypto provider is introduced. webpki-roots 1.x stays;
0.26 and the URL/IDNA/ICU subtree disappear. ureq's required HTTP implementation
adds five transitive crate names: bytes 1.12.2, http 1.6.0, httparse 1.10.1,
ureq-proto 0.7.2 and utf8-zero 0.8.1. Cargo metadata reports:

| Added transitive crate | License | Declared MSRV |
| --- | --- | --- |
| bytes 1.12.2 | MIT | 1.57 |
| http 1.6.0 | MIT OR Apache-2.0 | 1.57 |
| httparse 1.10.1 | MIT OR Apache-2.0 | not declared |
| ureq-proto 0.7.2 | MIT OR Apache-2.0 | 1.85 |
| utf8-zero 0.8.1 | MIT OR Apache-2.0 | not declared |

Both complete graphs (108 root, 112 fuzz packages) have no declared MSRV above
1.90; compilation/Clippy and hosted MSRV jobs qualify undeclared values too. No audit/license
policy exception is added. Direct Rustls is the same already-present TLS crate,
with defaults disabled; no unrelated direct dependency is added.

## Qualification

Existing network, publication, resume and crate test intent remains unchanged.
New regressions cover TLS progress beyond an idle window and a genuine idle
stall, delimiter-containing proxy secrets, redirect refusal, retained Mozilla
anchors with an extra CA, and independence from an unrelated process default.
The existing throttled upload regression exercises both publisher paths; the
existing fixture matrix covers TLS/auth/chain diagnostics, HEAD, cancellation,
Range and corrupt/oversized/truncated responses.

Exact-head CI must include MSRV 1.90, cargo-deny, zizmor, the fast corpus, Rustup
lifecycle, Cargo.lock import, crates MVP, Windows Nexus, fuzzing and the five-target
release dry run. Passing fixture tests alone is not a real-Nexus or production
network qualification claim. Hosted evidence will be linked in the PR before it
is reported green.

Sources checked 2026-12-13: [ureq 3.6 features and provider selection](https://docs.rs/ureq/3.6.0/ureq/),
[Rustls 0.23.48 notes](https://github.com/rustls/rustls/releases/tag/v%2F0.23.48),
[Rustls 0.23.49 notes](https://github.com/rustls/rustls/releases/tag/v%2F0.23.49).
