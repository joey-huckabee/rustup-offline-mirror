# OpenPGP dependency inventory, 2026-12-14; registry refresh 2026-12-21

The owner accepted the rPGP dependency footprint (option A, 2026-12-14).
This feature now uses published **pgp 0.23.0**, `default-features = false`,
from crates.io. No other direct dependency is added. The temporary git source
is removed from both locks; `deny.toml` retains `unknown-git = "deny"` and an
empty `allow-git`. No advisory, bans, license or source exception is added.

## Differences from the accepted inventory

The original [accepted inventory JSON](2026-12-14-openpgp-dependencies.json)
is retained unchanged, including its git-source identity and original MSRVs.
The current graph has **114 added name/version pairs** against main `4bad815`
(root and fuzz lock union): pgp directly and 113 transitive pairs. Exactly these
pairs differ from the accepted list:

| Change | Package | License | MSRV / reason |
| --- | --- | --- | --- |
| Added transitive | bp256 0.14.0 | Apache-2.0 OR MIT | 1.85; mandatory dependency of published pgp 0.23.0 |
| Added transitive | bp384 0.14.0 | Apache-2.0 OR MIT | 1.85; mandatory dependency of published pgp 0.23.0 |
| Replaced direct | git pgp 0.22.1 → registry pgp 0.23.0 | MIT OR Apache-2.0 | Declared MSRV 1.88 → 1.89 |
| Removed transitive | base64 0.22.1 | MIT OR Apache-2.0 | Published pgp reuses existing base64 0.23.1 |

No other accepted package version changes. Both new transitive packages use
already-accepted license alternatives and fit the Rust 1.90 MSRV. All packages
in this inventory have crates.io sources. The product keeps the explicit ring
TLS provider; no AWS-LC or alternative TLS provider is introduced. PGP compression
does not enable HTTP response decoding in ureq.

The resolved versions remain **rsa 0.10.0** and **crypto-bigint 0.7.12**, above
RustSec's patched minima 0.10.0 and 0.7.6. RUSTSEC-2023-0071 and
RUSTSEC-2026-0387 do not affect these locked versions. Full no-exception cargo-deny,
Rust 1.90, fuzz, network and release qualification are recorded in the PR before
it is marked ready. This is feature qualification, not a 0.7.0 release.

## Exact current crates.io inventory

Licenses and declared MSRVs come from Cargo metadata for both locked workspaces.
The comparison lists parallel versions as separate pairs. Fuzz introduces no
new fuzz-only dependency.

| Crate | Version | License | Declared MSRV |
| --- | --- | --- | --- |
| aead | 0.6.1 | MIT OR Apache-2.0 | 1.85 |
| aes | 0.9.4 | MIT OR Apache-2.0 | 1.89 |
| aes-gcm | 0.11.1 | Apache-2.0 OR MIT | 1.85 |
| aes-kw | 0.3.1 | MIT OR Apache-2.0 | 1.85 |
| argon2 | 0.6.0 | MIT OR Apache-2.0 | 1.85 |
| base16ct | 1.0.0 | Apache-2.0 OR MIT | 1.85 |
| base64ct | 1.8.3 | Apache-2.0 OR MIT | 1.85 |
| bitfields | 3.2.4 | MIT | 1.83.0 |
| bitfields-impl | 3.2.4 | MIT | 1.83.0 |
| blake2 | 0.11.0 | MIT OR Apache-2.0 | 1.85 |
| block-padding | 0.4.2 | MIT OR Apache-2.0 | 1.85 |
| blowfish | 0.10.0 | MIT OR Apache-2.0 | 1.85 |
| bp256 | 0.14.0 | Apache-2.0 OR MIT | 1.85 |
| bp384 | 0.14.0 | Apache-2.0 OR MIT | 1.85 |
| buffer-redux | 2.0.0 | MIT OR Apache-2.0 | 1.71 |
| byteorder | 1.5.1 | Unlicense OR MIT | 1.60 |
| camellia | 0.2.1 | MIT OR Apache-2.0 | 1.85 |
| cast5 | 0.12.0 | MIT OR Apache-2.0 | 1.85 |
| cfb-mode | 0.9.1 | MIT OR Apache-2.0 | 1.85 |
| cipher | 0.5.2 | MIT OR Apache-2.0 | 1.85 |
| cmac | 0.8.0 | MIT OR Apache-2.0 | 1.85 |
| cmov | 0.5.4 | Apache-2.0 OR MIT | 1.85 |
| convert_case | 0.10.0 | MIT | not declared |
| cpubits | 0.1.1 | MIT OR Apache-2.0 | 1.85 |
| crc | 3.4.0 | MIT OR Apache-2.0 | 1.83 |
| crc-catalog | 2.5.0 | MIT OR Apache-2.0 | not declared |
| crypto-bigint | 0.7.12 | Apache-2.0 OR MIT | 1.87 |
| crypto-primes | 0.7.2 | Apache-2.0 OR MIT | 1.85 |
| ctr | 0.10.1 | MIT OR Apache-2.0 | 1.85 |
| ctutils | 0.4.9 | Apache-2.0 OR MIT | 1.87 |
| curve25519-dalek | 5.1.0 | BSD-3-Clause | 1.85.0 |
| curve25519-dalek-derive | 0.1.1 | MIT/Apache-2.0 | not declared |
| darling | 0.20.11 | MIT | 1.56 |
| darling_core | 0.20.11 | MIT | 1.56 |
| darling_macro | 0.20.11 | MIT | 1.56 |
| dbl | 0.5.0 | MIT OR Apache-2.0 | 1.85 |
| der | 0.8.3 | Apache-2.0 OR MIT | 1.85 |
| derive_builder | 0.20.2 | MIT OR Apache-2.0 | not declared |
| derive_builder_core | 0.20.2 | MIT OR Apache-2.0 | not declared |
| derive_builder_macro | 0.20.2 | MIT OR Apache-2.0 | not declared |
| derive_more | 2.1.1 | MIT | 1.81.0 |
| derive_more-impl | 2.1.1 | MIT | 1.81.0 |
| des | 0.9.0 | MIT OR Apache-2.0 | 1.85 |
| dsa | 0.7.0 | Apache-2.0 OR MIT | 1.85 |
| eax | 0.6.1 | Apache-2.0 OR MIT | 1.85 |
| ecdsa | 0.17.1 | Apache-2.0 OR MIT | 1.87 |
| ed25519 | 3.0.0 | Apache-2.0 OR MIT | 1.85 |
| ed25519-dalek | 3.0.0 | BSD-3-Clause | 1.85 |
| ed448 | 0.5.0 | Apache-2.0 OR MIT | 1.85 |
| ed448-goldilocks | 0.14.0-pre.15 | Apache-2.0 OR MIT | 1.85 |
| elliptic-curve | 0.14.3 | Apache-2.0 OR MIT | 1.87 |
| ff | 0.14.0 | MIT/Apache-2.0 | 1.85 |
| fiat-crypto | 0.3.0 | MIT OR Apache-2.0 OR BSD-1-Clause | 1.83.0 |
| flate2 | 1.1.11 | MIT OR Apache-2.0 | 1.67.0 |
| fnv | 1.0.7 | Apache-2.0 / MIT | not declared |
| getset | 0.1.8 | MIT | not declared |
| ghash | 0.6.0 | Apache-2.0 OR MIT | 1.85 |
| group | 0.14.0 | MIT/Apache-2.0 | 1.85 |
| hash2curve | 0.14.0 | Apache-2.0 OR MIT | 1.85 |
| heck | 0.5.0 | MIT OR Apache-2.0 | 1.56 |
| hkdf | 0.13.0 | MIT OR Apache-2.0 | 1.85 |
| hmac | 0.13.0 | MIT OR Apache-2.0 | 1.85 |
| idea | 0.6.0 | MIT OR Apache-2.0 | 1.85 |
| ident_case | 1.0.1 | MIT/Apache-2.0 | not declared |
| inout | 0.2.6 | MIT OR Apache-2.0 | 1.85 |
| k256 | 0.14.0 | Apache-2.0 OR MIT | 1.85 |
| keccak | 0.2.3 | Apache-2.0 OR MIT | 1.89 |
| md-5 | 0.11.0 | MIT OR Apache-2.0 | 1.85 |
| nom | 8.0.0 | MIT | 1.65.0 |
| num_enum | 0.7.6 | BSD-3-Clause OR MIT OR Apache-2.0 | 1.70.0 |
| num_enum_derive | 0.7.6 | BSD-3-Clause OR MIT OR Apache-2.0 | 1.70.0 |
| ocb3 | 0.2.0 | Apache-2.0 OR MIT | 1.85 |
| p256 | 0.14.0 | Apache-2.0 OR MIT | 1.85 |
| p384 | 0.14.0 | Apache-2.0 OR MIT | 1.85 |
| p521 | 0.14.1 | Apache-2.0 OR MIT | 1.87 |
| password-hash | 0.6.1 | MIT OR Apache-2.0 | 1.85 |
| pgp | 0.23.0 | MIT OR Apache-2.0 | 1.89 |
| phc | 0.6.1 | Apache-2.0 OR MIT | 1.85 |
| pkcs8 | 0.11.0 | Apache-2.0 OR MIT | 1.85 |
| polyval | 0.7.3 | Apache-2.0 OR MIT | 1.85 |
| primefield | 0.14.0 | Apache-2.0 OR MIT | 1.85 |
| primeorder | 0.14.0 | Apache-2.0 OR MIT | 1.85 |
| rand | 0.10.5 | MIT OR Apache-2.0 | 1.85 |
| rand_core | 0.10.1 | MIT OR Apache-2.0 | 1.85 |
| replace_with | 0.1.8 | MIT OR Apache-2.0 | not declared |
| rfc6979 | 0.6.0 | Apache-2.0 OR MIT | 1.85 |
| ripemd | 0.2.0 | MIT OR Apache-2.0 | 1.85 |
| rsa | 0.10.0 | MIT OR Apache-2.0 | 1.87 |
| rustc_version | 0.4.1 | MIT OR Apache-2.0 | 1.32 |
| rustversion | 1.0.23 | MIT OR Apache-2.0 | 1.31 |
| sec1 | 0.8.1 | Apache-2.0 OR MIT | 1.85 |
| serdect | 0.4.3 | Apache-2.0 OR MIT | 1.85 |
| sha1 | 0.11.0 | MIT OR Apache-2.0 | 1.85 |
| sha1-checked | 0.11.0-rc.0 | MIT OR Apache-2.0 | 1.85 |
| sha3 | 0.12.0 | MIT OR Apache-2.0 | 1.85 |
| shake | 0.1.0 | MIT OR Apache-2.0 | 1.85 |
| signature | 3.0.0 | Apache-2.0 OR MIT | 1.85 |
| smallvec | 1.16.6 | MIT OR Apache-2.0 | not declared |
| snafu | 0.9.2 | MIT OR Apache-2.0 | 1.65 |
| snafu-derive | 0.9.2 | MIT OR Apache-2.0 | 1.65 |
| spki | 0.8.1 | Apache-2.0 OR MIT | 1.85 |
| sponge-cursor | 0.1.0 | MIT OR Apache-2.0 | 1.85 |
| strsim | 0.11.1 | MIT | 1.56 |
| strum | 0.28.0 | MIT | 1.71 |
| strum_macros | 0.28.0 | MIT | 1.71 |
| twofish | 0.8.0 | MIT OR Apache-2.0 | 1.85 |
| unicode-segmentation | 1.14.0 | MIT OR Apache-2.0 | 1.85.0 |
| unicode-xid | 0.2.6 | MIT OR Apache-2.0 | 1.17 |
| universal-hash | 0.6.1 | MIT OR Apache-2.0 | 1.85 |
| wnaf | 0.14.1 | Apache-2.0 OR MIT | 1.85 |
| x25519-dalek | 3.0.0 | BSD-3-Clause | 1.85 |
| x448 | 0.14.0-pre.12 | Apache-2.0 OR MIT | 1.85 |
| zeroize_derive | 1.5.0 | Apache-2.0 OR MIT | 1.85 |
| zlib-rs | 0.6.9 | Zlib | 1.75 |

Machine-readable current inventory: [JSON](2026-12-21-openpgp-dependencies.json).

The optional full license audit of the fuzz workspace has two pre-existing
conditions: its private package declares no license, and approved fuzz-only
libfuzzer-sys 0.4.13 carries `(MIT OR Apache-2.0) AND NCSA`, outside the product's
allowlist. Neither is introduced by this feature or enters the shipped graph;
no exception is added. Product cargo-deny checks cover every newly added
transitive package. CI's separate fuzz checks remain required.
