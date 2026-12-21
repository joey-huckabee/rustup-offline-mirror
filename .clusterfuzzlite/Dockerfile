# Pinned builder contains Rust nightly-2025-09-05 and cargo-fuzz; no installer download.
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:556a4635245ff76819ef848bb2247bc8e79d4c0310bf78627f8fe4af6d39da37
ENV RUSTUP_TOOLCHAIN=nightly-2025-09-05
COPY . /src/rust-mirror
COPY .clusterfuzzlite/build.sh /src/build.sh
WORKDIR /src/rust-mirror
