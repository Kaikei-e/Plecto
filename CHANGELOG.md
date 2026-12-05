# Changelog

All notable changes to Plecto are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## Versioning policy (pre-1.0)

- **Binary / manifest**: while the version is `0.x`, a **minor** bump (`0.1 → 0.2`) may contain
  breaking changes to the manifest schema or CLI; they are always listed under **Changed** /
  **Removed** with a migration note. Patch bumps are always safe to take.
- **Library crates**: `plecto-host` / `plecto-control` / `plecto-server` are published from the
  same version as the binary. A change a downstream crate cannot compile against takes a
  **minor** bump too — including a change to the *type* a public signature exposes, such as the
  error type of a dependency re-surfaced through a public enum. `cargo semver-checks` runs on
  every release, but it compares type paths, so a dependency's major bump behind an unchanged
  path is a gap it cannot see; that judgement stays manual.
- **WIT contract**: the filter contract is versioned independently as `plecto:filter@<version>`,
  and **bumping the proxy never requires rebuilding a filter**. The upgrade rule now lives where
  the decision is made — [README](README.md#upgrading-two-independent-version-series) and
  [docs/operations.md](docs/operations.md#upgrading-two-independent-version-series) — rather than
  only here. The contract is published as a CNCF Wasm OCI Artifact to `ghcr.io` on every tagged
  release (`wkg publish`, ADR 000064); the published digest is recorded in that tag's release
  notes, the contract-side counterpart of the binary/image supply-chain record below.
- **Access log**: the field set of the `plecto::access` line is a contract on the same footing as
  the manifest schema. Adding, renaming, or removing a field is listed under **Changed** with a
  migration note; the typed field list is in
  [docs/operations.md](docs/operations.md#the-access-log-field-contract).
- **Release artifacts**: binaries and images are cosign-signed (keyless) with SBOMs attached —
  the same supply-chain bar Plecto's own filter loading enforces. Verify commands are in the
  release notes of each release.

## [0.17.1] - 2026-12-05

Patch release: locks the Wasmtime stack to `51.0.1` (17 security advisories disclosed 2026-12-04),
updates `rustls` to `0.23.48`, clears all 32 open npm Dependabot alerts (`node-tar`) and a new
`minimatch` advisory in the JavaScript example guests, moves the container runtime base from the
deprecated `cc-debian12` image to `cc-debian13:nonroot`, bumps the Rust toolchain pin to `1.100.1`
and guest `wit-bindgen` to `0.64`, and refreshes lockfiles and CI pins. No WIT contract, manifest
schema, CLI, `plecto::access` field, or library API change from 0.17.0 (`cargo semver-checks`
0.52.0 against crates.io 0.17.0: 208/208 checks pass, 71 skipped, no semver update required on each
of `plecto-host`, `plecto-control`, and `plecto-server` with `--default-features`). **Filters built
for earlier releases need no rebuild**: the contract stays at `plecto:filter@0.4.0` (all four
shipped contract versions keep loading), and the `wasm-tools` / `wit-component` series stays at
`0.263`.

### Security

- **Runtime: `wasmtime` 51.0.0 → 51.0.1** (`wasmtime-wasi` and `wasmtime-wasi-http` in lockstep,
  including `plecto/spike/streaming-async/host` and the previously stale `plecto/fuzz/Cargo.lock`),
  covering the 17 advisories fixed in the 2026-12-04 security release (`GHSA-6gh3-x826-qmwh`,
  `GHSA-wpp4-fx5c-2pjv`, `GHSA-grwg-pjfq-cww7`, `GHSA-5465-gf7f-ghgp`, `GHSA-ww46-ggg6-p7m4`,
  `GHSA-m52w-cccm-qw7c`, `GHSA-pv4f-cfmc-gph7`, `GHSA-52vg-7v39-w5jm`, `GHSA-w2v8-7333-jx5p`,
  `GHSA-68w3-gjjh-vrrc`, `GHSA-hp5q-cm98-8mcj`, `GHSA-fc7q-w4mv-833p`, `GHSA-3w86-2w25-m799`,
  `GHSA-6f38-8qp3-g7gf`, `GHSA-2w65-gj86-pqc2`, `GHSA-jhrw-5vg6-wjrr`, `GHSA-gwgc-gc57-mv5f`). No
  newly default-on Cranelift proposals; `wasm_gc(false)`, `wasm_exceptions(false)`, and
  `wasm_wide_arithmetic(false)` stay explicitly disabled in both engine configs.
- **TLS: `rustls` 0.23.46 → 0.23.48**: picks up the TLS 1.3 `EndOfEarlyData` record-boundary fix
  (mitigated in Plecto because `max_early_data_size` is pinned to `0`, 0-RTT off) and the RFC 9001
  QUIC `NewSessionTicket` fix, plus P-384 classical key-exchange reprioritization behind
  `X25519MLKEM768`.
- **JavaScript example guests clear 32 Dependabot alerts (`tar` 8.1.3) and `CVE-2026-141514`
  (`minimatch` 11.0.10)**: `filter-hello-js` and `filter-tokenlimit-js` transitively depended on
  `tar@7.5.24` (`CVE-2026-140234`–`140252`, fixed in `8.0.0` / `8.0.2`) via
  `@bytecodealliance/weval@0.5.1` (`"tar": "^7.5.19"`). Both `package.json` files add npm override
  `"tar": "8.1.3"` and raise the existing `"minimatch"` override from `11.0.9` to `11.0.10`
  (`GHSA-3924-r96c-gp9w`). Caveat: `node-tar` 8 removes Node.js Writable streams from
  `tar.extract()`, so `weval`'s `getWeval()` would fail if `enableAot` were turned on; neither
  guest enables `enableAot`, and no `tar` or `minimatch` code enters the built zero-WASI `.wasm`
  components. Lockfiles are regenerated from scratch (`npm audit` reports 0 vulnerabilities), and
  the documented Node requirement in both `build.sh` scripts and `filter-tokenlimit-js/README.md`
  moves to `>= 22`.
- **Container runtime image (`Dockerfile`)**: moves from `gcr.io/distroless/cc-debian12:nonroot`
  (deprecated and unbuilt since September 2026, `GoogleContainerTools/distroless#2129`) to
  `gcr.io/distroless/cc-debian13:nonroot`. The builder stage remains `rust:1.100.1-bookworm`
  (glibc 2.36) so standalone Linux release tarballs keep running on Debian 12 and Ubuntu 24.04
  while staying forward-compatible with Debian 13 (glibc 2.41); `plecto` links only `libc`,
  `libm`, and `libgcc_s`.
- **`RUSTSEC-2026-0543` (`chrono` via `sigstore` 0.15.1)**: still ignored in `plecto/deny.toml`
  because no `sigstore` release drops `chrono` yet (`sigstore/sigstore-rs#660`).

### Changed

- **Rust toolchain pin**: `1.100.0` → `1.100.1` (`plecto/rust-toolchain.toml`, `Dockerfile`, and
  `.github/workflows/{ci,release,bench}.yml`); workspace MSRV stays `rust-version = "1.100"`.
- **Guest toolchain: `wit-bindgen` 0.63 → 0.64** across all 18 Rust guest / fixture / bench / spike
  manifests, the vendored `plecto new-filter` template (`crates/plecto/templates/filter-template`),
  and the CI `wit-bindgen` CLI (`0.64.0`). `wit-component` (`0.263`) and the pinned `wasm-tools`
  CLI (`1.263.0`) stay held on the `0.263` series bundled by `wasmtime 51.0.1` (ADR 000114 /
  000125; `wasm-tools 1.264.0` waits for `wasmtime 52.0.0`).
- **Reference-filter shelf republished**: `filters/jwt` `0.1.13` → `0.1.14`, `filters/cors`
  `0.2.7` → `0.2.8`, `filters/apikey` `0.1.13` → `0.1.14`, `filters/extauthz` `0.2.5` → `0.2.6`
  (ADR 000080 — filter tags are immutable; `wit-bindgen` `0.64` updates generated component bytes,
  plus `sha2` `0.11.3` in `filter-jwt`). Compatibility matrix (`docs/reference-filters.md`) updated
  to match.
- **Dependency refresh**: all 21 tracked `Cargo.lock` files (and gitignored `plecto/fuzz/Cargo.lock`,
  which jumped from stale `wasmtime 50.0.3` / `redb 4.6.0` / `wit-component 0.261.0`), moving
  `redb` `5.0.0` → `5.0.1`, `brotli` `9.1.3` → `9.1.5`, `http` `1.5.0` → `1.6.0`, `sha2`
  `0.11.2` → `0.11.3`, `rcgen` `0.14.10` → `0.14.11`, and test-only `wat` `1.263.0` → `1.264.0`.
- **Polyglot guests & charting tooling**: `filter-hello-js` and `filter-tokenlimit-js` move
  `@bytecodealliance/componentize-js` `0.24.0` → `0.25.0`; `filter-tokenlimit-go` moves
  `github.com/tidwall/gjson` `v1.20.7` → `v1.21.2` (`match v1.2.0`, `pretty v1.3.1`), preserving
  `go 1.26.4` and `go.bytecodealliance.org/cm v0.3.0`; `performance/flint/package-lock.json`
  refreshes `jose` `6.2.18` → `6.3.0` (`npm audit` 0 vulnerabilities).
- **CI and local bench pins**: `actions/setup-node` `v7.1.0` → `v7.2.0`,
  `obi1kenobi/cargo-semver-checks-action` `v2.9` → `v2.10`, `docdag` `v0.8.0` → `v0.9.0`,
  `cargo-deny` `0.22.2` → `0.22.3`, and `bench/docker-compose.yml` moves `grafana/grafana`
  `11.4.0` → `13.3.2` (EOL / CVE cleanup) and `influxdb` `1.8` → `1.11`. `tinygo` stays held at
  `v0.44.0`: `v0.45.0` switches `-target=wasip2` to `wasi-libc`, emitting
  `wasi:cli/exit@0.2.12::exit-with-code`, which fails `wasm-tools component new` until both Go
  guests migrate off `wasi:cli/imports@0.2.0`.

## [0.17.0] - 2026-11-30

Minor-line release carrying the wasmtime 50 → 51 major bump ([ADR 000125](docs/ADR/000125.md),
amending [ADR 000096](docs/ADR/000096.md)), the `redb` 4 → 5 host-state backend bump, the
`wit-bindgen` 0.63 guest toolchain, and a dependency / CI-pin refresh across every workspace.
Minor rather than patch because the runtime's types are re-surfaced through public signatures —
`LoadError::Wasmtime(wasmtime::Error)` and `Host::pooling_allocator_metrics()` — so a downstream
crate naming wasmtime 50 types cannot compile against this build. `cargo semver-checks` cannot see
this (the type paths are unchanged), which is the gap the versioning policy above assigns to
manual judgement (the same call as 0.13.0 and 0.15.0). No WIT contract, manifest schema, CLI, or
`plecto::access` field change. **Deployed filters do not need a rebuild**: the contract stays at
`plecto:filter@0.4.0` and all four shipped contract versions keep loading.

Against the crates.io 0.16.3 baseline, `cargo semver-checks` reports no semver update required on
each of `plecto-host` / `plecto-control` / `plecto-server` (default features; 202 checks pass when
the release is judged as non-breaking). The T1 perf gate, pooled over 24 rounds with every
preflight uncontended, fails no invariant: 9 pass and 1 stays inconclusive. `dispatch_floor_us` is
0.87 ± 0.07 µs in 0.0–1.5 and `apikey_cost_us` 0.56 ± 0.07 µs in −0.2–1.4. `ratelimit_tax_us` is
−1.17 ± 1.33 µs against −0.6–1.2: in three of the 24 rounds the baseline arm dropped to 40–67k
rps (from 105–142k) under a mid-round host disturbance, which pulls the mean below the band's
fast-side edge. The other 21 rounds lie between −1.31 and +0.77 µs, and the interval's upper edge
(+0.16 µs) is inside the slow-side guard.

### Security

- **`filter-jwt` drops both of its advisory exceptions**: the verify-only RustCrypto stack moves
  together to `rsa` 0.10 / `p256` 0.14 / `sha2` 0.11 / `signature` 3 (`crypto-bigint` 0.7.11),
  which clears RUSTSEC-2023-0071 (`rsa` 0.9) and RUSTSEC-2026-0387 (`crypto-bigint` 0.5 via
  `p256` 0.13). The filter-local `deny.toml` that carried the two ignores is removed, so no
  independent lockfile in the repository carries an advisory exception any more
  (`docs/verification.md`). The component still links a single hash / signature / ASN.1 stack and
  still imports no `wasi:random`. An RSA JWK whose `n` or `e` decodes to zero bytes is rejected
  with an explicit error before key construction. Published as `filters/jwt` 0.1.13.

### Changed

- **Runtime: wasmtime 50.0.3 → 51.0.0** (`wasmtime-wasi` / `wasmtime-wasi-http` in lockstep, per
  the workspace's single-declaration rule; the streaming spike host in `spike/streaming-async`
  follows in its own workspace; [ADR 000125](docs/ADR/000125.md), amending
  [ADR 000096](docs/ADR/000096.md)). The ADR 000096 proposal audit confirms 51.0.0 introduces no
  newly default-on Cranelift proposals (the base is still `WASM3 | WIDE_ARITHMETIC`, and
  `wasm_component_model_map` defaults to `false`); `wasm_gc(false)`, `wasm_exceptions(false)`, and
  `wasm_wide_arithmetic(false)` stay explicitly pinned in both engine configs. 51.0.0 carries the
  50.0.x security fixes 0.16.3 already shipped, and adds a default cap on active fibers per store,
  a WASIp2 `outgoing-handler.handle` resource-leak fix, and a faster return path for host
  functions that never call the guest's `realloc`. No host source change beyond the engine audit
  comments. wasmtime 51's MSRV is 1.97.0, below the repository's `rust-version = "1.100"`.
- **`wit-component` 0.261 → 0.263 and the pinned `wasm-tools` CLI 1.261.0 → 1.263.0** (ADR 000114
  series parity: wasmtime 51 bundles the 0.263 wasm-tools series). The test-only `wat` follows to
  1.263, and the duplicate 0.261 `wasmparser` / `wasm-encoder` entries leave `Cargo.lock`.
- **Guest toolchain: `wit-bindgen` 0.62 → 0.63** across every Rust guest workspace (examples,
  host fixtures, bench filters, the streaming spike), the `plecto new-filter` template, and the
  CI `wit-bindgen` CLI. 0.63 was held back while the host was on the 0.261 series; it is in range
  on 0.263. `wit_bindgen::generate!` no longer takes `async: true` (functions declared `async` in
  WIT get async bindings by default), so `filter-streaming` and the spike guest drop the option.
  A filter scaffolded by `plecto new-filter` from this release depends on `wit-bindgen = "0.63"`;
  filters already built against 0.62 keep loading unchanged.
- **Reference-filter shelf republished**: `filters/jwt` 0.1.12 → 0.1.13, `filters/cors` 0.2.6 →
  0.2.7, `filters/apikey` 0.1.12 → 0.1.13, `filters/extauthz` 0.2.4 → 0.2.5 (ADR 000080 — filter
  tags are immutable). `filter-jwt` changes source and dependencies (see **Security**); the other
  three have no source change, but the `wit-bindgen` bump changes every entry's component bytes
  and the `wasm-tools` CLI bump changes the encoding of the two zero-WASI entries. The
  compatibility matrix (`docs/reference-filters.md`) is updated to match.
- **Host state backend: `redb` 4.5.0 → 5.0.0.** The on-disk file format stays at version 3, and
  the encoding change in 5.0 only affects tables holding `Option<&str>` / `Option<String>` /
  `Option<bool>` / `Option<char>`; Plecto's single state table is `&[u8]` → `&[u8]`, so an
  existing `[state] backend = "redb"` file opens unchanged and needs no migration. redb 5 locks
  database files with byte-range locks only, which is incompatible with redb 4.2 and earlier on
  Linux: do not let a Plecto release older than 0.16.0 (redb 4.2) open a state file that this
  release has open. An upgrade that overlaps the old and new process on one state file has to
  start from 0.16.0 or later; stopping the old process first has no such constraint.
- **`plecto dev` file watching: `notify-debouncer-mini` 0.7 → 0.8** (`notify` 8 → 9). A watcher
  rescan notice (the backend reported missed events) triggers a rebuild, since the changed paths
  are unknown at that point.
  `cargo-deny` allows `BSL-1.0` for `xxhash-rust`, which `notify` 9 brings in.
- **Dependency refresh** (`plecto/Cargo.lock` and the independent guest / bench lockfiles):
  `sigstore` 0.15.0 → 0.15.1, `hyper` 1.12.0 → 1.13.0, `h2` 0.4.20 → 0.4.21, `brotli` 9.1.1 →
  9.1.3, `zstd` 0.14.4 → 0.14.5 (`zstd-sys` 2.2.0, zstd 1.6.0), `clap` 4.6.7 → 4.6.10, `toml`
  1.2.1 → 1.2.3, and the test-only `jsonwebtoken` 11 → 12, among other patch-level moves.
- **Polyglot example guests**: `filter-hello-js` and `filter-tokenlimit-js` move
  `@bytecodealliance/componentize-js` 0.23.0 → 0.24.0 and drop their direct
  `@bytecodealliance/preview2-shim` dependency; `filter-tokenlimit-go` moves `gjson` 1.20.1 →
  1.20.7. No filter source change.
- **CI and release pins**: `wkg` 0.16.1 → 0.16.3, `cargo-deny` 0.20.2 → 0.22.2 (action v2.1.1 →
  v2.1.5), `zizmor` 1.32.0 → 1.33.1, `docdag` v0.6.0 → v0.8.0, Go 1.27.3 → 1.27.4 (`setup-go`
  v7.0.0 → v7.1.0), `sbom-action` v0.24.3 → v0.24.4, `cosign-installer` v4.1.3 → v4.1.4, and the
  `rust-toolchain` action commit (the toolchain itself stays at 1.100.0). `plecto/deny.toml` sets
  `unmaintained = "all"`: under `cargo-deny` 0.22.2 the default scope does not report an
  unmaintained transitive dependency, which left the documented RUSTSEC-2026-0543 exception
  (chrono via `sigstore`) matching nothing; the explicit scope keeps unmaintained crates anywhere
  in the graph blocking. Performance charting moves `flint-chart-mcp` 1.0.1 → 1.1.1. Development
  tooling only; nothing ships in the binary.

## [0.16.3] - 2026-11-21

Patch release: `wasmtime` / `wasmtime-wasi` / `wasmtime-wasi-http` move to 50.0.3 to clear
RUSTSEC-2026-0566 through RUSTSEC-2026-0587 (50.0.1 is affected; patched on the 50.0 line in
50.0.2 and 50.0.3), plus performance-gate tooling and benchmark-methodology updates. No WIT
contract, manifest schema, CLI, `plecto::access` field, or library API change from 0.16.2
(`cargo semver-checks` reports no breaking change). **Filters built for earlier releases need no
rebuild**: the contract stays at `plecto:filter@0.4.0`, the wasm-tools series stays at 0.261, and
the reference-filter shelf (`docs/reference-filters.md`) is unchanged from 0.16.2.

### Security

- **`wasmtime` 50.0.3**: the workspace floor moves from 50.0.1 to 50.0.3 (`wasmtime-wasi` and
  `wasmtime-wasi-http` in lockstep), covering RUSTSEC-2026-0566 through RUSTSEC-2026-0587.
  `cargo deny` additionally ignores RUSTSEC-2026-0543 (chrono unmaintained, informational): chrono
  enters only through `sigstore` 0.15.0, which has no release without it.

### Changed

- **T1 performance gate and open-loop loadgen (`bench/`)**: open-loop latency is split into send
  lag and wire time, the preflight catches single-process CPU hogs, and the gate's upper bands are
  lowered after a clean-host holdout. Development tooling only; nothing ships in the binary.
- **CI**: `docdag` is pinned to v0.6.0.

## [0.16.2] - 2026-11-14

Patch release: four-pillar data-plane optimization across `plecto-host`, `plecto-control`, and
`plecto-server` ([ADR 000124](docs/ADR/000124.md)), strict RFC 3986 §3.2.3 port-digit validation in
ingress authority normalization, a contended-host guard (`EX_TEMPFAIL`) and fast-side `lo` band
recalibration for the T1 performance gate, the `v0.16.1` Rust 1.100.0 performance snapshot refresh,
and lockfile security updates in the JavaScript example guests and `performance/flint`. No WIT
contract, manifest schema, CLI, `plecto::access` field, or breaking library API change from 0.16.1
(additive APIs in `plecto-host` / `plecto-control` / `plecto-server` are backwards-compatible, and
`cargo semver-checks` reports no breaking change across all three crates). **Filters built for
earlier releases need no rebuild**: the contract stays at `plecto:filter@0.4.0`, and the
reference-filter shelf (`docs/reference-filters.md`) is unchanged from 0.16.1.

### Security

- **JavaScript example guests take `minimatch` 11**: `filter-hello-js` and `filter-tokenlimit-js`
  pulled `minimatch` 10.2.6 (GHSA-g3hv-75wg-m249: denial of service through glob-part
  amplification) via `@bytecodealliance/componentize-js` → `jco` → `jco-std`. `jco-std` pins
  `minimatch` to exactly 10.2.6 up to its latest 0.11.0, so each guest's `package.json` adds an npm
  `overrides` entry for `minimatch` 11.0.8. `jco-std` only builds a `Minimatch` and calls `match()`
  in its Node `path.matchesGlob` shim, none of whose options or methods 11.0 removed, and neither
  guest imports that shim: the built components contain no `minimatch` code. Lockfiles regenerated
  from scratch as `just regen-js-lockfiles` does, under Node 26.13.0 / npm 11.20.0 (in-range
  build-tool updates come along: `jco` 1.42.0, `rolldown` 1.3.2, `tar` 7.5.23). No filter source,
  WIT contract, or build option changes, and nothing ships to the proxy or the reference-filter
  shelf.
- **Performance chart tooling (`performance/flint`)**: in-range lockfile update to `hono` 4.13.18
  and `@hono/node-server` 2.1.8 (GHSA-46wx-v44x-9hh2, GHSA-4m76-xfj5-7975, GHSA-3gg2-335m-rxc6,
  GHSA-4h7h-rv7c-7m2v, GHSA-h7mg-cq63-vhpq, GHSA-qv5m-9pm6-hqp3, GHSA-jpvv-r467-5p4w), which
  come in through `flint-chart-mcp` → `@modelcontextprotocol/sdk`. Local tooling only; no
  manifest change.

### Fixed

- **Ingress authority fallback port syntax (`plecto-server`)**: `has_valid_port_syntax` in
  `normalize_ingress_authority` now requires non-empty ASCII `DIGIT` bytes (`port.bytes().all(|b|
  b.is_ascii_digit())`) before `u16` range parsing, rejecting leading `+` forms (such as
  `example.com:+80`) that Rust's `u16::from_str` accepts, in strict alignment with RFC 3986 §3.2.3
  (`port = *DIGIT`) and RFC 9112 §3.2 ([ADR 000124](docs/ADR/000124.md)).

### Changed

- **Data-plane fast-path and extension-plane optimization (`plecto-host`, `plecto-control`,
  `plecto-server`; [ADR 000124](docs/ADR/000124.md), amending ADRs 000009, 000021, 000119)**:
  1. *Host sync dispatch & borrowed lowering (`plecto-host`)*: `engine::build_engine` sets
     `Config::concurrency_support(false)` when async WASI features (`outbound-http`,
     `outbound-tcp`, `fat-guest`) are not compiled in; zero-WASI filters (`needs_async_store ==
     false`) execute via synchronous `InstancePre::instantiate` and `TypedFunc::call` instead of
     fiber-backed `drive_call`; `ValidatedV02` / `ValidatedV03` pre-typecheck
     `HttpRequestV02V03Ref<'_>` once per instance to eliminate per-call `String` / `Vec<Header>`
     cloning on `0.2.0` / `0.3.0` contracts; `HostState` skips `SystemTime::now()` when
     `needs_wall_clock == false`; and `TrustedPool` notifies its condvar only when `waiters > 0`.
  2. *Deferred observability (`plecto-host::observe`)*: `TelemetrySink::needs_full_span` and
     `record_outcome` (defaulted for downstream `TelemetrySink` implementations) skip `FilterSpan`
     allocation, `SpanId` generation, wall-clock reads, and host log capture (`*_for_chain`) when
     only `NoopSink` or `MetricsSink` is active, while `FanOutSink` builds a `FilterSpan` at most
     once; `RequestTrace::to_traceparent_bytes(&self) -> [u8; 55]` formats W3C `traceparent` on the
     stack.
  3. *Single-pass routing & pre-parsed upstream authority (`plecto-control`)*: `normalize_path`
     validates and scans in a single pass returning `Cow::Borrowed` on plain paths; `HeaderLookup`
     matches directly against `&http::HeaderMap` while preserving static hop-by-hop and dynamic
     `Connection`-nominated header exclusion (RFC 9110 §7.6.1); `compile_route_order` pre-sorts
     routes by Gateway-API specificity at snapshot build time for first-match termination in
     `select_ordered`; and `UpstreamInstance` pre-parses `http::uri::Authority`.
  4. *Zero-projection filterless proxy path (`plecto-server`)*: `proxy_core_inner` matches routes
     via borrowed `ConfigSnapshot::match_route_parts` (`MatchedRoute<'a>`) and bypasses
     `HttpRequest` / `HttpResponse` / `Vec<Header>` projection entirely when `!route.has_filters()`
     (`copy_headers_direct` + `stream_response_direct`), formats `X-Forwarded-For` / `Forwarded` IP
     addresses into a `[u8; 48]` stack buffer, and borrows route/metrics metadata across
     `Attribution<'a>`, `compression::apply`, and `ServerMetrics::with_counters`.
  - *Measured effect*: Criterion `on_request/trusted_pooled` `-49.25%` (`1,915.68 → 972.25 ns`),
    `on_request/untrusted_fresh` `-51.33%` (`35.30 → 17.18 µs`), `find_route/16` `-50.50%` (`85.00
    → 42.08 ns`), `normalize_path/plain` `-47.55%` (`44.32 → 23.25 ns`); Valgrind `gungraun`
    instructions `-31.31%` (`27,959 → 19,204`) on `trusted_pooled` and `-26.89%` (`101,321 →
    74,077`) on `untrusted_fresh`; 3-round interleaved `bench-server` A/B proxy CPU/req `-15.90%`
    to `-17.08%` across all scenarios with `trusted` RPS `+21.19%` and `ratelimit` RPS `+18.20%`.
- **T1 performance gate contended-host guard & `lo` recalibration (`bench/perf/`)**:
  `bench/perf/host_load.py` and `bench/perf/run-perf.sh` refuse `just gate` with exit `75`
  (`EX_TEMPFAIL`) when host 1-minute load average exceeds `4.0` or `PROXY_CPUS` busy fraction
  exceeds `0.20` (`GATE_ALLOW_CONTENDED=1` overrides), recording `$RUN_DIR/host_load.txt`.
  `bench/perf/gate_tolerances.toml` recalibrates fast-side `lo` bounds (`dispatch_floor_us` `0.9 →
  0.0`, `apikey_cost_us` `0.3 → -0.2`, `ratelimit_tax_us` `0.5 → -0.6`) with `hi` ceilings
  unchanged, verified on an independent `n = 8` holdout (`10 pass, 0 fail, 0 inconclusive`,
  [ADR 000124](docs/ADR/000124.md)).
- **Performance snapshot refresh (`performance/`)**: refreshed `performance/README.md`,
  `performance/HISTORY.md`, `performance/data/{footprint.txt,openloop.json}`, and regenerated charts
  for the `v0.16.1` Rust 1.100.0 snapshot, with explicit annotations where carried-over scenarios
  retain earlier dated runs.

## [0.16.1] - 2026-11-14

Patch release: MSRV / CI / Docker toolchain pin follows Rust **1.100.0** (was 1.99.1), the
`streaming-body` test fixture now builds for `wasm32-wasip3` (Tier 2 since Rust 1.100.0,
[ADR 000123](docs/ADR/000123.md)), `plecto/Cargo.lock` gets an in-range dependency refresh, and the
reference-filter shelf is republished under the new guest toolchain. No WIT contract, manifest
schema, CLI, or public API change from 0.16.0, and `cargo semver-checks` reports no breaking
change on each of `plecto-host` / `plecto-control` / `plecto-server` (default features). **Filters
built for earlier releases need no rebuild**: the contract stays at `plecto:filter@0.4.0`.

### Changed

- **Toolchain / MSRV**: Rust 1.99.1 → 1.100.0 across `plecto/rust-toolchain.toml`,
  `plecto/Cargo.toml` (`rust-version = "1.100"`), the `dtolnay/rust-toolchain` steps in
  `.github/workflows/{ci,bench,release}.yml` (SHA unchanged: upstream added no master commit for
  1.100.0), the release binaries' `rust:1.100.0-bookworm` container, and `Dockerfile` (`ARG
  RUST_VERSION=1.100.0`).
- **`streaming-body` fixture (`examples/filters/filter-streaming`) moves to `wasm32-wasip3`**:
  following ADR 000003, the streaming test fixture now builds for `wasm32-wasip3` (promoted to
  Tier 2 in Rust 1.100.0) instead of `wasm32-wasip2`; the compiled component imports only
  `wasi:clocks` / `wasi:cli` @0.3.0 and links against the existing deny-by-default streaming Linker
  with no new capability. The `outbound-http` and `outbound-tcp` fixtures stay on `wasm32-wasip2`,
  and CI installs `wasm32-wasip3` in the `clippy`, `test-features`, and `guest-lint` jobs.
  `streaming-body` itself stays off by default: the `wit-bindgen` async half of the ADR 000021
  Stage 2 gate waits on wasmtime 51 (`wit-component` 0.262) under ADR 000114, and promotion needs
  its own ADR.
- **Dependencies (`plecto/Cargo.lock`)**: in-range refresh, no manifest change — `rustls-webpki`
  0.103.16 → 0.103.17, `rustls-pki-types` 1.15.1 → 1.16.0, `webpki-roots` / `webpki-root-certs`
  1.0.11 → 1.0.12, `zstd` 0.14.3 → 0.14.4 (`zstd-safe` 8.3.0, `zstd-sys` 2.1.3), `prost` 0.14.4 →
  0.14.6, `arc-swap` 1.9.5, `uuid` 1.29.2, `notify` 8.2.2 (`notify-types` 2.3.0),
  `brotli-decompressor` 6.3.1, `syn` 3.0.10, `cc` 1.11.2, `smallvec` 1.16.5, `bincode-next` 3.1.2,
  `const-oid` 0.10.3, `crc32fast` 1.5.5, among others.
- **Reference-filter shelf republished (`docs/reference-filters.md`,
  `plecto/examples/filters/filter-*`)**: `filters/jwt` 0.1.11 → 0.1.12, `filters/cors` 0.2.5 →
  0.2.6, `filters/apikey` 0.1.11 → 0.1.12, `filters/extauthz` 0.2.3 → 0.2.4 (ADR 000080 — filter
  tags are immutable). No filter source change: compiling the guest workspaces under rustc 1.100.0
  changes the stripped component bytes across all four shelf entries.

## [0.16.0] - 2026-11-06

Minor-line release refreshing the dependency graph across every workspace and the CI toolchain
pins. Minor rather than patch because two dependencies whose types are re-surfaced through public
signatures move to a new breaking line: `opentelemetry` 0.32 → 0.33 (`FilterSpan`'s public
`trace_id` / `span_id` / `kind` / `attributes` / `events` fields and `RequestTrace`'s accessors
expose its `TraceId` / `SpanId` / `SpanKind` / `Status` / `KeyValue` / `Event`) and `sigstore`
0.14 → 0.15 (`DevKeyError::Crypto` carries `sigstore::errors::SigstoreError` as its `source`). A
downstream crate naming the 0.32 / 0.14 types cannot compile against this build; `cargo
semver-checks` cannot see this (the type paths are unchanged), which is the gap the versioning
policy above assigns to manual judgement (the same call as 0.15.0). No WIT contract, manifest
schema, CLI, or access-log change. **Deployed filters do not need a rebuild**: the contract stays
at `plecto:filter@0.4.0`.

Against the crates.io 0.15.6 baseline, `cargo semver-checks` reports no semver update required on
each of `plecto-host` / `plecto-control` / `plecto-server` (default features). The T1 perf gate,
pooled over 24 rounds, fails no invariant: 8 pass, and 2 stay inconclusive with their point
estimates inside the band (`dispatch_floor_us` 1.13 ± 0.26 µs in 0.9–2.1, `ratelimit_tax_us` 0.55
± 0.38 µs in 0.5–2.4).

### Changed

- **`sigstore` 0.14.0 → 0.15.0 with `features = ["rustls-tls"]` (`plecto/Cargo.toml`)**. 0.15
  selects its crypto backend through a TLS feature and refuses to compile with neither:
  `rustls-tls` keeps aws-lc-rs as the single crypto backend ([ADR 000051](docs/ADR/000051.md)),
  `native-tls` would link OpenSSL. The feature's `oci-client` / `reqwest` hooks are weak (`?/`)
  and stay unbuilt — `cargo tree` confirms neither enters any build — although Cargo records
  them as `Cargo.lock` rows. 0.15 also moves its RustCrypto line together (`x509-cert` 0.3, `der`
  0.8, `spki` 0.8, `pkcs8` 0.11, `signature` 3). Cosign verification through the new backend is
  exercised by the existing negative conformance tests (untrusted key, tampered component, bad
  SBOM signature, SBOM for another component).
- **`opentelemetry` / `opentelemetry-proto` 0.32 → 0.33.1**: the trace data-model types and the
  `gen-tonic-messages` / `trace` proto modules Plecto uses are unchanged in shape; no source
  change.
- **`parking_lot` 0.12 → 0.13** (`lock_api` 0.5, MSRV 1.95): only `Mutex` / `RwLock`
  construction and `lock` / `read` / `write` are used; no source change. The dev-only `dhat` keeps
  its own 0.12.
- **`gungraun` 0.19 → 0.20** (dev / instruction-count benches): the `--baseline` /
  `--save-baseline` / `--callgrind-limits` flags `bench.yml` passes are unchanged, and
  `bench.yml` reads the `gungraun-runner` version from `Cargo.lock`, so the runner follows.
- **Workspace lockfile refresh** (in range): `hyper` 1.12.0, `h2` 0.4.20, `hyper-util` 0.1.21,
  `hyper-rustls` 0.27.10, `tokio-rustls` 0.26.6, `tokio-util` 0.7.20, `mio` 1.2.4, `aws-lc-rs`
  1.19.0 / `aws-lc-sys` 0.47.0, `quinn` 0.11.12, `redb` 4.5.0, `brotli` 9.1.1, `flate2` 1.1.11,
  `toml` 1.2.1, `serde_json` 1.0.154, `webpki-roots` 1.0.11, among others. Every satellite lockfile
  is refreshed too: the example filter guests, the host fixtures, `bench/loadgen`, the bench
  guests, and both halves of the streaming spike.
- **Reference-filter shelf republished**: `filters/cors` 0.2.4 → 0.2.5, `filters/apikey` 0.1.10 →
  0.1.11, `filters/jwt` 0.1.10 → 0.1.11, `filters/extauthz` 0.2.2 → 0.2.3 (ADR 000080 — filter
  tags are immutable). No filter source change: the guests' lockfile refresh (`bitflags` 2.13.2 in
  all four; `serde_json` / `smallvec` / `zerocopy` / `zeroize` in `filter-jwt`) changes the
  compiled bytes — built with the previous lockfiles, `cors` and `apikey` reproduce their
  published digests exactly, and with the new ones they do not.
- **Polyglot guest toolchains**: TinyGo 0.41.1 → 0.44.0 (sha256-pinned) with Go 1.26.4 → 1.27.3
  in the polyglot job (TinyGo 0.42 added Go 1.27 support); both Tier B Go guests still import
  only `wasi:{cli,clocks,filesystem,io,random}`. `filter-tokenlimit-go` takes `gjson` 1.18.0 →
  1.20.1. `wkg` 0.16.0 → 0.16.1 (sha256-pinned, CI and release).
- **JavaScript example guests declare `@bytecodealliance/preview2-shim` 0.25.0**. ComponentizeJS
  0.23.0 imports it without declaring it and got it only as an optional peer of `jco-std`, which
  npm 11 (Node 24 / 26) no longer installs under `npm ci` — the polyglot job's move to Node 26
  would have failed the JS guest builds with `ERR_MODULE_NOT_FOUND`. 0.25.0 is the version npm 10
  already resolved, so the build input is unchanged; both lockfiles are regenerated under Node
  26.13.0 / npm 11.20.0 (`just regen-js-lockfiles`), and the builds pass under npm 10 and npm 11.
- **CI**: GitHub Actions moved to their current releases, still pinned by commit SHA
  (`actions/checkout` v7.0.1, `actions/setup-go` v7.0.0, `actions/github-script` v9.0.0,
  `EmbarkStudios/cargo-deny-action` v2.1.1 — which bundles cargo-deny 0.20.2, the version the
  per-lockfile step already pins — and patch releases of the cache / artifact / Docker / cosign /
  SBOM actions); `zizmor` 1.30.0 → 1.32.0 (hash-pinned wheel) reports no findings, including its
  online audits that check each SHA against its tag; Go 1.27.0 → 1.27.3 for the docdag job.
- **Held deliberately**: `wasmtime` stays on 50.0.1 (51.0.0 is only at `rc.1`; Wasmtime's
  monthly cadence schedules it for 2026-11-20), so per [ADR 000114](docs/ADR/000114.md) `wit-component` / `wit-parser` stay on the
  0.261 series and the `wasm-tools` CLI on 1.261.0. `wit-bindgen` stays on 0.62 for the same
  reason: 0.63 depends on `wit-component` 0.262, newer than the host's 0.261 decoder; it moves
  with wasmtime 51. `generic-array` holds at 0.14.7 on `crypto-common` 0.1.7's `=0.14.7` pin.

## [0.15.6] - 2026-10-31

Patch release: lockstep update of `wasmtime` / `wasmtime-wasi` / `wasmtime-wasi-http` **50.0.0 →
50.0.1** (`cranelift-*` 0.137.0 → 0.137.1) across the workspace and the streaming-async spike host
to clear five RustSec advisories (`RUSTSEC-2026-0420` through `RUSTSEC-2026-0424`), `performance/flint`
lockfile alignment (`flint-bench` 1.0.1, `zod >= 4.6.6`), and refreshed `v0.15.5` instruction-count
benchmark documentation. No WIT contract, manifest schema, CLI, or public API change from 0.15.5,
and `cargo semver-checks` against the crates.io 0.15.5 baseline reports no semver update required on
each of `plecto-host` / `plecto-control` / `plecto-server` (default features). **Deployed filters do
not need a rebuild**: the filter contract stays at `plecto:filter@0.4.0` and the reference-filter
shelf is unchanged.

### Security

- **`wasmtime` / `wasmtime-wasi` / `wasmtime-wasi-http` 50.0.0 → 50.0.1 (`plecto/Cargo.toml`,
  `plecto/Cargo.lock`, `plecto/spike/streaming-async/host/Cargo.toml`,
  `plecto/spike/streaming-async/host/Cargo.lock`)** for five Wasmtime security advisories:
  - [RUSTSEC-2026-0420](https://rustsec.org/advisories/RUSTSEC-2026-0420)
    (`GHSA-hmmr-87qq-258j`): `wasip3` UDP `send` could deliver a datagram to an address only
    permitted for receiving.
  - [RUSTSEC-2026-0421](https://rustsec.org/advisories/RUSTSEC-2026-0421)
    (`GHSA-h4wp-g4x3-7398`): `wasi-http` p2 outgoing `content-length` validation.
  - [RUSTSEC-2026-0422](https://rustsec.org/advisories/RUSTSEC-2026-0422)
    (`GHSA-3982-jqvv-277m`): typed functions with `i31` or `nullref` arguments could panic due to
    insufficient type-checking (Plecto explicitly disables Wasm GC in `crates/host/src/engine.rs`).
  - [RUSTSEC-2026-0423](https://rustsec.org/advisories/RUSTSEC-2026-0423)
    (`GHSA-qw58-7h65-crq2`): cross-engine type confusion with host-created struct-types-with-supertypes
    (Wasm GC disabled in Plecto).
  - [RUSTSEC-2026-0424](https://rustsec.org/advisories/RUSTSEC-2026-0424)
    (`GHSA-6fr9-xmw9-5352`): unchecked memory usage when transferring borrowed resources between
    components.
- **`performance/flint` lockfile (`performance/flint/package.json`, `package-lock.json`)**: synced
  with `flint-bench` 1.0.1, added an explicit `zod >= 4.6.6` override, and removed the unused
  `pnpm-lock.yaml`.

### Changed

- **Performance documentation (`performance/README.md`, `performance/HISTORY.md`)**: recorded the
  `2026-10-31` (`v0.15.5`, Rust 1.99.1) teardown-excluded gungraun instruction-count measurements
  (`on_request/trusted_pooled` 28,290 vs `untrusted_fresh` 101,983 instructions, down 7.1% / 9.7%
  from `v0.15.2`) and contended-host T2/T1 verification notes.

## [0.15.5] - 2026-10-27

Patch release: MSRV / CI / Docker toolchain pin follows Rust **1.99.1** (was 1.97.1), `zstd` moves
0.13 → 0.14.3 (`zstd-safe` 8.2.0 / `zstd-sys` 2.1.2, clearing `RUSTSEC-2026-0403` and
`RUSTSEC-2026-0410`; the unused `wasmtime` `cache` feature is dropped so `wasmtime-internal-cache`
no longer pins `zstd` 0.13), dev/test profile debuginfo is tuned to `line-tables-only` for
workspace crates and `false` for third-party dependencies, and the reference-filter shelf is
republished under the new guest toolchain. No WIT contract, manifest schema, CLI, or public API
change from 0.15.4, and `cargo semver-checks` against the crates.io 0.15.4 baseline reports no
semver update required on each of `plecto-host` / `plecto-control` / `plecto-server` (default
features). **Deployed filters do not need a rebuild**: the filter contract stays at
`plecto:filter@0.4.0`.

### Security

- **Update `zstd` 0.13.3 → 0.14.3 (`zstd-safe` 7.3.0 → 8.2.0, `zstd-sys` 2.0.16 → 2.1.2) and drop
  the unused `wasmtime` `cache` feature (`plecto/Cargo.toml`, `crates/server/Cargo.toml`,
  `spike/streaming-async/host/Cargo.toml`)**: clears `RUSTSEC-2026-0403` (`zstd-safe` legacy-frame
  streaming decompression error path) and `RUSTSEC-2026-0410` (`zstd-sys` `wasm32` allocator shim).
  `plecto-server`'s production build uses `zstd` on the compress-only response path, and
  `plecto-host` never uses `wasmtime`'s on-disk module cache (`wasmtime-internal-cache`, the only
  transitive consumer of `zstd` 0.13 in `wasmtime`).

### Changed

- **Toolchain / MSRV (`rust-toolchain.toml`, `Cargo.toml`, `.github/workflows/*`, `Dockerfile`)**:
  `plecto/rust-toolchain.toml`, `plecto/Cargo.toml` (`rust-version = "1.99"`), CI
  (`dtolnay/rust-toolchain` SHA pin `683b588c487a`), the release bookworm container
  (`rust:1.99.1-bookworm`), and `Dockerfile` (`ARG RUST_VERSION=1.99.1`) all move to Rust 1.99.1
  (LLVM 23.1.1). Replace `AtomicU32::fetch_update` / `AtomicU64::fetch_update` calls in
  `crates/host/src/outbound_tcp.rs` and `crates/host/src/backend.rs` with `try_update` (stabilized
  and `fetch_update` deprecated in Rust 1.99.0).
- **Dev / test profile debuginfo (`plecto/Cargo.toml`)**: set `[profile.dev] debug = "line-tables-only"`
  and `[profile.dev.package."*"] debug = false` so local debug and test builds preserve `file:line`
  panic backtraces in workspace crates while omitting DWARF debuginfo for third-party dependencies
  (`wasmtime`/`cranelift`/`aws-lc`/`quinn`).
- **Reference-filter shelf republished (`docs/reference-filters.md`,
  `plecto/examples/filters/filter-*`)**: `filters/jwt` 0.1.9 → 0.1.10, `filters/cors` 0.2.3 → 0.2.4,
  `filters/apikey` 0.1.9 → 0.1.10, `filters/extauthz` 0.2.1 → 0.2.2 (ADR 000080 — filter tags are
  immutable). No filter source change: compiling the guest workspaces under rustc 1.99.1 changes the
  stripped component bytes across all four shelf entries.

## [0.15.4] - 2026-10-26

Patch release: T1 regression gate pooling cap and pre-CPU-window settle fingerprinting
(`bench/perf/*`, [ADR 000122](docs/ADR/000122.md)), TLS 1.3 negotiated key-exchange group
reporting in `plecto-loadgen tls`, full-batch connection-slot recovery regression coverage for
HTTP/1.1 `Upgrade` tunnels (`plecto-server`), and documentation / hardening guide alignment
(RFC 9846 §4.3.9 + `X25519MLKEM768` hybrid post-quantum key exchange, `RATELIMIT_CPU_US_PER_REQ`
decomposition, and `RUSTSEC-2026-0387` advisory exception rationale for the reference `filter-jwt`
guest). No WIT contract, manifest schema, CLI, or public API change from 0.15.3, and
`cargo semver-checks` against the crates.io 0.15.3 baseline reports no semver update required on
each of `plecto-host` / `plecto-control` / `plecto-server` (default features). **Deployed filters
do not need a rebuild**: the filter contract stays at `plecto:filter@0.4.0` and the
reference-filter shelf is unchanged.

### Changed

- **Cap sequential T1 gate round pooling and fingerprint `GATE_CPU_SETTLE_S` (`bench/perf/*`,
  [ADR 000122](docs/ADR/000122.md))**: `gate_verdict.py` now enforces `MAX_POOL_RUNS = 3` (refusing
  with exit 64 if more than 3 runs are transitively pooled), and `run-perf.sh` records
  `GATE_CPU_SETTLE_S` in `gate_params.txt` (`build_id.txt` SHA-256 input) so runs with different
  pre-CPU-window idle settle durations cannot be pooled together.
- **Report negotiated TLS 1.3 key-exchange group in `plecto-loadgen tls`
  (`bench/loadgen/src/main.rs`)**: `tls` now records
  `ServerConnection::negotiated_key_exchange_group()` (e.g. `X25519MLKEM768` under `aws-lc-rs`'s
  default `prefer-post-quantum` provider) and emits `kx_group` in both stdout and CSV output.
- **Extend HTTP/1.1 `Upgrade` per-IP slot regression test to verify full-batch recovery
  (`crates/server/tests/upgrade.rs`)**: `upgraded_tunnels_hold_their_per_ip_connection_slot_until_closed`
  now also drops all 256 active tunnels and verifies that a full second batch of 256 tunnels can be
  established without leaking `Arc<ConnGuards>`.
- **Documentation & hardening guide alignment (`performance/README.md`, `docs/hardening.md`,
  `docs/ADR/000122.md`, `bench/methodology.md`, `docs/verification*.md`)**:
  - Document HTTP/1.1 `Upgrade` tunnel connection-slot retention (`MAX_CONNECTIONS = 10,000` and
    `MAX_CONNECTIONS_PER_IP = 256`) under `Current security boundaries` in `docs/hardening.md`, and
    record the affected version ranges (`v0.4.0`–`v0.15.2` / `v0.7.0`–`v0.15.2`) in the 0.15.3
    security entry below.
  - Update TLS 1.3 resumption citations in `performance/README.md` to RFC 9846 §4.3.9 and §2.2
    (with RFC 9257 §4.2 / §6) and document the default `X25519MLKEM768` hybrid post-quantum key
    exchange.
  - Align the remaining `2026-10-24` T1 gate cells in `performance/README.md` with the 95 %
    Student-$t$ re-judgment (`9 pass, 1 inconclusive`), and document why `proc_cpu.py`'s
    `schedstat` and `/proc/<pid>/stat` agree across all 32 windows while the 11 s `powersave` idle
    settle shifts CPU-µs/req and `max_requests_per_instance = 65,536` (`IdleMiss::PoolFilling`)
    spawns replacement-instance tasks on `/ratelimit`.

## [0.15.3] - 2026-10-25

Patch release: HTTP/1.1 `Upgrade` tunnel connection-slot retention across the full tunnel lifetime
([ADR 000122](docs/ADR/000122.md), amending [ADR 000048](docs/ADR/000048.md) and
[ADR 000092](docs/ADR/000092.md)), teardown-excluded Gungraun LB pick instruction counts
(amending [ADR 000113](docs/ADR/000113.md)), sub-millisecond open-loop arrival pacing in
`plecto-loadgen`, and mathematical / statistical alignment of the T1 performance regression gate.
No WIT contract, manifest schema, CLI, or public API change from 0.15.2, and `cargo semver-checks`
against the crates.io 0.15.2 baseline reports no semver update required on each of `plecto-host` /
`plecto-control` / `plecto-server` (default features). **Deployed filters do not need a rebuild**:
the filter contract stays at `plecto:filter@0.4.0` and the reference-filter shelf is unchanged.

### Security

- **Retain global and per-source-IP connection guards across HTTP/1.1 `101 Switching Protocols`
  tunnels (`plecto-server`, [ADR 000122](docs/ADR/000122.md))**: `hyper`'s
  `http1::Builder::serve_connection(..).with_upgrades()` returns `Ok(())` as soon as the `101`
  response headers are written and hands the upgraded I/O stream to `hyper::upgrade::on`, which
  previously dropped `serve_conn`'s stack-held `OwnedSemaphorePermit` (`MAX_CONNECTIONS = 10,000`,
  [ADR 000027](docs/ADR/000027.md)) and `PerIpConnGuard` (`MAX_CONNECTIONS_PER_IP = 256`,
  [ADR 000092](docs/ADR/000092.md)) while the detached WebSocket tunnel remained open (CWE-770;
  affected versions: `v0.4.0`–`v0.15.2` for `MAX_CONNECTIONS` since [ADR 000048](docs/ADR/000048.md)
  and `v0.7.0`–`v0.15.2` for `MAX_CONNECTIONS_PER_IP` since [ADR 000092](docs/ADR/000092.md), on
  routes with `[route.upgrade]` enabled).
  Both guards are now bundled into `Arc<ConnGuards>` and moved into `upgrade_switch`'s spawned
  tunnel task alongside the circuit-breaker permit and load-balancer `Pick` guard (HTTP/2 streams,
  which have no HTTP/1.1 `Upgrade` path, receive `None` so per-stream atomic refcount traffic is
  avoided). `tunnel::run` also selects on the graceful-drain watch during the pre-splice
  `OnUpgrade` handshake so half-switched tunnels cannot stall shutdown.

### Fixed

- **Exclude `UpstreamGroup` teardown and cold first-pick initialization from `fastpath_inst`
  instruction counts (`plecto-control`, [ADR 000122](docs/ADR/000122.md))**: `lb_pick` and
  `lb_pick_maglev` in `crates/control/benches/fastpath_inst.rs` now warm one pick inside `group()`
  and return `Arc<UpstreamGroup>` out of the `#[library_benchmark]` function so teardown runs
  outside Callgrind's measured block (`lb_pick_rr` `2,114 → 225`, `lb_pick_p2c` `2,377 → 340`,
  `lb_pick_maglev` `2,277 → 282` instructions).
- **Eliminate 1 ms Tokio timer-wheel quantization in `plecto-loadgen openloop`
  (`bench/loadgen/src/openloop.rs`, [ADR 000122](docs/ADR/000122.md))**: `openloop` now sleeps to
  `scheduled - 1 ms` when `> 2 ms` remains and cooperative-spins via `tokio::task::yield_now()`
  through the sub-millisecond tail, removing the 0.2–1.4 ms schedule-latency plateau (`p50`
  `0.841 → 0.050 ms` at 103,026 req/s with 0 dropped requests).

### Changed

- **T1 regression gate statistical design, discrete-refill expectation, round pooling, and
  fixed-rate CPU-µs/req (`bench/perf/*`, `performance/*`, [ADR 000122](docs/ADR/000122.md))**:
  - `gate_verdict.py` now computes `ci_half` as the two-sided 95 % Student-$t$ half-width
    $t_{0.975,n-1}\cdot s/\sqrt{n}$ over paired per-round deltas (adding column `n` to `gate.csv`),
    replacing the 2–3-round sample half-range `(max - min) / 2`.
  - `run-perf.sh` (`gate` tier) runs 8 short paired rounds with even-round order counterbalancing,
    validates and transitively pools prior inconclusive runs via `GATE_POOL_FROM` (enforcing matching
    `build_id.txt` hashes across binaries, runtime `.component.wasm` guests, and `gate_params.txt`),
    and records fixed-rate 20,000 req/s proxy CPU-µs/req via `/proc/<pid>/task/*/schedstat`
    (`proc_cpu.py` / `ratelimit-cpu.js`).
  - `enforce_allowed_ratio` now divides by the exact discrete 1 s refill expectation
    `(capacity + (W - 1) * refill_per_s) / W` (`1,100.0 req/s` over 10 s, ratio `1.0000`), and
    `ipc_check.py` cross-checks Gungraun instruction counts against Criterion wall-clock times
    (`IPC <= 5.0`).
  - Re-measured `ws` (`21,348 B/tunnel` across 250 held tunnels on a clean process), `openloop`
    (`p50 = 0.050 ms`), and `gate` (24-round pooled + standalone 8-round holdout, both `10 pass`),
    and regenerated `performance/img/*.png`.

## [0.15.2] - 2026-10-24

Patch release: dual WASI 0.2 (`@0.2.x`) and WASI 0.3 (`@0.3.0`) host capability support across
`fat-guest`, `outbound-http`, `outbound-tcp`, and `streaming-body` ([ADR 000121](docs/ADR/000121.md),
amending [ADR 000036](docs/ADR/000036.md), [ADR 000060](docs/ADR/000060.md), and
[ADR 000063](docs/ADR/000063.md)), plus refreshed T1 / Criterion performance baselines and
Flint 1.0.1 charts. No WIT contract, manifest schema, CLI, or public API change from 0.15.1, and
`cargo semver-checks` against the crates.io 0.15.1 baseline reports no semver update required on
each of `plecto-host` / `plecto-control` / `plecto-server` (default features). **Deployed filters
do not need a rebuild**: the filter contract stays at `plecto:filter@0.4.0` and the
reference-filter shelf is unchanged.

### Added

- **Dual WASI 0.2 + 0.3 (`@0.3.0`) host capability linker (`plecto-host`,
  [ADR 000121](docs/ADR/000121.md))**: every host capability tier now registers its matching
  `wasmtime_wasi::p3` / `wasmtime_wasi_http::p3` interfaces alongside `p2` under the existing
  Cargo feature and `GuestCapabilities` opt-in gates, enforcing identical security and resource
  invariants across both WASI epochs:
  - **`wasi_minimal` (`fat-guest`)**: `p3::clocks`, `p3::random`, and `p3::cli` alongside `p2`,
    plus a custom `StdioStream` (`crates/host/src/stdio.rs`) implementing `AsyncWrite` directly on
    top of `HostLogBridge` so WASIp3 `stdout::write-via-stream` and `stderr::write-via-stream`
    drain line-buffered guest diagnostic frames without spawning intermediate background tasks.
  - **`outbound-http`**: `wasmtime_wasi_http::p3::add_to_linker` alongside `p2`, implementing
    `wasmtime_wasi_http::p3::WasiHttpHooks::send_request` over the shared `OutboundHttpPool` and
    enforcing the same SSRF validation (`check_url_and_resolve`), per-call request budget, header /
    body caps, and DNS pinning before opening a connection.
  - **`outbound-tcp`**: `p3::sockets` (`ip-name-lookup` and `types`) alongside `p2`, enforcing the
    same `tcp_connect_hosts` allowlist, literal-IP CIDR guard, DNS-resolved IP CIDR guard, and
    per-call socket budget (`consume_socket` / `release_socket`). Because WASIp3 splits `connect`,
    `send`, and `receive` across independent async host entries, `P3SocketLease` retains the
    socket quota slot across the receive `StreamReader` until stream drop or store teardown.
  - **Tokio timer driver on the synchronous `block_on_wasi` bridge (`crates/host/src/runtime.rs`)**:
    when `fat-guest` or `streaming-body` is compiled in, `block_on_wasi` enters an ambient
    process-wide `current_thread` Tokio runtime context (with the time driver enabled) only when
    not already inside a Tokio runtime, allowing `wasi:clocks/monotonic-clock@0.3.0` (`wait-for` /
    `wait-until`) to register timer resources while keeping single-poll fast paths allocation-free.

### Changed

- **Performance baselines and charts (`performance/README.md`, `performance/HISTORY.md`,
  `performance/flint/package.json`, `performance/img/*.png`)**: recorded 2026-10-24 Criterion
  WASM micro-benchmark (`on_request/trusted_pooled` 2.20 µs, `on_request/untrusted_fresh` 27.92 µs,
  `filter_load/trusted_cold` 7.75 ms) and T1 E2E regression gate (`10 pass, 0 fail, 0 inconclusive`,
  `dispatch_floor_us` 1.1714 ± 0.0330 µs) measurements on Wasmtime 50.0.0 + dual WASI 0.2/0.3, and
  regenerated the 21 performance charts with `flint-chart-mcp` 1.0.1.

## [0.15.1] - 2026-10-24

Patch release: lockfile updates for two RustSec advisories (`ctutils` 0.4.2 → 0.4.5 and `tokio`
1.53.1 → 1.54.1) and documentation alignment across the READMEs and roadmap. No WIT contract,
manifest schema, CLI, or public API change from 0.15.0, and `cargo semver-checks` against the
crates.io 0.15.0 baseline reports no semver update required on each of `plecto-host` /
`plecto-control` / `plecto-server` (default features). **Deployed filters do not need a rebuild**:
the filter contract stays at `plecto:filter@0.4.0` and the reference-filter shelf is unchanged.

### Security

- **`ctutils` 0.4.2 → 0.4.5 (`plecto/Cargo.lock`)** for
  [RUSTSEC-2026-0385](https://rustsec.org/advisories/RUSTSEC-2026-0385): `ctutils::Choice`
  mask-generation `const fn` helpers could emit branch instructions on common targets, and `u128`
  comparisons could emit branches on 32-bit targets. Pulled transitively via `sigstore` key
  handling on the offline provenance verification path. No source change.
- **`tokio` 1.53.1 → 1.54.1 (`plecto/Cargo.lock`, `bench/loadgen/Cargo.lock`,
  `plecto/spike/streaming-async/host/Cargo.lock`)** for
  [RUSTSEC-2026-0386](https://rustsec.org/advisories/RUSTSEC-2026-0386):
  `tokio::io::unix::AsyncFd` safe constructors (`new`, `with_interest`, `try_new`,
  `try_with_interest`) accepted any `T: AsRawFd` without proof of file-descriptor ownership or
  lifetime, violating I/O safety. Plecto does not construct `AsyncFd` directly; the workspace and
  independent benchmark/spike lockfiles take the patched release. No source change.

### Changed

- **Documentation (`README.md`, `README.ja.md`, `docs/ROADMAP.md`)**: updated milestone progress
  summaries and inline-dispatch performance figures (~1.4 µs/req pooled no-op dispatch floor) to
  match landed M2 / M3 / M5 / M6 capabilities.

## [0.15.0] - 2026-10-21

Minor-line release carrying the wasmtime 49 → 50 major bump ([ADR 000120](docs/ADR/000120.md),
amending [ADR 000096](docs/ADR/000096.md)) and dropping the transitive `decompress` dependency
from the JavaScript example guests. Minor rather than patch because the runtime's types are
re-surfaced through public signatures — `LoadError::Wasmtime(wasmtime::Error)` and
`Host::pooling_allocator_metrics()` — so a downstream crate naming wasmtime 49 types cannot
compile against this build. `cargo semver-checks` cannot see this (the type paths are unchanged),
which is the gap the versioning policy above assigns to manual judgement (the same call as
0.10.1 and 0.13.0). **Deployed filters do not need a rebuild**: the contract stays at
`plecto:filter@0.4.0` and all four shipped contract versions keep loading.

Against the crates.io 0.14.1 baseline, `cargo semver-checks` reports no semver update required
on each of `plecto-host` / `plecto-control` / `plecto-server` (default features), Criterion
microbenchmarks vs the wasmtime 49.0.1 baseline show `on_request/trusted_pooled` at 2.09 µs
(−9.4% vs 2.27 µs), `on_request/untrusted_fresh` at 25.8 µs (−5.2% vs 26.5 µs), and
`filter_load/trusted_cold` unchanged at 7.76 ms (+0.7%, p = 0.54), and the T1 perf gate passes
every invariant (10 pass, 0 fail, 0 inconclusive).

### Security

- **TLS and QUIC lockfile updates (`plecto/Cargo.lock`, `bench/loadgen/Cargo.lock`)**:
  - `rustls` 0.23.45 → 0.23.46 (RUSTSEC-2026-0346, RUSTSEC-2026-0347, RUSTSEC-2026-0348,
    RUSTSEC-2026-0349) and `rustls-webpki` 0.103.15 → 0.103.16 (RUSTSEC-2026-0382).
  - `webpki-roots` 1.0.9 → 1.0.10 (RUSTSEC-2026-0381; transitive via `sigstore` / `reqwest` in the
    control plane).
  - `quinn-proto` 0.11.17 → 0.11.19 (RUSTSEC-2026-0338, RUSTSEC-2026-0340, RUSTSEC-2026-0343;
    dev/example-only via `h3-quinn` in `plecto-server`).
- **JavaScript example guests drop `decompress`**: `filter-hello-js` and `filter-tokenlimit-js`
  move `@bytecodealliance/componentize-js` 0.22.0 → 0.23.0. 0.22.0 pulled
  `@bytecodealliance/weval` 0.4.1, which depended on `decompress` 4.2.1; `decompress` has four open
  advisories (GHSA-mp2f-45pm-3cg9, GHSA-h39j-r5qq-r9mm, GHSA-jwp9-9v96-94mx, GHSA-hrh2-vp3x-79xf:
  archive extraction can write files / create links outside the target directory) and no patched
  release. 0.23.0 takes weval 0.5.0, which extracts with `tar` / `fflate` instead. jco 1.35.0 (a
  dependency of componentize-js) still asks for componentize-js `^0.22.0`, so each guest's
  `package.json` adds an npm `overrides` entry resolving jco's copy to the same pinned version; jco
  only loads it for its own `componentize` CLI subcommand, which the builds do not use. `decompress`
  only ran when ComponentizeJS fetches the weval binary for AOT compilation, which the example
  guests never enable, so their builds never reached it, and nothing ships to the proxy or the
  reference-filter shelf. No filter source, WIT contract, or build option changes.

### Changed

- **Runtime: wasmtime 49.0.1 → 50.0.0** (`wasmtime-wasi` / `wasmtime-wasi-http` in lockstep, per
  the workspace's single-declaration rule; the streaming spike host in `spike/streaming-async`
  follows in its own workspace; [ADR 000120](docs/ADR/000120.md), amending
  [ADR 000096](docs/ADR/000096.md)). The ADR 000096 proposal audit confirms 50.0.0 introduces no
  newly default-on Cranelift proposals (`wasm_compact_imports`,
  `wasm_component_model_canonical_names`, and `wasm_component_model_accessors` all default to
  `false`); `wasm_gc(false)`, `wasm_exceptions(false)`, and `wasm_wide_arithmetic(false)` stay
  explicitly pinned in both engine configs.
- **`wit-component` 0.258 → 0.261 and the pinned `wasm-tools` CLI 1.258.0 → 1.261.0** (ADR 000114
  series parity: wasmtime 50 bundles the 0.261 wasm-tools series). The test-only `wat` follows to
  1.261. wasmtime 50's MSRV is 1.97.0, matching the repository's declared `rust-version = "1.97"`.
  The only host source change beyond the engine audit comments is passing `canonical_names = false`
  to `wit_component::targets` in `crates/host/src/contract_target.rs`.
- **Reference-filter shelf republished**: `filters/cors` 0.2.2 → 0.2.3, `filters/apikey` 0.1.8 →
  0.1.9 (ADR 000080 — filter tags are immutable). No filter source change: the zero-WASI entries
  are componentized with the `wasm-tools` CLI, and moving it 1.258.0 → 1.261.0 changes the
  encoded bytes. `filters/jwt` / `filters/extauthz` are built directly for `wasm32-wasip2`, their
  sources and lockfiles are unchanged, and they stay at 0.1.9 / 0.2.1. The compatibility matrix
  (`docs/reference-filters.md`) is updated to match.
- **MoonBit example guests (`filter-hello-moonbit`, `filter-tokenlimit-moonbit`)**: migrate module
  and package manifests from `moon.mod.json` / `moon.pkg.json` to `moon.mod` / `moon.pkg` (`moon fmt`)
  for compatibility with current MoonBit toolchains.
- **T1 performance gate lower bounds (`bench/perf/gate_tolerances.toml`)**: `pooled_tail_p50_ms`
  `lo` moves 0.04 → 0.00 ms to span warm-turbo P-core runs under inline header hooks
  ([ADR 000119](docs/ADR/000119.md), measured +0.0131 ms at 2,000 rps) alongside powersave-downclocked
  runs (~0.060–0.082 ms), and `ratelimit_tax_us` `lo` moves 1.2 → 0.9 µs (matching
  `dispatch_floor_us` `lo = 0.9`) after the wasmtime 50 inline call speedup landed at
  1.1752 ± 0.0282 µs. Upper bounds (`hi = 0.20` ms and `hi = 2.4` µs) are unchanged.

## [0.14.1] - 2026-09-30

Patch release: package metadata only. docs.rs documents library targets only, so the bin-only `plecto` crate showed "not a library" there and its README badge read "docs: failing"; the crate no longer links to that page. No source change from 0.14.0 — the WIT contract, manifest schema, CLI, and public API are unchanged. **Deployed filters do not need a rebuild**: the filter contract stays at `plecto:filter@0.4.0` and the reference-filter shelf is unchanged.

### Changed

- **Packaging / metadata**: The `plecto` binary crate no longer advertises docs.rs documentation (it has no library target) and the redundant `homepage` field was dropped across manifests.

## [0.14.0] - 2026-09-29

Minor release: trusted filters whose header hooks cannot block the thread now run on the async worker instead of paying a blocking-pool round trip per hook ([ADR 000119](docs/ADR/000119.md)), cutting the per-request WASM dispatch floor from ~4.1 to ~1.4 µs on the reference host. Minor rather than patch because three public structs gain a field — `plecto_host::LoadOptions.dispatch`, `plecto_host::MetricsSnapshot.inline` and `plecto_control::FilterEntry.dispatch` — which breaks downstream code that builds them with a struct literal: `cargo semver-checks --release-type patch` flags exactly these as `constructible_struct_adds_field` on `plecto-host` / `plecto-control`, and reports no change for `plecto-server`. The manifest change is additive: existing manifests load unchanged, and omitting `dispatch` means `auto`. **Deployed filters do not need a rebuild**: the contract stays at `plecto:filter@0.4.0` and the reference-filter shelf is unchanged.

Verification: `cargo test --all` 760 passed; the CI feature superset (streaming-body, outbound HTTP/TCP, fat-guest, polyglot conformance Tier A/B) 580 passed; clippy, fmt and `drift-check` clean; `cargo publish --dry-run --workspace` packages all four crates. The T1 perf gate passes every invariant on the recalibrated bands (`dispatch_floor_us` 1.42 ± 0.05 µs, `ratelimit_tax_us` 1.58 ± 0.03 µs, `apikey_cost_us` 1.30 ± 0.08 µs).

### Changed

- **Library API (migration)**: code that builds `plecto_host::LoadOptions`, `plecto_host::MetricsSnapshot` or `plecto_control::FilterEntry` with a struct literal must set the new field — `dispatch: plecto_host::Dispatch::Auto`, `inline: Default::default()`, `dispatch: plecto_control::DispatchKind::Auto` — or fill the rest with `..Default::default()` (`LoadOptions` and `MetricsSnapshot` implement `Default`). `LoadOptions::trusted()` / `untrusted()` and manifest deserialization pick the default up automatically.
- **Runtime / Data Plane: inline header hook execution for trusted non-blocking filters ([ADR 000119](docs/ADR/000119.md))**:
  Amends ADR 000013 and ADR 000021. Header hooks (`on-request` / `on-response`) of filters that are trusted (pooled) and have no capability that can block the thread now run inline directly on the Tokio worker instead of `tokio::task::spawn_blocking`.
  - **Eligibility & Resumable Dispatch**: Evaluated at load time (`LoadedFilter::runs_inline`). Eligible filters require `isolation = "trusted"`, imports only non-blocking host APIs (`host-log`, `host-clock`, `host-config`, types), state interfaces (`host-kv`, `host-counter`, `host-ratelimit`) only when using the in-memory backend (`!KvBackend::may_block()`), and no outbound HTTP/TCP or WASI. The inline path takes only an idle pooled instance without waiting or building on the worker; if none is idle (pool at cap, not yet built, recycle pending, breaker open) or a filter is ineligible, dispatch stops and the remaining chain continues on the blocking pool (`dispatch_request_from` / `dispatch_response_from`). Body hooks remain on the blocking pool.
  - **Operational Consequence**: State-using filters under `[state] backend = "redb"` keep the blocking-pool path. A trusted inline filter occupies its worker thread for its own CPU time, bounded by the per-request epoch deadline (default 100 ms); expensive trusted filters should keep per-request work small or declare `dispatch = "blocking"` (below).
  - **Performance** (reference host i7-13700K, proxy on 12 logical CPUs, 50 connections, memory state backend): dispatch floor (`noop-pooled − baseline`) 4.06–4.21 → 1.41–1.44 µs/req; `noop-pooled` ceiling 100.2k → 146.6k rps and trusted (`apikey`) 87.9k → 123.1k rps; p50 at 500 rps 0.352 → 0.256 ms (`noop-pooled`); voluntary context switches 5.09 → 0.79 per request. T1 gate bands `dispatch_floor_us` / `ratelimit_tax_us` recalibrated to 0.9–2.1 / 1.2–2.4 µs.

### Added

- **Manifest `[[filter]] dispatch = "auto" | "blocking"` (default `auto`)**: `blocking` keeps a trusted filter's header hooks on the blocking pool while keeping the pooled lifecycle; narrowing-only (no value forces inline); trusted-only like `pool_size` (rejected at validate for untrusted). Omitting `dispatch` is equivalent to `dispatch = "auto"`.
- **Metrics on admin `/metrics`**: `plecto_filter_inline_fallbacks_total{reason="pool_exhausted|pool_filling|breaker_open"}` and the histogram `plecto_filter_inline_duration_seconds`.
- **Inline panic parity**: A panic inside an inline chain dispatch now maps to the same 502 as the blocking-pool path (the connection stays up), instead of unwinding the connection task.

## [0.13.1] - 2026-09-29

Patch release: raises the glibc malloc arena limit default from 4 to 32 ([ADR 000118](docs/ADR/000118.md), amending ADR 000038) to recover high-RPS authentication and rate-limiting throughput, incorporates performance testing and benchmark infrastructure enhancements, provides benchmark harness and runner alignment, and updates DocDag 0.5 and Go 1.27 in CI. Strict patch with no WIT contract, manifest schema, CLI, or public API change: verified against the 0.13.0 baseline via `just release-check` (`cargo semver-checks` reports "no semver update required" with 196 checks passed and 57 skipped on each of `plecto-host` / `plecto-control` / `plecto-server`; all 4 packages verified). **Deployed filters do not need a rebuild**: the filter contract stays at `plecto:filter@0.4.0` and the reference-filter shelf is unchanged.

Tests and verification completed across the workspace: Rust 746 tests pass, Python 33 tests pass, clippy and fmt clean, release build clean. On the T1 performance gate under the new default 32 arenas, two runs measured 9 pass and 1 fail under the old tolerance band (0.3..1.2 µs) on `apikey_cost_us` (means 1.4053 ± 0.0716 µs and 1.4210 ± 0.0451 µs); the upper bound was recalibrated 1.2 → 1.7 µs in `bench/perf/gate_tolerances.toml` (lower bound 0.3 µs and all other bands unchanged); an independent explicit 32 holdout run passed all 10 invariants (gate exit code 0, `apikey_cost_us` 1.2994 ± 0.2035 µs); microbenchmarks baseline comparison was skipped (saved `main` baseline absent).

### Changed

- **Allocator: default glibc malloc arena limit 4 → 32 ([ADR 000118](docs/ADR/000118.md))**:
  Amends ADR 000038 Decision 2. High-RPS throughput benchmarks under physical core isolation revealed that capping malloc arenas at 4 caused a ~24.2% throughput regression on authentication (`/trusted`) and ~15.1% on rate limiting (`/ratelimit`) compared to 32 arenas. Raising the default to 32 recovers throughput close to glibc default while preserving bounded memory residency on body paths compared to glibc default (-22.4% peak RSS).
  - **Memory tradeoff on reference host**: Under a 1MiB body load across 50 concurrency on the reference host (24 logical CPUs / 16 physical cores, i7-13700K), 32 arenas incurs a +55% increase in peak RSS (~167.5 MiB → ~260.1 MiB) and +42% in settled RSS (~140.1 MiB → ~198.3 MiB) compared to 4 arenas. This is a heuristic tradeoff, not a zero-regression or universal optimality claim.
  - **Fallback / Configuration**: Operators prioritizing footprint over high concurrency throughput can restore the previous low-memory cap without rebuilding by setting the environment variable `PLECTO_MALLOC_ARENA_MAX=4` (process restart required; values 4–16/24 serve as operational starting points). Setting `PLECTO_MALLOC_ARENA_MAX=0` defers to glibc default settings (skipping the override; does not imply unlimited).
- **Performance testing & benchmark infrastructure**:
  - **Physical core isolation**: Proxy and load generator partitioned by physical cores at exec time with affinity verification.
  - **Raw run metadata retention**: Per-round raw JSON, proxy logs, CSV copies, and host fingerprints (`host.txt`) preserved under `performance/data/runs/<run-id>/` and archivable via `just perf-archive`.
  - **Three-valued gate verdict**: T1 gate evaluates uncertainty intervals yielding `pass` (0), `fail` (1), or `inconclusive` (2).
  - **Isolated RSS measurement tooling**: Added `bench/perf/arena_sweep.py` for multi-process isolated peak and settled RSS measurement across allocator configurations.
- **Benchmark harnesses and runner alignment**:
  - All 4 standard proxy harnesses (`bench-server`, `load-balancing`, `tls-http`, `swap-bench`) now call `cap_malloc_arenas()` before the Tokio runtime starts.
  - `run-perf.sh` cleans parent environment `MALLOC_*` / `glibc.malloc.*` and injects `PLECTO_MALLOC_ARENA_MAX` cleanly.
  - `bench/perf/gate_tolerances.toml` recalibrated `apikey_cost_us` upper bound from 1.2 µs to 1.7 µs to reflect measured values under default 32.
- **Toolchain & CI**:
  - Updated DocDag to 0.5.0 in CI workflows.
  - Updated Go to 1.27 in CI workflows.

## [0.13.0] - 2026-09-25

Minor-line release carrying the wasmtime 48 → 49 major bump, taken for four upstream advisories.
Minor rather than patch because the runtime's types are re-surfaced through public signatures —
`LoadError::Wasmtime(wasmtime::Error)` and `Host::pooling_allocator_metrics()` — so a downstream
crate naming wasmtime 48 types cannot compile against this build. `cargo semver-checks` cannot see
this (the type paths are unchanged), which is the gap the versioning policy above assigns to manual
judgement (the same call as 0.10.1). **Deployed filters do not need a rebuild**: the contract stays
at `plecto:filter@0.4.0` and all four shipped contract versions keep loading.

Against the crates.io 0.12.0 baseline, `cargo semver-checks` reports no semver update required
on each of `plecto-host` / `plecto-control` / `plecto-server` (default features), and the T1
perf gate passes every invariant.

### Security

- **Runtime: wasmtime 48.0.2 → 49.0.1** (`wasmtime-wasi` / `wasmtime-wasi-http` in lockstep, per
  the workspace's single-declaration rule; the streaming spike host in `spike/streaming-async`
  follows in its own workspace). 49.0.1 carries the fixes for four advisories published
  2026-09-24 whose affected ranges include 48.0.2:
  - [GHSA-c9gc-w9vx-w86p](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-c9gc-w9vx-w86p)
    — *`wasmtime-wasi-http` outgoing body writes let the guest exhaust host memory* (Moderate).
    Reachable in a `capabilities` build where a filter is granted `outbound-http` (ADR 000036):
    the allowlist bounds where a filter may connect, not how much body it writes.
  - [GHSA-jqpg-j7w6-42pr](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-jqpg-j7w6-42pr)
    — *dynamic record lifting can allocate beyond the hostcall fuel limit* (Low). The hostcall
    fuel limit is wasmtime's own bound on host-side allocation while lifting guest values, active
    at its default here, so this is treated as reachable.
  - [GHSA-m63x-6p34-q65x](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-m63x-6p34-q65x)
    — *`call_ref` and exception `catch` can drop fuel accounting* (Moderate). Not reachable: the
    engine meters with epoch interruption and never enables fuel, and exception handling is
    turned off.
  - [GHSA-j2g9-4prp-pf6h](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-j2g9-4prp-pf6h)
    — *a filesystem datetime overflow lets the guest panic the host* (Moderate). Not reachable:
    the filesystem interface is lent inert, with zero preopens, so a filter holds no descriptor
    to stat.
- **49 turns the wide-arithmetic proposal on by default**, and the ADR 000096 audit closes it:
  both engine configs now turn it explicitly off next to GC and exception handling, and tests pin
  that a component using `i64.add128` is rejected at load ([ADR 000117](docs/ADR/000117.md),
  amending [ADR 000096](docs/ADR/000096.md)). The exposure the engine gives an untrusted filter is
  unchanged from the 48 line.

### Changed

- **`wit-component` 0.254 → 0.258 and the pinned `wasm-tools` CLI 1.254.0 → 1.258.0** (ADR 000114
  series parity: wasmtime 49 bundles the 0.258 wasm-tools series). The test-only `wat` follows to
  1.258. wasmtime 49's MSRV is 1.96.0; the repository toolchain stays at 1.97.1. The only host
  source change beyond the engine config is `HostResolveAddressStream::drop` becoming `async` in
  `wasmtime-wasi`, which the outbound-TCP lookup view follows.
- **Reference-filter shelf republished**: `filters/cors` 0.2.1 → 0.2.2, `filters/apikey` 0.1.7 →
  0.1.8 (ADR 000080 — filter tags are immutable). No filter source change: the zero-WASI entries
  are componentized with the `wasm-tools` CLI, and moving it 1.254.0 → 1.258.0 changes the
  encoded bytes — verified locally for `apikey` (1.254.0 reproduces the published digest, 1.258.0
  does not). `filters/jwt` / `filters/extauthz` are built directly for `wasm32-wasip2`, their
  sources and lockfiles are unchanged, and they stay at 0.1.9 / 0.2.1. The compatibility matrix
  (`docs/reference-filters.md`) is updated to match.

## [0.12.0] - 2026-09-25

Minor release: operator-facing observability — per-route `route` label on `plecto_requests_total` /
`plecto_rate_limited_total`, access-log `route` field, and optional `[[route]] name` with a
host-aware default ([ADR 000112](docs/ADR/000112.md) / [ADR 000116](docs/ADR/000116.md)).
Operators must check the breaking points: exact-label PromQL selectors on `plecto_requests_total`
and queries on the previously unlabelled `plecto_rate_limited_total` must account for the new
`route` label, and colliding route names fail validation (host-split vhosts load unchanged, but
method/header/query splits sharing host+prefix need a `name`, and `name = "unmatched"` is reserved).
**Deployed filters do not need a rebuild**: the filter contract stays at `plecto:filter@0.4.0`.
Performance charts are now rendered with Flint (`performance/flint`).

### Added

- **`[[route]] name`** ([ADR 000112](docs/ADR/000112.md), [ADR 000116](docs/ADR/000116.md)): routes
  can now declare an optional `name` string field to identify the route in access logs and
  Prometheus metrics. If omitted, the resolved name defaults to `<host><path_prefix>` (with host
  lower-cased) when `match.host` is declared, else `match.path_prefix`.

### Changed

- **Breaking (metrics label set)**: `plecto_requests_total` gains
  `{route="<name>",status_class="<1xx..5xx>"}` (previously labeled only with `status_class`), and
  `plecto_rate_limited_total` gains `{route="<name>"}` (previously unlabelled; never emitted for
  `unmatched`) ([ADR 000112](docs/ADR/000112.md)). Requests no route answered (no-route 404,
  rejected authority/path 400, overload 503) count under the fixed sentinel `route="unmatched"`.
  Every declared route's series exist at 0 upon scrape; series for routes removed by reload stay
  frozen until restart. `plecto_request_duration_seconds` is unchanged (no route label).
  **Migration**: Queries, alerts, or dashboards selecting the old unlabelled
  `plecto_rate_limited_total` or exact label sets such as
  `plecto_requests_total{status_class="2xx"}` must be updated to account for the new `route` label;
  aggregation expressions like `sum by (status_class) (plecto_requests_total)` keep working.
- **Access log field contract**: the `plecto::access` event line gains a top-level `route` string
  field containing the resolved route name, or `"unmatched"` if no route answered the request
  ([ADR 000112](docs/ADR/000112.md)), following the contract change procedure of
  [ADR 000099](docs/ADR/000099.md). The field list and types remain a published contract in
  [docs/operations.md](docs/operations.md#the-access-log-field-contract).
  **Migration**: Log ingestion mappings configured for top-level access log fields should add the
  typed `route` string slot.
- **Manifest validation**: resolved route names must be unique across the manifest; collisions fail
  `plecto validate`, startup, and `SIGHUP` reload fail-closed ([ADR 000112](docs/ADR/000112.md),
  [ADR 000116](docs/ADR/000116.md)). Empty or whitespace-only names are rejected, and
  `name = "unmatched"` is rejected as a reserved sentinel. Because the default route name includes
  the lower-cased host when `match.host` is set ([ADR 000116](docs/ADR/000116.md)), host-split
  virtual hosts load without edits.
  **Migration**: If multiple routes share the same host and `path_prefix` and differ only by
  method, headers, or query parameters, an explicit `name` must be declared on at least one route
  to disambiguate. Any existing manifest declaring `name = "unmatched"` must be renamed.

## [0.11.5] - 2026-09-15

Patch release: the WebAssembly toolchain moves to the current releases — wasmtime 48.0.2 in the
host, wit-bindgen 0.62.0 in the guests — the reference-filter shelf is republished for the
rebuilt bindings, and rustls moves to 0.23.45 for RUSTSEC-2026-0285. No WIT contract, manifest
schema, CLI, or public API change, and `cargo semver-checks` against the crates.io 0.11.4
baseline reports no semver update required on each of `plecto-host` / `plecto-control` /
`plecto-server` (default features). **Deployed filters do not need a rebuild**: the contract stays
at `plecto:filter@0.4.0`.

### Changed

- **Runtime: wasmtime 48.0.1 → 48.0.2** (`wasmtime-wasi` / `wasmtime-wasi-http` in lockstep; the
  streaming spike host in `spike/streaming-async` follows in its own workspace). A patch on the
  same 48 line with no advisory attached: wasmtime vendors the filesystem layer it used to take
  from `cap-std`, so the lockfile drops `cap-std` / `cap-fs-ext` (Plecto lends no filesystem, so
  the vendored code is unreachable from a filter), and `bindgen!` output compiles on current
  nightly. No host source change. The ADR 000114 pin is untouched — 48.0.2 still bundles the
  0.254 wasm-tools series, so `wit-component` / `wit-parser` stay at 0.254 and the `wasm-tools`
  CLI pinned in CI / release stays at 1.254.0.
- **Guest toolchain: wit-bindgen 0.61 → 0.62.0** across the Rust example filters, the filter
  template, the host fixtures, the benchmark guests, and the streaming spike guest; guest
  lockfiles move the wasm-tools family 258 → 259 in lockstep (the bindgen macro stack takes
  `syn` 3.0.5 / `prettyplease` 0.3 / `macro-string` 0.3 with it), and CI installs the
  sha256-pinned 0.62.0 CLI for the C guest. The 0.62 generator changes are confined to async
  stream / future vtables and error plumbing, which the synchronous `plecto:filter` worlds do not
  reach: the C guest's stripped component is byte-identical to its 0.61.1 build, and regenerating
  the MoonBit bindings yields the committed code modulo declaration order, so they are not
  regenerated. `crates/host/build.rs` keeps wrapping the 0.62-generated core modules with the
  workspace's 0.254 `wit-component`.
- **Reference-filter shelf republished**: `filters/jwt` 0.1.8 → 0.1.9, `filters/cors` 0.2.0 →
  0.2.1, `filters/apikey` 0.1.6 → 0.1.7, `filters/extauthz` 0.2.0 → 0.2.1 (ADR 000080 — filter
  tags are immutable). No filter source change: the content hash is taken after `wasm-tools
  strip`, which keeps the core module's `name` section, and wit-bindgen's versioned
  `cabi_realloc` symbol lands there, so the bump above changes every shelf entry's hash — verified
  locally for `cors` / `apikey` against their published digests. The compatibility matrix
  (`docs/reference-filters.md`) is updated to match.
- **T1 perf gate: the `dispatch_floor_us` band's upper bound moves 4.6 → 5.0 µs**
  (`bench/perf/gate_tolerances.toml`). The release gate measured 4.68 ± 0.09 µs; a same-host,
  same-session A/B put the previous release (0.11.4, wasmtime 48.0.1) at 4.67 ± 0.12 µs and this
  release at 2.76 ± 0.12 / 4.64 ± 0.09 µs, so the excursion is a bimodal host state that
  reproduces on unchanged code, not a cost of the wasmtime bump. The band stays provisional.

### Security

- **rustls 0.23.43 → 0.23.45** for
  [RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285) (GHSA-2mjx-qc3c-rqvc):
  TLS 1.3 handshake messages were accepted across a key change within the same record (for
  example a plaintext `EncryptedExtensions` packed after `ServerHello`), where RFC 8446 §5.1
  requires an `unexpected_message` alert. The handshake transcript stays authenticated, so a peer
  cannot alter or complete a handshake through it. Plecto terminates TLS and dials TLS upstreams
  through rustls, so both sides take the fix; `bench/loadgen` follows in its own lockfile. No
  source change.

## [0.11.4] - 2026-09-10

Patch release: a security-review sweep over the boundaries where *authority* is chosen and where
*resources* are counted — ingress authority, request admission and body ownership, outbound slot
and socket lifetime, durable quota restoration, and OCI source resolution ([ADR
000115](docs/ADR/000115.md), amending 000007 / 000016 / 000027 / 000036 / 000041 / 000060 /
000092 / 000098). No WIT contract, manifest schema, or CLI surface change, and
`cargo semver-checks` against the crates.io 0.11.3 baseline reports no semver update required on
each of `plecto-host` / `plecto-control` / `plecto-server` (default features); the three new
public items are additive (`plecto_control::MAX_REQUEST_BODY_BUFFER`,
`plecto_host::KvBackendInventoryError`, `plecto_host::KvQuotaRestoreError`).
**Deployed filters do not need a rebuild**: the contract stays at `plecto:filter@0.4.0`.
Two reference-filter shelf entries do change behaviour and republish at a new major — see
**Reference filters** below.

### Security

- **One authority for the whole request path** (`plecto-server`). The URI authority and `Host` are
  normalized and reconciled *before* routing, filtering, or forwarding, and a conflicting,
  duplicate, or missing authority is rejected according to each transport's contract. Previously
  route selection and the host handed upstream could be derived from different fields of the same
  request, so a route's authentication policy could be chosen with one name and the request
  forwarded under another.
- **Admission and body reservations are held to the end of the work, not to the end of the
  headers** (`plecto-server`). A whole-server in-flight cap (1024 requests) now spans filter
  execution and downstream response delivery, and both it and the body-buffer budget stay held
  through blocking hooks, drains, protocol upgrades, and DATA frames still retained inside a
  transport. Inspection reservations attach *after* compression so an encoded clone keeps its
  budget. Connection caps alone could not bound HTTP multiplexing, and a request that had
  finished its headers could keep memory resident outside every ceiling.
- **HTTP/3 request tasks are aborted when the peer disconnects** (`plecto-server`). An abrupt QUIC
  disconnect previously left detached tasks running for a response with nowhere to go; the
  graceful-drain path is unchanged.
- **The request-body cap is re-checked after every filter** (`plecto-control`). A guest's
  replacement body is revalidated against the shared 16 MiB buffer cap before the next filter or
  the upstream can observe it, and an oversized replacement returns 502 with
  `request-body-guest-oversize`. A chain of filters could otherwise expand a body past the cap one
  hop at a time.
- **OCI source resolution stays inside its declared root** (`plecto-control`). A source path must
  be relative, non-empty and normal, and its canonical target must resolve within the root; a
  symlink at an intermediate component no longer escapes. Bare-manifest paths and a symlinked root
  itself keep working.
- **Outbound HTTP slots live as long as their bodies** (`plecto-host`). A slot is released when the
  response body reaches a terminal state or is dropped, rather than when the response headers
  arrive, and the absolute request deadline now applies through body delivery — including a
  consumer that stalls. The reserved-address floor additionally rejects deprecated IPv6 site-local
  destinations.
- **Live TCP sockets are counted, including the ones a trusted guest retains** (`plecto-host`).
  Resource creation and destruction run through an accounting wrapper that tallies per Store and
  per Host, so a trusted guest holding sockets across hook calls can no longer accumulate
  descriptors outside the limit. The shared outbound runtime is owned through a wrapper that shuts
  down in the background when its last reference drops, which is also safe from an async context.
- **Durable quotas are restored before anything runs** (`plecto-host`). Namespace and host usage
  are rebuilt from a consistent backend inventory before engines or runtimes start, an unsupported
  inventory is rejected, legacy raw value lengths are accounted for, and state already over cap is
  allowed to shrink. This closes the restriction ADR 000027 recorded — that a restart reset quota
  accounting and made existing state free — and the 1,024-byte key limit is now applied uniformly
  across KV, counters, and rate limits. The accounting is not free: the rate-limit filter's
  closed-loop tax measures 4.60 ± 0.05 µs/req against 4.03 ± 0.05 µs on the previous release
  (same host, same session), so the T1 gate band moves 4.2 → 5.0 µs for it. Counting what is
  already stored is worth 0.6 µs on the filter path.
- **`plecto validate` warns on a non-loopback admin listener** (`plecto` CLI). The separate admin
  listener stays operator-configurable and has no authentication boundary, so a public bind is now
  called out in the pre-flight command rather than left implicit. The bind itself is unchanged.
- **Supply-chain advisories cover every workspace we ship from** (CI). `cargo-deny` advisory checks
  now run over every tracked `Cargo.lock` in the repository, not only the host workspace — the
  reference-filter guests each own one and four of them are published artifacts. The tool is
  fetched from a version- and SHA-256-pinned release asset, and the RSA advisory exception stays
  scoped to the public-key-only JWT guest.

### Reference filters

Two shelf entries change observable behaviour, so they republish at a new major of their own
SemVer (ADR 000080; tags are immutable, and `docs/reference-filters.md` records the matrix):

- **`filters/cors` 0.1.6 → 0.2.0.** The filter now owns the CORS response surface: it removes
  upstream `Access-Control-*` response headers before adding only the operator-authorized grant,
  so an upstream cannot widen a policy the operator did not configure. `Origin` and the preflight
  request headers must occur exactly once and be valid UTF-8 — a duplicate or undecodable value
  receives no grant instead of an arbitrarily chosen one — and every response, allowed or denied,
  preserves the upstream `Vary` fields and adds `Origin` so caches keep the variants apart.
- **`filters/extauthz` 0.1.6 → 0.2.0.** The authorization endpoint is read only from the
  operator-owned `[filter.config] authz-url`; the `x-authz-url` request header is ignored. A client
  must not be able to select which service decides its own request. An unset or empty value is a
  403, like every other failure on this path. The host allowlist and SSRF floor are unchanged and
  still enforced outside the guest.

`filters/jwt` (0.1.8) and `filters/apikey` (0.1.6) are unchanged and are not republished.

### Docs

- [ADR 000115](docs/ADR/000115.md) records the authority, quota-restoration, cancellation, and
  resource-ownership decisions with reciprocal amendment links to the eight ADRs they touch.
- `docs/hardening.md` / `docs/hardening.ja.md` gain the guarantees this release verifies, and
  `docs/verification.md` / `.ja.md` follow.
- The performance README adds tail-latency figures for the HTTP/1.1 ceiling, outlier ejection,
  TLS vs plain, rate-limit overhead, the request-body hook, and the WebSocket echo path.

## [0.11.3] - 2026-09-05

Patch release: routine dependency maintenance — in-range lockfile refresh, brotli 8 → 9
for the response-compression codec, and the leftover bench guests catching up to
wit-bindgen 0.61.1. No WIT contract, manifest schema, CLI, or public API change, and
`cargo semver-checks` against the crates.io 0.11.2 baseline reports no semver update
required on each of `plecto-host` / `plecto-control` / `plecto-server` (default features).
**Deployed filters do not need a rebuild**: the contract stays at `plecto:filter@0.4.0`.

### Changed

- **Workspace lockfile refresh**: twenty-nine in-range moves. The ones reaching a shipped binary
  are the crypto backend (`aws-lc-rs` 1.18.0 → 1.18.1 over `aws-lc-sys` 0.44.0 → 0.45.0,
  `cpufeatures` 0.3.0 → 0.3.1, and QUIC's `chacha20` 0.10.1 → 0.10.2), the HTTP termination path
  (`hyper` 1.11.0 → 1.11.1, `h2` 0.4.18 → 0.4.19), the TLS acceptor (`tokio-rustls`
  0.26.4 → 0.26.5), the tokio reactor (`mio` 1.2.2 → 1.2.3), the response-compression codecs
  (`flate2` 1.1.9 → 1.1.10, whose `miniz_oxide` moves 0.8 → 0.9.1; `zstd-safe` 7.2.4 → 7.3.0;
  `crc32fast` 1.5.0 → 1.5.1), the manifest reader (`toml` 1.1.4 → 1.1.5), and the
  `log` / `indexmap` / `smallvec` / `tinyvec` / `uuid` / `memfd` rows. `rcgen` 0.14.9 → 0.14.10
  and its new `pem` 4.0.0 are dev-only (the TLS E2E's self-signed cert generator); `cc`,
  `syn`, `find-msvc-tools` and the `proc-macro-error3` pair are build/proc-macro rows;
  `aws-lc-fips-sys`, `libredox` and flate2's optional `zlib-rs` 0.6.7 are lockfile rows that
  no configuration in this workspace compiles.
  Three dependencies are behind latest and stay there. `wit-component` / `wit-parser` hold at
  0.254 against 0.258 — the ADR 000114 series-parity pin, and it still binds: `wasmtime`, with
  `wasmtime-wasi` / `wasmtime-wasi-http` in lockstep, is already at 48.0.1, the newest wasmtime
  on crates.io, and the 48 line bundles 0.254. The 0.258 `wasm-encoder` / `wasmparser` rows in
  the lockfile are still only the test-only `wat` dependency's, as before. `brotli` is handled
  below. `generic-array` holds at 0.14.7 because `crypto-common` 0.1.7 pins it `=0.14.7` — an
  upstream pin, not ours.
- **Response compression: brotli 8.0.4 → 9.0.0** (ADR 000074's `br` codec, `[dependencies]` and
  the decode oracle in `[dev-dependencies]` together). The major is an allocator-generation
  break — `alloc-no-stdlib` 2.x → 3.x and `alloc-stdlib` 0.2 → 0.3, whose `Allocator` /
  `SliceWrapper` traits are part of brotli's public API — plus an FFI prototype fix. Neither
  reaches us: the compressor is constructed through `brotli::CompressorWriter::new`, which
  brings its own stdlib allocator, and the `ffi-api` feature is off. Encoder output is
  unchanged (9.0.0's new `portable-float` and `safe` features are both off by default), so the
  compression E2E's byte-level roundtrips pass untouched. 9.0.0 also carries a soundness fix
  in the FFI allocator (`SendableMemoryBlock<T>` no longer claims `Send` for a non-`Send` `T`).
- **Benchmark guests: wit-bindgen 0.60 → 0.61.1** in `bench/filters/filter-noop` and
  `bench/filters/filter-resp`, with their lockfiles' wasm-tools family 254 → 258. These two are
  componentized by `crates/host/build.rs` like every other Rust guest, but they live under
  `bench/` and were the last pair left behind by 0.11.2's toolchain move — the whole Rust guest
  surface is on one wit-bindgen again.
- **Satellite lockfiles refreshed** alongside the workspace one: the ten example filter guests,
  the four host fixtures, `bench/loadgen`, and both halves of the streaming spike. The spike
  host's wasm-tools family moves 257 → 258 in its own workspace (it is outside the ADR 000114
  pin, which binds only the workspace that shares wasmtime's `wit_parser` re-export).
- **`filter-jwt`'s RustCrypto stack is now documented as a deliberate hold.** `sha2` 0.10 /
  `p256` 0.13 / `signature` 2 stay on the `digest` 0.10 generation because `rsa` 0.9 — still the
  newest `rsa` — requires `sha2` ^0.10.6 and `signature` >2.0,<2.3, while `p256` 0.14 requires
  `sha2` ^0.11 and `signature` ^3. Moving `p256` alone would link a second copy of
  `sha2` / `digest` / `signature` / `pkcs8` / `spki` into a verify-only guest we publish as an
  OCI artifact. The three move together once `rsa` reaches `digest` 0.11; the reason now lives
  in the manifest so the next refresh does not have to re-derive it.
- **Workflow linter: zizmor 1.29.0 → 1.30.0** (hash-pinned wheel updated in lockstep).
  `.github/workflows/` is clean under the new version with the existing suppressions.
- **Reference-filter shelf republished**: `filters/jwt` 0.1.7 → 0.1.8, `filters/cors` /
  `filters/apikey` / `filters/extauthz` 0.1.5 → 0.1.6 (ADR 000080 — filter tags are immutable).
  The satellite lockfile refresh above moved `indexmap` / `log` / `syn` in every shelf guest,
  plus `rand` / `smallvec` / `num-integer` in `filter-jwt`; stripped-component hashes against
  the published tags (rustc 1.97.1, wasm-tools 1.254.0) no longer match, so the existing tags
  cannot carry the new bytes. No filter source change. The compatibility matrix
  (`docs/reference-filters.md`) is updated to match.

## [0.11.2] - 2026-08-26

Patch release: the WebAssembly toolchain moves to the current releases — wasmtime 48.0.1 in the
host, wit-bindgen 0.61.1 in the guests, wasi-sdk 34 / componentize-js 0.22.0 in the polyglot
lanes. No WIT contract, manifest schema, CLI, or public API change, and `cargo semver-checks`
against the crates.io 0.11.1 baseline reports no semver update required on each of
`plecto-host` / `plecto-control` / `plecto-server` (default features). **Deployed filters do not
need a rebuild**: the contract stays at `plecto:filter@0.4.0`.

### Changed

- **Runtime: wasmtime 48.0.0 → 48.0.1** (`wasmtime-wasi` / `wasmtime-wasi-http` in lockstep, per
  the workspace's single-declaration rule; the streaming spike host in `spike/streaming-async`
  follows in its own workspace). A patch on the same 48 line: it fixes context-slot bookkeeping in
  component compositions and makes WASIp2 outgoing HTTP requests carry a `Host` header by
  default. The ADR 000114 pin is untouched — 48.0.1 still bundles the 0.254 wasm-tools series, so
  `wit-component` / `wit-parser` stay at 0.254 and the `wasm-tools` CLI pinned in CI / release
  stays at 1.254.0 (the shelf encode path's series-parity invariant). The test-only `wat`
  dependency moves 1.257.1 → 1.258.0 (its own `wasmparser` / `wasm-encoder` / `wast` 258 rows).
- **Guest toolchain: wit-bindgen 0.60 → 0.61.1** across the Rust example filters, the filter
  template, the host fixtures, and the streaming spike guest; guest lockfiles move the wasm-tools
  family 254 → 258 in lockstep, and CI installs the sha256-pinned 0.61.1 CLI for the C guest.
  `crates/host/build.rs` keeps wrapping the 0.61-generated core modules with the workspace's
  0.254 `wit-component`, so the two series coexist as before. 0.61.0 briefly dropped
  `cabi_realloc` on `wasm32-unknown-unknown` and restored it in the same release; 0.61.1 is the
  first version with the non-Wasm link fix on top. The MoonBit guests' committed bindings are
  not regenerated (the 0.61 MoonBit changes are to the async task / stream paths the
  `plecto:filter` contract does not use).
- **Polyglot CI toolchain: wasi-sdk 33 → 34** (clang 23) for the C guest, sha256-pinned; the two
  JavaScript guests move `@bytecodealliance/componentize-js` 0.21.0 → 0.22.0 (destructor
  metadata in the splicer). All seven polyglot guests rebuild with their `build.sh` import
  assertions intact (Tier A zero-WASI, Tier B the `wasi:` allowlist), and the four conformance
  suites pass unchanged.
- **Reference-filter shelf republished**: `filters/jwt` 0.1.6 → 0.1.7, `filters/cors` /
  `filters/apikey` / `filters/extauthz` 0.1.4 → 0.1.5 (ADR 000080 — filter tags are immutable, and
  the wit-bindgen 0.61 bindings above changed every shelf entry's stripped-component hash, so the
  existing tags can't carry the new bytes; the first v0.11.2 release run failed closed at exactly
  that guard). No filter source change. The compatibility matrix (`docs/reference-filters.md`) is
  updated to match.

## [0.11.1] - 2026-08-22

Patch release: routine dependency maintenance plus the reworked crates.io README. Nothing under
`plecto/` changes but the lockfile and the packaged README — no WIT contract, manifest schema,
CLI, or public API change — and `cargo semver-checks` against the crates.io 0.11.0 baseline
reports no semver update required on each of `plecto-host` / `plecto-control` / `plecto-server`
(default features). **Deployed filters do not need a rebuild**: the contract stays at
`plecto:filter@0.4.0`.

### Changed

- **Workspace lockfile refresh**: thirteen in-range moves; the ones reaching a shipped binary
  are the HTTP/2 termination path (`h2` 0.4.16 → 0.4.18), the TLS stack (`rustls-webpki`
  0.103.14 → 0.103.15), `cc` 1.4.4, `either` 1.18.0, and the `icu_provider` / `zerovec` row.
  The ADR 000114 pin held under the update: `wit-component` / `wit-parser` stay on wasmtime's
  bundled 0.254 line (cargo reports them Unchanged behind 0.257), and the 0.257
  `wasm-encoder` / `wasmparser` entries belong to the test-only `wat` dependency.
- **The shared crates.io README is brought up to convention** (badges in the README itself, a
  minimal-manifest quick start, versioning/MSRV/CHANGELOG pointers) — this release is what puts
  it on the crates.io pages.

## [0.11.0] - 2026-08-21

Minor release: the static contract gate for `plecto validate --resolve` (ADR 000114). Minor
because `cargo semver-checks` demands it outright this time: `plecto-control`'s
`ResolvedFilterCheck` gained a public field — a break for struct-literal constructors
(`constructible_struct_adds_field` against the 0.10.1 baseline) — while `plecto-host`'s new
`LoadError` variants ride behind `#[non_exhaustive]` and require nothing. **Deployed filters do
not need a rebuild**: the contract stays at `plecto:filter@0.4.0`, and the gate changes what
`validate` reports, not what the host loads.

### Added

- **`plecto validate --resolve` now checks the filter contract statically** (ADR 000114). Every
  resolved component is targeted at each `plecto:filter` world this binary ships, using the world
  bytes `bindgen!` embeds in the binary — no wasmtime `Engine`/`Store`, no compilation, no state,
  so `validate`'s "mutates nothing" contract is intact. A filter built against a WIT version the
  binary no longer carries now fails in CI instead of at the first request. The check only ever
  adds a rejection: a pass is not a load guarantee (it is deliberately looser about WebAssembly
  proposals than the runtime), and a component importing outside the contract — a Go/TinyGo guest's
  `wasi:*`, an outbound capability — is reported `contract UNCHECKED` rather than rejected, since
  what is lent to it is the manifest's decision. Two new `plecto-host` `LoadError` variants,
  `ContractNotSatisfied` and `ContractUndecodable`, name the rejection.

### Changed

- `plecto-control`'s `ResolvedFilterCheck` gained a public `contract: ContractTargetVerdict` field.
  Downstream code that builds the struct with a literal must add it; code that only reads the
  existing fields is unaffected.
- `wit-component` is declared once in `[workspace.dependencies]` and pinned to the wasm-tools
  series `wasmtime` bundles (0.254, down from 0.255). The encoder that writes the embedded world
  bytes and the decoder that reads them are now the same crate, and a future wasmtime bump that
  moves the bundled series surfaces as a compile error rather than a silent format drift — the
  static gate reaches `wit_parser` only through wasmtime's own re-export. Bumping `wasmtime` now
  means bumping `wit-component` to the matching series in the same commit.
- **The perf harness refuses stale or missing example binaries.** Every phase now inherits a
  freshness preflight (a gate verdict is only evidence about the build it measured), phase
  failures aggregate into a non-zero exit instead of vanishing, and the HTTP/3 check no longer
  records an unreachable server as a result. `PLECTO_BENCH_ALLOW_STALE=1` opts out for
  deliberate cross-build comparison; the rule and its rationale are in
  [bench/methodology.md](bench/methodology.md).

## [0.10.1] - 2026-08-21

Minor-line release carrying the wasmtime 47 → 48 major bump — identical in content to the
burned 0.10.0 below, re-issued so the shipped artifacts, the git tag, and the crates.io
packages all come from one committed tree. Minor rather than patch because the runtime's
types are re-surfaced through public signatures — `LoadError::Wasmtime(wasmtime::Error)` and
`Host::pooling_allocator_metrics()` — so a downstream crate naming wasmtime 47 types cannot
compile against this build. `cargo semver-checks` reports no required bump: the type paths are
unchanged, which is exactly the gap the versioning policy above assigns to manual judgement
(the same call as `toml` in 0.6.0). **Deployed filters do not need a rebuild**: the contract
stays at `plecto:filter@0.4.0`, all four shipped contract versions keep loading, and no guest
lockfile moves, so the reference filter components are byte-identical and the shelf does not
republish.

### Security

- **Runtime: wasmtime 47.0.3 → 48.0.0** (`wasmtime-wasi` / `wasmtime-wasi-http` in lockstep, per
  the workspace's single-declaration rule; the streaming spike host in `spike/streaming-async`
  follows in its own workspace). 48.0.0 carries the fixes for two advisories whose affected
  ranges include 47.0.3:
  - [GHSA-vqjp-4c8c-hfgg](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-vqjp-4c8c-hfgg)
    — *a trailing-slash symlink escapes the `wasi:filesystem` sandbox* (High, originating in
    `cap-std`). Not reachable here: the filesystem interface is lent inert, with zero preopens,
    so a filter has no directory handle to walk out of.
  - [GHSA-x84v-gj2h-g759](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-x84v-gj2h-g759)
    — *a WASIp3 stream lets the guest choose how much the host allocates* (Moderate). Not
    reachable either: no feature in this workspace enables the p3 surface.

  Neither was exposed, and the bump is taken regardless — patch-level security fixes are "always
  safe to take" under the versioning policy above, and sitting inside a published affected range
  is not a position worth defending.
- **48 turns no new wasm proposal on by default**, so the ADR 000096 audit finds nothing to
  close: GC and exception handling remain default-on from 47 and both engine configs keep
  turning them explicitly off; fixed-length lists and the implements / external-id reflection
  gate ship opt-in and are left off. The exposure the engine gives an untrusted filter is
  unchanged from the 47 line.

### Changed

- **`wasmtime-wasi` 48 denies TCP and UDP socket creation by default**, so the `outbound-tcp`
  capability now enables TCP explicitly rather than relying on an upstream default. Behavior is
  identical for a filter that was already lent the capability, and for every filter that was not,
  the upstream default now agrees with Plecto's own deny-by-default stance instead of being
  overridden by it.
- **The `wasi-http` host-hook surface moved to the `wasmtime-wasi-http` crate root** with a new
  `send_request` shape; the outbound-HTTP connector is reworked against it. The guest-visible
  contract is unchanged, between-bytes-timeout semantics included.
- **Cranelift gained dead-store elimination in its alias analysis**, on at the default
  optimization level, so compiled guest code executes fewer instructions than on 47: measured on
  the decontaminated gate below, `on_request` drops 8.9 % pooled and 6.2 % fresh-per-request,
  while the pure-Rust fast-path benches are bit-identical. The instruction-count baselines are
  re-centered on this branch, with the pre-bump baseline kept as `pre_wt48` — the delta is a
  codegen change upstream, not a regression in anything Plecto owns. The dependency-bump
  re-baseline procedure is written down in [bench/methodology.md](bench/methodology.md).
- **The `wasm_inst` gate no longer measures fixture teardown**: the benchmark consumed its
  fixture inside the measured section, so Host/Engine teardown rode along in the per-request
  number — over 90 % of the old counts. wasmtime 48 made that teardown roughly 3× costlier and
  pushed the contamination into plain sight; the fixture is now returned to the harness and
  dropped outside the measurement, the same de-contamination the wall-clock phases received
  earlier.

## [0.10.0] - 2026-08-21 [YANKED]

Burned by a release-ordering mistake and superseded by 0.10.1 on the same day. The `v0.10.0`
tag was cut on the pre-bump merge commit, so the GitHub release artifacts under that tag were
built from a 0.9.1-versioned tree and self-report `plecto 0.9.1`; the crates.io 0.10.0
packages were published from the not-yet-committed release tree — correct content, but with no
commit or tag to pair the supply-chain record with. crates.io versions are immutable, so the
number cannot be reused: the crates.io 0.10.0 packages are yanked, and `release.yml` now
refuses a tag that does not match the workspace version. Use 0.10.1.

## [0.9.1] - 2026-08-18

Patch release: routine dependency maintenance plus a corrected performance snapshot. Nothing
under `plecto/` changes but the lockfile — no WIT contract, manifest schema, CLI, or public API
change — and `cargo semver-checks` reports no semver update required against the crates.io 0.9.0
baseline (196 checks passing on each of `plecto-host` / `plecto-control` / `plecto-server`,
default features). **Deployed filters do not need a rebuild**: the contract stays at
`plecto:filter@0.4.0`. No guest lockfile moves either, so the reference filter components are
byte-identical and the shelf does not republish.

### Changed

- **Workspace lockfile refresh**: no declared version range in `Cargo.toml` moves — every bump
  lands inside a range that was already there. The ones that reach a shipped binary are the
  TLS/crypto stack (`aws-lc-rs` 1.17.3 → 1.18.0 with `aws-lc-sys` 0.43 → 0.44, `rustls-webpki`
  0.103.13 → 0.103.14), the HTTP/2 and HTTP/3 termination paths (`h2` 0.4.15 → 0.4.16,
  `quinn-proto` 0.11.16 → 0.11.17), the host-state backend (`redb` 4.1.0 → 4.2.0), and a row of
  patch bumps across `futures` 0.3.34, `thiserror` 2.0.20, `http-body-util` 0.1.5, `clap` 4.6.6,
  `async-trait` 0.1.92, `uuid` 1.24.1, `portable-atomic` 1.15, `inotify` 0.11.5, plus the
  `icu_*` 2.2 → 2.3 family `idna` pulls in. The rest are build-only, dev-only, or compiled by no
  profile Plecto ships: `cc`, `pkg-config`, `rcgen` 0.14.9, the `wast` / `wat` 255 → 256 pair,
  the `wasm-bindgen` family (a wasm-target dependency), and `aws-lc-fips-sys`, which no manifest
  here enables the `fips` feature to reach.
- **`redb` 4.2.0 keeps the on-disk format at version 3**, so an existing host-state file opens
  unchanged — the upgrade needs no migration step and no operator action.

### Docs

- **The performance snapshot is re-measured, and two phases de-contaminated**
  (`performance/README.md`, measured at `b2a89be` = v0.9.0; the figures stand for 0.9.1, which
  changes no source). The load generators' VU pools had exceeded the fast path's per-source-IP
  connection cap, so refused connections were being counted as filter decisions. The k6
  scenarios now bound their pools and track status-less responses in their own `no_status`
  counter; every re-measured scenario reports zero of them, and the figures return to their
  pre-cap values — the short-circuit mix reads its designed 90/10 split, enforcement accounts
  for every offered request and sheds 79.3 %, and the light rate-limit key passes untouched.
  The `footprint` phase had the same defect and then divided the RSS delta by the *requested*
  connection count, publishing a per-connection cost four times too small; it now holds a count
  under the cap and divides by what the generator reports as open (~25.4 KB/conn, back on the
  historical figure).
- **`bench/methodology.md`** records why a load generator's pool size is itself an assumption
  about the system under test, and the tool re-validation behind leaving the method otherwise
  unchanged (k6 v2's removals do not touch these scenarios; RFC 9411, oha and gungraun are
  current).

## [0.9.0] - 2026-08-15

Minor bump, not a patch: a manifest value that used to validate green is now rejected, and the
`plecto-control` public API changes in ways downstream code cannot compile against (see
**Changed**). Under the pre-1.0 policy above a minor bump is where those live. **Deployed
filters do not need a rebuild** — the filter contract stays at `plecto:filter@0.4.0`, and the
access-log field set is unchanged. The CLI's per-check output moves to the verdict vocabulary
(details under **Added**); a consumer parsing the *text* output of `conformance` / `package` /
`dev` sees new spellings, while `--json` only gains fields.

### Added

- **Per-check `id` and `verdict` in `plecto conformance --json`** — the first slice of ADR 000108's
  CLI half: each check now carries its stable battery case ID and the five-way verdict
  (`pass` / `fail` / `na` / `inconclusive` / `environment`) the library has reported since 0.8.0.
  `passed` stays as the `verdict == pass` projection and the exit code is unchanged. The text
  output of `conformance`, and the per-check gate lines of `package` and `dev`, print the same
  verdict vocabulary (`[pass]` / `[fail]` / `[environment]` …) instead of the bool-derived
  `[PASS]` / `[FAIL]`, so the binary speaks one spelling. `--battery` and `--manifest --filter`
  (PIXIT) remain pending.
- **`plecto validate` names the startup-fixed fields a manifest declares.** One line after
  `manifest OK`, listing the declared sections that are not part of the config version
  (`[observability]`, and the `[listen]` fields other than `client_auth`) — changing only those
  takes a restart, not a reload, and the note says so where the operator is already looking.
  Backed by the additive `Manifest::restart_only_fields()` in `plecto-control`.

### Changed

- **Manifest: an `otlp_endpoint` the exporter cannot honor is now rejected fail-closed**
  (ADR 000111). The trace exporter speaks plaintext OTLP/HTTP only, so any other scheme
  (`https://`, `grpc://`, a bare `host:port`) used to validate green, start clean, and disable
  export at runtime with a single error log — permanently empty traces behind a passing gate.
  `plecto validate` and startup now reject the value, and the diagnostic names the standard fix:
  run an OpenTelemetry Collector beside the process (the agent pattern), point `otlp_endpoint`
  at it over plain `http://`, and let the collector originate TLS. Port and path stay optional,
  and the field keeps its base-URL semantics (the exporter appends `/v1/traces`).
  **Migration**: replace a TLS collector URL with a local collector's plaintext endpoint.
  The library-level fail-soft guard in `plecto-server` is unchanged for callers that build a
  config without manifest validation.

- **Breaking (Rust library API), `plecto-control`**: `ControlError` gains the
  `InvalidOtlpEndpoint` variant and is now `#[non_exhaustive]` — sealed against the next round
  the same way 0.8.0 sealed the host's `LoadError` / `RunError`: the rejection vocabulary grows
  every time the manifest surface learns to refuse a new mistake fail-closed, and no caller
  needs an exhaustive match to stay correct (every variant means "this config must not serve").
  Downstream crates with an exhaustive `match` must add a fallback arm; `matches!` patterns and
  named-variant matching are unaffected. `cargo-semver-checks` flags both
  (`enum_variant_added`, and the seal), which the pre-1.0 policy above places in this minor.
  Also additive, not breaking: `Manifest::restart_only_fields()`.

### Docs

- **ADR 000111** (the rejection above) and **ADR 000112** (proposed: an operator-declared
  `[route] name` and a `route` label on request metrics — the design ADR 000099's reconsideration
  condition (a) asked for; no implementation in this release).
- **`docs/operations.md` / `.ja.md`: the drain window is now sized against the container stop
  grace.** The section states the defaults that matter — `docker stop` and Compose
  `stop_grace_period` default to 10 s, Kubernetes `terminationGracePeriodSeconds` to 30 s — and
  that the default 30 s `window_ms` cannot finish under Docker defaults; a Compose
  `stop_grace_period` example is included. The claim that endpoint removal is ordered before
  `SIGTERM` in Kubernetes is corrected to what the platform documents: concurrent and eventually
  consistent, which is exactly why the probe-derived `readiness_grace_ms` bound stays the safe
  choice.
- **`docs/features.md` and `docs/operations.md` state the trace-export transport constraint**
  (plaintext OTLP/HTTP only; agent-pattern collector for TLS backends) instead of leaving its
  first mention to a runtime error string.

## [0.8.0] - 2026-08-14

Minor bump, not a patch: the generic conformance battery in the crates.io-published `plecto-host`
gains a verdict vocabulary, and carrying it changes two public types in ways downstream code cannot
compile against (see **Changed**). Under the pre-1.0 policy above a minor bump is where those live.
**Deployed filters do not need a rebuild** — the filter contract stays at `plecto:filter@0.4.0`,
and the manifest schema, the access-log field set, and the CLI surface are all unchanged. The
`plecto conformance` / `package` / `dev` half of ADR 000108 — `--battery`, `--manifest --filter`,
and the verdict in `--json` — is decided but not in this release; the library is where it lands
first.

### Added

- **Three practical starter filters — one policy, three languages** (ADR 000105):
  `filter-tokenlimit-js`, `filter-tokenlimit-moonbit` (Tier A, zero-WASI) and `filter-tokenlimit-go`
  (Tier B, `wasi = "minimal"`) under `plecto/examples/filters/`. They are the first example guests
  written against `plecto:filter@0.4.0`, and the first that answer a real question rather than
  porting `filter-hello`: **counting requests is the wrong unit in front of an LLM upstream**, where
  one request can cost a thousand times another. Each prices a request from its body — the input
  text plus the output the caller reserved via `max_tokens` — and spends that estimate against a
  host-side token bucket, so the filter decides *which key to charge and how much* while the
  counting stays host-native (ADR 000005).

  **The three are the same policy, pinned by one shared assertion battery** (golden vectors: the
  same body must yield the same cost, status, and headers in every language), so the trio is also
  the evidence that the contract means one thing across toolchains. The tiers differ by exactly one
  `LoadOptions` grant, which is what makes the Tier A / Tier B split legible. CI builds and tests
  all three inside the existing `test-features` job — no new job.

  **They are starters, not shelf entries**: copy the directory and edit it. They are deliberately
  *not* published as signed OCI artifacts, for the reason `docs/reference-filters.md` now records —
  they implement estimate-and-admit only, and the WIT surface has no refund call, so an estimate is
  never reconciled against actual usage. That makes them a fork point rather than a billing source
  of truth, and a signed artifact would misread as the latter (the rule ADR 000081 already applies
  to `filter-ratelimit-redis`).

- **A capability-aware conformance battery** (ADR 000108), in `plecto-host`. Running a component
  through the battery previously meant running it against the *no-manifest floor* — the zero-WASI
  host API — so a filter that legitimately imports a lent capability could only ever be reported as
  broken. Two new inputs fix that, both under the caller's control:

  - **`ConformanceOptions`** — the battery pin plus the **PIXIT**: the capability set, config, and
    budgets an operator's manifest entry lends this filter, lowered as a `LoadOptions` exactly the
    way production lowers it. `ConformanceOptions::default()` is the old floor
    (`battery@1.0.0` + `LoadOptions::untrusted()`), reached through `with_pixit` when there is a
    manifest entry to lend. Run via **`check_with`** (re-exported as `run_conformance_with`); the
    one-argument `check` / `run_conformance` stay, unchanged in signature and behaviour, as the
    alias for a caller with no manifest.
  - **`BatteryVersion`** — which frozen case set a run executes, pinned by the *caller*, so
    deepening the battery later can never turn an already-shipped component's gate red on its own.
    `1.0.0` freezes the pair `v1.0.0-S1` (world satisfaction + load gate) and `v1.0.0-D1` (a generic
    `on-request` stimulus), and each check now carries that stable case ID.

- **`Verdict`** — the five-way outcome of one case: `pass` / `fail` / `na` / `inconclusive` /
  `environment`. The load-bearing one is **`environment`**, which is deliberately not `fail`:
  "nothing lent this component the capability it imports" is a different statement from "this
  component does not satisfy the world", and only the second is the component's problem. `na` marks
  a case this component's contract cannot express (PICS), which is not a pass either.

- **`LoadError::MissingCapability { imports }`** — a typed variant for a component that imports
  capability namespaces the load was not lent, either because the operator's manifest granted none
  or because the binary was built without the feature that could lend it. It is what lets the
  battery tell `environment` from `fail` without matching on strings.

### Changed

- **Conformance is decided by verdict, and `environment` still fails the gate closed.**
  `ConformanceReport::is_conformant` accepted every check's `passed` bool; it now accepts only
  `pass` and `na`, so `fail`, `inconclusive`, **and `environment`** each fail closed. The new
  vocabulary buys a filter author a precise diagnosis, not a way to pass: a run that could not lend
  what the component needs is not a conformant run, and `plecto conformance` keeps exiting non-zero
  on it. `na` is the one verdict that does not block, because a case the component's contract cannot
  express was never a MUST for it.

- **`Host::load` enumerates a component's imports before instantiating it** (ADR 000108). An
  unlent import used to surface as wasmtime's unresolved-import text, which names only the *first*
  unresolved instance and cannot be told apart from world non-conformance. The host now walks
  `component_type().imports()` against the same lent-capability value that drives the linker wiring
  and returns `LoadError::MissingCapability` naming all of them. The check is deliberately **coarser
  than the linker** — whole namespaces, not the exact interface slice — so it can only classify a
  load that would have failed anyway, never reject one the linker would have resolved. Enforcement
  stays the linker's; this is diagnosis. **Migration**: `Host::load`'s signature is unchanged, but
  any tooling or test that matched on the *text* of a failed load for a component importing an
  unlent capability now sees the new message. Match the variant instead. On default features this
  covers every component importing WASI at all, since only `plecto:filter` is lent.

- **Breaking (Rust library API)**: `plecto_host::ConformanceCheck` gained the `id` and `verdict`
  fields, and `plecto_host::LoadError` gained the `MissingCapability` variant. External
  struct-literal construction and exhaustive `match`es must be updated; `passed` is kept as a
  projection of `verdict == Verdict::Pass` so code that only *reads* a check keeps compiling.
  Per the pre-1.0 policy above this rides a **minor** bump, and `cargo-semver-checks` flags both
  (`constructible_struct_adds_field`, `enum_variant_added`).

- **Breaking (Rust library API): the report types and the error enums are now
  `#[non_exhaustive]`.** `ConformanceCheck`, `ConformanceReport`, `ConformanceOptions`,
  `BatteryVersion`, `LoadError`, and `RunError` are sealed against the *next* round of additions:
  ADR 000108 puts `battery_version` / `wit_package` / `profile` in the report and mints a battery
  version for each deepening, and both error enums grow a variant whenever the host learns to name
  a fault or a rejection separately. Downstream crates lose struct-literal construction (use
  `check` / `check_with` and `ConformanceOptions::default()`) and exhaustive `match`es (add a
  fallback arm — for `RunError` the fail-closed 5xx it already needs, or
  `RunError::fail_closed_response`); reading fields and matching named variants are unaffected.
  This is the same break the two bullets around it already require a recompilation for, taken once
  so the additions after it are not breaks at all. `Verdict` stays open deliberately: ADR 000108
  fixes its five values, so a wildcard arm would cost every caller and buy nothing.

- **Breaking (Rust library API), `plecto-control`**: the same break reaches
  `plecto_control::ConformanceCheck`, which is a re-export of the host type. **`cargo-semver-checks`
  reports `plecto-control` clean** — rustdoc does not inline a re-export from another crate, so the
  type has no body for the lint to compare and the break is invisible to it. This is the manual
  judgement the versioning policy above reserves, in its exact shape. Note also that
  `plecto-control` does not yet re-export `Verdict`, so `plecto_control::ConformanceCheck.verdict`
  is a public field whose type cannot be named from that crate; reach it through `plecto_host` until
  the re-export catches up.

### Docs

- **Six ADRs open the next slice.** Accepted: **000105** (the polyglot starter band and token-cost
  admission as the first `plecto:filter@0.4.0` worked example), **000108** (version the conformance
  battery under SemVer and define PIXIT as the manifest-derived test precondition — the decision
  this release implements the library half of), **000109** (extend scaffold WIT vendoring to a
  versioned `wit/deps/` tree and close vendoring at the single `new-filter` point), and **000110**
  (fix `plecto dev`'s build / watch / artifact hand-off as a language-independent contract).
  Proposed, no implementation: **000106** (lend filters an outbound TLS capability via an in-repo
  `wasi:sockets` vendor and a own-bindgen reimplementation, keeping plaintext `outbound-tcp`'s
  meaning intact) and **000107** (restate the Redis reference's promotion criteria as ten
  falsifiable items, adding validation of the cost input). ADR 000081 moves to **accepted** — what
  was accepted is the decision to declare that filter demo-only and to place promotion criteria on
  it, not a claim that it became production-ready; it stays off the shelf.
- **`crates/host/CONTEXT.md` defines PIXIT and conformance battery** as domain terms, including why
  the operator's manifest is what supplies the former.
- **`docs/writing-a-filter.md` and `plecto/examples/README.md`** carry the tokenlimit trio, and
  `docs/reference-filters.md` records why it stays off the shelf.

### Packaging

- **`[package.metadata.docs.rs]` on all three library crates**, so docs.rs documents the
  capability-gated API instead of dropping it: `plecto-host` and `plecto-control` build with
  `outbound-http` / `outbound-tcp` / `fat-guest`, and `plecto-server` with the `capabilities`
  umbrella (ADR 000079) over the same three. Not `all-features` — `test-support` makes `build.rs`
  compile the guest fixtures for `wasm32-unknown-unknown` / `wasm32-wasip2` and
  `polyglot-conformance` needs MoonBit / Node / wasi-sdk, none of which exist in the docs.rs
  builder. The capability features alone need no wasm target, for the same reason the release
  container can build `--features capabilities`: every fixture build is gated on `test-support`
  first. The experimental `streaming-body` stays out, as it does from every shipped profile.
- **The multi-replica example's pinned image follows the release**, `0.6.0` → `0.8.0` — it had been
  left behind two releases (`PLECTO_IMAGE` still overrides it).

## [0.7.0] - 2026-08-09

Minor bump, not a patch: this release removes public API from the crates.io-published
`plecto-control` / `plecto-host`, rejects a manifest section that used to parse, and moves the
filter contract to `plecto:filter@0.4.0`. Under the pre-1.0 policy above a minor bump is where
breaking changes live; `cargo-semver-checks` gates it. **Deployed filters do not need a
rebuild** — the two version series stay independent, and every frozen contract track keeps its
load-time adapter.

### Added

- **Response-body inspection** (`on-response-body`, ADR 000098). A filter can now read the
  upstream's response body — the hook the "we don't build it natively, you write it as a filter"
  answer for DLP, PII masking, and response-side guardrails was missing. It completes
  `plecto:filter@0.4.0`, which is now releasable.

  **The host holds the response headers until the body decision returns.** That is the whole
  design: nothing has been written to the client while the filter is reading, so a filter can
  still rewrite the body (`modified`) or answer with a different response entirely (`replace`),
  and the host can still refuse a response it could not inspect. `%continue` is a bare arm — the
  dominant case is pure inspection, and handing the bytes back to say "unchanged" would charge it
  a full copy for nothing. `Content-Length` stays host-owned: a filter that names it fails the
  decision closed rather than having it stripped, because a length that disagrees with the bytes
  is a response-desync primitive.

  **Buffering is decided per direction, from the contract.** The host probes each body hook by
  name at load, so a route buffers the request body, the response body, both, or — the
  overwhelmingly common case — neither. A filter that reads only one body costs the other nothing,
  and **no existing filter starts buffering anything**: the `0.1` / `0.2` tracks cannot express the
  response hook and the in-tree `0.3` shelf never declared it. What is accepted is the *lattice* —
  the base `filter` exports plus any subset of the body hooks — with `filter` and `filter-body` as
  its two ends rather than an enumeration of the legal shapes.

  **Defaults are fail-closed, and nothing is skipped silently.** On a route that declares an
  inspecting filter, the forwarded request drops `Accept-Encoding` / `Range` / `If-Range` so the
  upstream returns a whole identity representation. A response the host cannot inspect anyway — a
  streaming media type, a surviving content coding, a `206` fragment — is answered `502` by
  default, and a body over the cap likewise (`502`, not `413`: that status is the request plane's
  vocabulary). Every such case increments
  `plecto_response_body_inspection_skipped_total{reason=…}` and names the reason on the access
  log line, whether it was refused or forwarded.

  Configured per route under `[route.response_body]`: `max_bytes` (default 1 MiB, ceiling 16 MiB —
  the request-side cap), `over_cap` = `reject` (default) / `process-partial` / `passthrough`,
  `uninspectable` = `reject` (default) / `passthrough`, and `content_types`, the allowlist that
  ARMS buffering — matched against the content type **as received from the upstream**, so a filter
  earlier in the chain cannot rewrite a header to steer a response past the filter that inspects
  it. Every value is validated at build: an unusable one stops startup or reload rather than
  quietly disarming the inspection the route was configured for.

- **`plecto:filter@0.4.0` contract version rails** (ADR 000098 / 000104). `0.3.0` is frozen at
  [`plecto/wit/v0.3.0/`](plecto/wit/v0.3.0/world.wit) and the current contract text moves to
  `0.4.0`, with two changes. **`request-body-decision` now has the same shape as the other three
  decisions** — `%continue` / `modified(request-body-edit)` / `short-circuit(http-response)` —
  so all four read the same way. `%continue` is a *bare* arm: the dominant body use case is
  inspection (WAF / DLP / schema checks), and 0.3.0's `continue(list<u8>)` charged that case a
  full copy back across the boundary just to say "unchanged". `modified` carries the new bytes
  **plus** the header edits a body transform usually forces (content-type after a re-encode, a
  digest stamp); `Content-Length` stays host-owned and is re-derived from the body actually
  forwarded. **`http-request.path` is renamed `path-with-query`**, the value unchanged: the field
  always carried the query, the operator-facing access log deliberately carries a query-*less*
  `path`, and one name for two meanings was the only wrong part.

  **No deployed filter needs a rebuild.** `0.1.0` / `0.2.0` / `0.3.0` components keep loading
  through load-time adapters, as the compat policy promises, and every in-tree reference filter
  stays on `0.3.0` on purpose — the shelf is the evidence, exercised on every CI run
  (`crates/host/tests/compat_v01.rs` / `compat_v02.rs` / `compat_v03.rs`). The load-bearing
  mapping: a frozen guest's `continue(bytes)` always meant "forward THIS body", so the adapter
  lands it on `modified` — reading it as the new bare `%continue` would silently discard a
  rewriting filter's transform. Rebuilding a filter's *source* against 0.4.0 is two mechanical
  edits, described in
  [docs/writing-a-filter.md](docs/writing-a-filter.md#rebuilding-a-030-filter-against-040).
  `plecto new-filter` scaffolds `0.4.0`, and `plecto --version` now lists all four loadable
  contracts.

- **Per-route timeout overrides** (`[route.timeouts]`, ADR 000102). A route can now declare
  `request_timeout_ms` (per-try) and `overall_timeout_ms` of its own, overriding the defaults its
  upstream declares. One rule governs both, per knob and independently: **the upstream declares the
  default, the route overrides it.** Routes whose latency budgets genuinely differ — a resize
  endpoint that needs 30 s and a plain REST call that should fail in 2 — can therefore share one
  upstream, instead of declaring a second `[[upstream]]` at the same address purely to change a
  timeout, which duplicated its health prober and split its circuit-breaker state across two states
  for one backend. Omitting a field and writing `0` remain different: omitted takes the upstream's
  value, `0` disables that bound for this route, so `request_timeout_ms = 0` is the per-route
  streaming opt-out. The per-try and overall bounds still apply together with the tighter one
  winning, the fault markers still distinguish them (`upstream-timeout` / `request-timeout`), and
  `max_retries` / `[upstream.circuit_breaker]` / `[upstream.outlier_detection]` stay per-upstream —
  they describe the backend, not a route's time budget. Absent section, unchanged behavior. See the
  [operations guide](docs/operations.md#request-timeouts-which-value-actually-applies).

- **Declarative per-route response headers** (`[route.headers]`, ADR 000100). A route can now
  declare `set = { … }` / `remove = [ … ]` and get constant response headers without writing a
  filter — the case that previously cost an operator a Rust toolchain, a vendored WIT copy, a
  signing key, an OCI layout, and a `sha256:` digest to re-pin on every build. Values are literals:
  no conditionals, no interpolation from the request, no patterns; a header whose value depends on
  the request is a per-request decision and stays a filter's job. The declaration is a **floor** —
  applied after the response filter chain and before compression, `set` replaces every same-named
  header the upstream or a filter produced and `remove` drops the name, on **every** response the
  route answers: a filter's `replace`, a filter's short-circuit, a chain's fail-closed 5xx, the
  native rate limit's 429, and the forward-side 502 / 503 / 504. One gap is deliberate: a response
  returned before a route is chosen (the no-route 404, the path-normalization 400) carries no
  declaration, because there is no route to take it from. Header names are matched
  case-insensitively, and validation is fail-closed — an invalid name or value, a duplicate name, an
  empty block, or a hop-by-hop / `content-length` name fails `plecto validate`, startup, and reload
  rather than being dropped at request time. Absent section, unchanged behavior. See the
  [operations guide](docs/operations.md#declared-response-headers-which-responses-they-land-on).
- **Client identity behind a trusted L7 proxy** (`[listen.trusted_proxy]`, ADR 000103). Declaring
  `trusted = ["<CIDR>", ...]` lets a request whose already-resolved address falls inside those
  CIDRs have its client read out of the inbound `X-Forwarded-For`: the list is walked right to
  left, declared hops are dropped, and the first address no declared proxy vouched for becomes the
  client — feeding the per-client-IP rate limit, `source_ip` Maglev hashing, the access log's
  `client` field, and the re-issued `X-Forwarded-For` / `X-Real-IP`. This closes the gap for a
  fronting L7 tier that cannot speak PROXY protocol v2; where v2 is available it remains the first
  choice, since it restores the address below HTTP. Absent section, unchanged behavior — the
  restoration path does not exist unless declared, and a request from outside the CIDRs always
  keeps the edge default (inbound forwarding headers dropped, the peer re-issued). Every
  unresolvable case falls back to that peer: an absent, malformed, or entirely-declared list, and
  any list longer than the scan bound. `X-Forwarded-For` is the only restoration source — the rest
  of the client-IP header family stays dropped — and the scheme still comes from the wire, so an
  inbound `X-Forwarded-Proto` is never honored. `trusted` takes CIDR notation only (a single host
  is `"10.1.2.3/32"`) and must list at least one entry; an empty or unparsable list fails
  `plecto validate` and startup. See the
  [hardening guide](docs/hardening.md#client-identity-behind-a-front-proxy).
- **`plecto_upstream_instances{upstream,state}`** (ADR 000099): a gauge counting each upstream's
  instances by state — `healthy`, `unhealthy`, `ejected` — so a fail-closed 503 from an empty
  rotation (ADR 000017) has an externally visible explanation. Rendered by walking the live
  upstream groups at scrape time, with no persistent counter behind it, so a reload can never
  leave it stale. Probe health (ADR 000017) and outlier ejection (ADR 000032) are independent
  axes, and the label folds them by severity (`ejected` > `unhealthy` > `healthy`) so each
  instance is counted in exactly one series: the per-upstream series sum back to its instance
  count, and cardinality is bounded by declared upstreams × 3. The combination "probe-healthy but
  ejected" is therefore not recoverable from this metric — `plecto_outlier_ejections_total`
  remains the cumulative ejection signal.
- **Filter contract versions in `plecto --version`** (ADR 000099): a `filter contracts:` line
  listing every `plecto:filter` version this binary can load. Alongside it, each filter now logs
  one line at load (startup and every reload) naming the contract version it actually bound and
  its isolation — the version set the binary accepts and the version a given filter uses are
  different questions, and an upgrade decision needs both.

### Changed

- **The access log gains a `response_body_inspection_skipped` field** (ADR 000098). It names why a
  route that declared an `on-response-body` filter served a response that filter never saw
  (`streaming-content-type` / `content-encoding` / `partial-content` / `over-cap`), and is `null`
  on every other transaction. The field set is a contract, so this is listed here even though the
  value is null for every deployment that has no such filter. **Migration**: none required —
  existing fields are unchanged, and a mapping pinned to field names (as
  [docs/operations.md](docs/operations.md#the-access-log-field-contract) asks) simply gains an
  optional key.

- **Log lines are flattened JSON** (ADR 000099). The binary's JSON subscriber now writes each
  event's fields at the top level of the line — beside `timestamp` / `level` / `target` — instead
  of nesting them under a `fields` object. The nesting was the JSON layer's default, never a
  chosen shape, and it left ingestion layers unable to map `method` / `status` / `duration_ms`
  into typed slots without unwrapping first. This changes every log line the binary emits, not
  only the access log. **Migration**: read the access log's fields from the line root rather than
  from `fields.*`; the field names themselves are unchanged. The full typed field list — now a
  contract, per the versioning policy above — is in
  [docs/operations.md](docs/operations.md#the-access-log-field-contract).
- **The access log carries `trace_id` and `span_id`** (ADR 000099), unconditionally — not only for
  sampled transactions. The proxy is the one hop that sees every request, so its log line is where
  "give me the trace for this slow request" gets answered; for an unsampled transaction the ids
  are the only handle on it at all. Both are the W3C lowercase-hex forms, and `trace_id` is the
  caller's when the request arrived with a `traceparent`.
- **Manifest: a declared `[chain]` is now rejected** (breaking, ADR 000101). The section was
  validated (its filter ids were checked against the declared set) and resolved into the active
  config, but no serving path ever ran it — the fast path runs the matched `[[route]]`'s inline
  `filters` and nothing else, and a manifest with no routes answers 404. A manifest could
  therefore validate green, start clean, and apply zero filters. A non-empty `[chain] filters`
  now fails closed in `plecto validate`, at startup, and on reload, with a diagnostic that names
  where the filters belong. The rejection is unconditional — it does not depend on whether
  `[[route]]` is also declared — so there is no "sometimes live" case to remember. An empty or
  absent `[chain]` keeps validating, and config versions (manifest content hashes) are unchanged.
  **Migration**: move each filter id from `[chain] filters` into the `filters` of the `[[route]]`
  that needs it.
- **The response-side contract documents its capability first** (docs only, ADR 000104). The WIT
  doc comments on `on-response`, `response-decision::replace`, and `http-response` opened with
  what the mechanism is *not* — "`resp.body` is always empty (header-only)", "nothing is
  short-circuited here" — so a reader asking "can a filter change the response body?" met those
  invariants before reaching the arm that answers yes, and could conclude the contract had no
  answer at all. They now lead with the capability — `replace` authors a whole response, status
  and headers **and body** — and every invariant that followed is kept, unchanged, after it.
  [docs/writing-a-filter.md](docs/writing-a-filter.md#recipe-answer-with-a-body-of-your-own-replace)
  gains the worked recipe that arm exists for: an error page keyed on the upstream's status, its
  text injected through `[filter.config]` rather than compiled in, and the path condition matched
  in the filter because a route's `path_prefix` is a wider, routing-level bound. Comments and
  prose only — the contract's types, signatures, and `plecto:filter@0.3.0` package version are
  untouched, so no filter needs rebuilding.

### Removed

- **The chain-only convenience API** (breaking, ADR 000101): `Control::on_request` /
  `Control::on_response`, `ConfigSnapshot::on_request` / `ConfigSnapshot::on_response`, and the
  `ControlError::UnknownChainFilter` variant that reported against the section above. The
  manifest `[chain]` was their only input — the config they read is crate-private and cannot be
  built from outside — so rejecting the section leaves them unreachable rather than merely
  unused. **Migration**: `ConfigSnapshot::find_route` plus `dispatch_request` /
  `dispatch_request_body` / `dispatch_response` — the calls the fast path itself drives — run a
  route's chain against one snapshot pinned for the whole transaction. `plecto-control` is
  published to crates.io, so this is a public-API removal and rides a pre-1.0 **minor** bump per
  the versioning policy above; `cargo semver-checks` detects it.

## [0.6.4] - 2026-08-06

Patch release: routine dependency maintenance. `wit-component` moves 0.254 → 0.255 (the only
out-of-date dependency crossing a semver boundary), which unifies the wasm-tools family
(`wasm-encoder` / `wasmparser` / `wasm-metadata` / `wit-parser`) onto a single 0.255 line instead
of straddling 0.254/0.255 — the duplication `cargo-deny`'s `multiple-versions = "warn"` flagged
since 0.6.3 is gone. No source change. `cargo semver-checks` reports no semver update required
against 0.6.3 (196 checks on each of `plecto-host` / `plecto-control` / `plecto-server`, default
features).

### Changed

- **Workspace lockfile refresh**: `wit-component` 0.254 → 0.255 (declared bump in `crates/host`
  and `crates/plecto`), pulling `wasm-encoder` / `wasmparser` / `wasm-metadata` / `wit-parser`
  along to 0.255. `filter-jwt`'s example lockfile picks up `base64` 0.23.1 and `zerocopy` 0.8.56
  patch bumps, which change its compiled component bytes. Every other guest lockfile is
  untouched, so `filters/cors` / `filters/apikey` / `filters/extauthz` are byte-identical and do
  not republish.
- **Reference-filter shelf republished**: `filters/jwt` 0.1.5 → 0.1.6 (ADR 000080 — filter tags
  are immutable, and the `base64`/`zerocopy` bump above changed the stripped-component hash, so
  the existing `0.1.5` tag can't carry the new bytes). No filter source change. The compatibility
  matrix (`docs/reference-filters.md`) is updated to match.
- **CI hardening**: `dtolnay/rust-toolchain`'s pinned commit was orphaned by an upstream history
  rewrite (zizmor's `impostor-commit` audit caught it) — repinned to the permanent
  `2c7215f132e9` ("Add 1.97.1 patch release") merge commit across `ci.yml` / `bench.yml` /
  `release.yml`, with the now-required `toolchain` input restored. `Swatinem/rust-cache` moved
  off a since-advanced `v2` branch-tip SHA to the tagged `v2.9.2` commit. Separately,
  `.github/zizmor-requirements.txt` pinned zizmor 1.27.0, since yanked from PyPI for
  GHSA-f42p-wjw5-97qh (a debug-logging defect that prints configured GitHub credentials) —
  bumped to 1.29.0.

## [0.6.3] - 2026-08-01

Patch release: the SIGHUP reload gate now notices an in-place rotation of every file the
manifest references, closing the window where an ACME deploy-hook rotated a certificate on
disk and the proxy silently kept serving the expiring one (ADR 000097), plus a routine
workspace lockfile refresh. The source change is confined to the control plane; there is no
WIT contract, manifest schema, or CLI change, and no public API change — `cargo semver-checks`
reports no semver update required against 0.6.2 (196 checks on each of `plecto-host` /
`plecto-control` / `plecto-server`, default features). No guest lockfile moves, so the built
filter components are byte-identical and the reference-filter shelf does not republish.

Two decisions are recorded alongside the fix: ADR 000097 promotes ACME (automatic HTTPS) from
outside the deferred order to its head, fixing this two-tier content hash as the floor any
future ACME implementation builds on; ADR 000098 fixes the contract shape of
`on-response-body` (buffer-then-decide) for `plecto:filter@0.4.0` — contract decision only,
no implementation in this release.

### Fixed

- **Control: the reload gate detects an in-place rotation of any referenced file.** The gate
  compared only `content_hash_at`, which digested `[listen.client_auth].ca_path` alone — so
  overwriting a `[[tls]]` cert/key, an `[upstream.tls]` CA or client identity, the
  `[resumption]` STEK, or a `[filter.config_files]` secret in place left the config version
  untouched and the reload reported `Unchanged`; the rotated material never loaded. The gate
  now compares a pair split by sensitivity: the public config version additionally digests
  `[[tls]]` cert bytes and `[upstream.tls]` CA / client-cert bytes (each domain-separated by a
  label plus a length-prefixed entry identity), and a new **never-logged reload fingerprint**
  digests the secret bytes — `[[tls]]` private keys, `[upstream.tls]` client keys, the STEK,
  every resolved `[filter.config_files]` value — taking the public version as a prefix input.
  Secrets stay off the logged version deliberately: a logged digest over a low-entropy secret
  would hand a manifest-plus-log holder an offline brute-force oracle, so the fingerprint
  never reaches a tracing event, an error message, or a public accessor. Error semantics are
  unchanged — either half failing to compute at the gate logs a warning and falls through to
  the full rebuild, which re-reads and fails closed with the precise error — and
  `config_version()` keeps its exact previous meaning. (ADR 000097)

### Changed

- **Workspace lockfile refresh**: clap 4.6.5, http 1.5.0, hybrid-array 0.4.14, rustls 0.23.43,
  wast 255.0.0 / wat 1.255.0 (the wast family adds a second `wasm-encoder` / `wasmparser` at
  0.255 next to the wit-component 0.254 encoder `crates/host/build.rs` pins; cargo-deny's
  `multiple-versions = "warn"` records the duplication). Every move stays inside the major its
  requirement already declares. Guest, bench, and spike lockfiles are untouched.

## [0.6.2] - 2026-08-01

Security patch release: wasmtime 47.0.2 → 47.0.3, taken the day upstream shipped it. There is
**no source change** to the fast path, the host, or the control plane, and no WIT contract,
manifest schema, or CLI change. The bump stays inside the major the workspace already declares,
`cargo semver-checks` is clean against 0.6.1 (196 checks on each of `plecto-host` /
`plecto-control` / `plecto-server`, default features), and — unlike 0.6.1 — no guest lockfile
moves, so
the built filter components are byte-identical and the reference-filter shelf does not
republish. The patch is "always safe to take" under the versioning policy above, and given what
it fixes, it should be.

### Security

- **Runtime: wasmtime 47.0.2 → 47.0.3** (`wasmtime-wasi` / `wasmtime-wasi-http` in lockstep,
  per the workspace's single-declaration rule). 47.0.3 fixes two advisories:
  - [GHSA-2hw9-mc66-jc2q](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-2hw9-mc66-jc2q)
    — *preemption and traps during bulk operations enable breaking internal VM state*. This is
    the one Plecto is directly exposed to: every engine runs with epoch interruption on (the
    ADR 000006 metering path — 1 ms tick, per-request deadlines), untrusted isolation is the
    manifest default, and the bulk-memory proposal is default-on in wasmtime, so any ordinary
    compiled guest emits `memory.copy` / `memory.fill` that a deadline can preempt mid-operation.
    On the trusted pooling engine the same window exists across reused slots. An
    attacker-supplied filter needs nothing beyond a large copy loop to sit in it.
  - [GHSA-hgjw-h833-99q9](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-hgjw-h833-99q9)
    — *stores can mix up type indices between engines*. Latent here rather than reachable: the
    host does hold two engines in one process (trusted pooling / untrusted on-demand), but every
    `Component` / `InstancePre` / `Store` pairing is built from the one engine chosen at load
    time, there is no component cache, and hot reload recompiles from bytes — no code path hands
    an object from one engine to the other's store. The fix turns that convention into an
    upstream-enforced check.
- **Streaming spike host follows in step** (its own workspace): wasmtime / wasmtime-wasi
  47.0.3 in `spike/streaming-async/host`.

## [0.6.1] - 2026-07-29

Patch release: a dependency refresh with **no source change** to the fast path, the host, or the
control plane, and no WIT contract, manifest schema, or CLI change. `cargo semver-checks` is
clean against 0.6.0 (196 checks on each of `plecto-host` / `plecto-control` / `plecto-server`,
default features). Unlike 0.6.0, every bump here stays inside the major its `Cargo.toml` already
declares, so no public signature changes the type it exposes and the patch stays "always safe to
take" under the versioning policy above.

The reference-filter shelf republishes: the guest lockfile refresh changes the built component
bytes, and filter tags are immutable (ADR 000080), so each entry takes a new version with this
release rather than tripping the publish guard the way 0.4.1 and 0.5.1 did.

### Changed

- **Workspace lockfile refresh**: `schemars` 1.2.2 (`serde_derive_internals` 0.30 — the manifest
  JSON Schema derive), `toml` 1.1.4 / `toml_parser` 1.1.3, `tokio-macros` 2.7.2, `displaydoc`
  0.2.7, `clang-sys` 1.9.1. No dependency *requirement* moves; these are the resolved versions.
- **Guest lockfile refresh** across the Rust example filters, the filter template, the compat
  fixture, and the streaming spike guest: `serde` / `serde_derive` 1.0.229 (which moves the
  derive onto `syn` 3), `serde_json` 1.0.151, `anyhow` 1.0.104, `proc-macro2` 1.0.107, `quote`
  1.0.47.
- **`filter-jwt` guest: `base64` 0.22 → 0.23**, the version `plecto-host` and `plecto-server`
  already declare — the guest was the last place in the tree still a major behind.
- **Reference-filter shelf republished**: `filters/jwt` 0.1.4 → 0.1.5; `filters/cors`,
  `filters/apikey`, `filters/extauthz` 0.1.3 → 0.1.4. All four stripped-component hashes change
  under the refreshed guest lockfiles (verified against a baseline build of the pre-refresh
  ones). No filter source changes beyond the jwt `base64` bump; the compatibility matrix
  (`docs/reference-filters.md`) is updated to match.
- **CI / release toolchain: `wasm-tools` CLI 1.252.0 → 1.254.0.** The shelf encode path
  (`wasm-tools component new`) is meant to be the CLI face of the `wit-component` encoder
  `crates/host/build.rs` uses, and that reached 0.254 with wasmtime 47 while the CLI pin stayed a
  release behind. Shelf output is byte-identical across the two CLI versions, so this restores
  the intended parity without moving any published component.
- **Benchmark harnesses**: the load generator picks up `hyper` 1.11.0, `tokio` 1.53.1,
  `hdrhistogram` 7.6.0 and `cc` 1.4.0; the streaming spike host follows the wasm-tools family
  253 → 254, in step with the production wasmtime pin.

### Deferred

- **`wkg` stays at 0.15.1** (0.16.0 is released). `wkg publish` and `wkg oci push` are the
  release workflow's only path to ghcr.io, so the bump does not ride along inside a release-prep
  change — it wants its own change, with a dry run behind it.
- **`generic-array` stays at 0.14.7**: `crypto-common` 0.1.7 requires it *exactly*, and that
  arrives through `sigstore` → `crypto_secretbox`. 0.14.9 is unreachable until that chain moves.
- The `filter-jwt` guest stays on `p256` 0.13 / `signature` 2 / `sha2` 0.10, unchanged from
  0.6.0: `rsa` 0.10 is still pre-release, and taking `p256` 0.14 without it would put two
  `signature` majors inside one filter.
- `rsa` 0.10, `libc` 1.0 and `rustls` 0.24 are still pre-release and are not taken.

## [0.6.0] - 2026-07-27

Minor release: a dependency refresh across the workspace, the guest-adjacent tooling, and the
benchmark harnesses. There is **no WIT contract change, no manifest schema change, and no CLI
change**, and no behavioural change to the fast path or the capability boundary — for anyone
running the binary or the container image this upgrade carries no migration.

**Why this is a minor and not a patch.** The `toml` 0.8 → 1.1 bump changes the type behind a
public signature: `plecto_control::ControlError::ManifestParse` wraps `toml::de::Error`, so a
crate that builds that error from its own `toml` value has to move majors together with us.
`cargo semver-checks` reports 196 checks passing against 0.5.4, but it compares type *paths* and
`toml::de::Error` is spelled identically in both majors, so this break is outside what it can
detect. The versioning policy above holds patch releases to "always safe to take", and this one
would not have been; the minor absorbs it rather than quietly widening what a patch may contain.

### Changed

- **Runtime: wasmtime 47.0.1 → 47.0.2** (`wasmtime-wasi` / `wasmtime-wasi-http` in lockstep).
  A patch within the 47 line; the engine still turns the GC and exception-handling proposals
  explicitly off (deny-by-default, ADR 000096).
- **Manifest parsing: `toml` 0.8 → 1.1** (and `toml_edit` 0.22 → 0.25 for `plecto dev`'s
  format-preserving digest rewrite). Manifests are whole TOML *documents*, which is the path
  1.x keeps on `from_str`, so parsing and every fail-closed validation behave identically — a
  manifest that loaded on 0.5.4 loads here with the same diagnostics. See **Migration** for the
  one library-level consequence.
- **Hashing: `sha2` 0.10 → 0.11** (`digest` 0.11) for OCI content-digest pinning, the SPKI
  fingerprints, and the STEK key schedule. This is the line sigstore's own key material already
  resolves to, so digest computation and the provenance path now share one hash stack.
- **Reload / guest-call plumbing**: `signal-hook` 0.3 → 0.4 (the no-tokio SIGHUP receiver behind
  the `ReloadSource` seam) and `pollster` 0.4 → 1.0 (the no-reactor executor that drives a guest
  call to completion). Both are drop-in at the surface Plecto uses.
- **Dev, test, and bench dependencies**: `criterion` 0.5 → 0.8, `rcgen` 0.13 → 0.14,
  `jsonwebtoken` 10 → 11, `base64` 0.22 → 0.23, `sha1` 0.10 → 0.11, `tikv-jemallocator`
  0.6 → 0.7. rcgen 0.14 renames `CertifiedKey::key_pair` to `signing_key`, which the
  self-signed-certificate helpers in the TLS/H2/H3 tests and the `tls-http` example follow.
- **Benchmark harnesses**: the bench filters move to `wit-bindgen` 0.60, matching the example
  filters and the compat fixture; the load generator moves to `rand` 0.10 (`thread_rng` is gone,
  so the WebSocket nonce and frame masks use the top-level `rand::fill`); the streaming spike
  host tracks the production wasmtime pin at 47.
- **Lockfile refresh** for the rest of the tree: `tokio` 1.53.1, `hyper` 1.11.0, `cranelift`
  0.134.2, `serde` 1.0.229, `serde_json` 1.0.151, `thiserror` 2.0.19, `anyhow` 1.0.104.

### Migration

- **Operators**: nothing to do. The manifest schema, the CLI, the WIT contract, and the container
  image interface are unchanged; upgrade the binary or the image tag and reload as usual.
- **Crates depending on `plecto-control`**: only code that *produces* a
  `ControlError::ManifestParse` needs a change — move your own `toml` dependency to 1.x so the
  `#[from]` conversion still applies (a `?` on a `toml` 0.8 `Result` inside a function returning
  `ControlError` is the case that stops compiling). Matching the variant, or reading the error
  through `Display` / `source()`, is unaffected.

### Deferred

- `rsa` 0.10, `libc` 1.0 and `rustls` 0.24 are still pre-release and are not taken.
- The `filters/jwt` guest stays on `p256` 0.13 / `signature` 2. Moving to `p256` 0.14 requires
  `signature` 3, which its RSA verification path cannot reach until `rsa` 0.10 is released —
  taking one without the other would put two `signature` majors inside a single filter.

## [0.5.4] - 2026-07-23

Patch release: the guest toolchain moves to **wit-bindgen 0.60**. No WIT or manifest schema
changes; the runtime stays on wasmtime 47.0.1; library APIs are unchanged (`cargo
semver-checks` clean against 0.5.3).

### Changed

- **Guest toolchain: wit-bindgen 0.59 → 0.60** across the Rust example filters, the filter
  template, the compat fixture, and the streaming spike; guest lockfiles move the wasm-tools
  family 253 → 254 in lockstep, and CI installs the sha256-pinned 0.60.0 CLI. 0.60's MoonBit
  generator renames generated package directories from camelCase to kebab-case, so the
  MoonBit guest's committed bindings are regenerated and its hand-written filter moves with
  them; polyglot conformance is unchanged.
- **Reference-filter shelf republished**: `filters/jwt` 0.1.3 → 0.1.4; `filters/cors`,
  `filters/apikey`, `filters/extauthz` 0.1.2 → 0.1.3. The toolchain refresh changes the
  built component bytes of every shelf entry and filter tags are immutable (ADR 000080), so
  each entry takes a new version with this release instead of tripping the publish guard the
  way 0.4.1 and 0.5.1 did. No filter source changes; the compatibility matrix
  (`docs/reference-filters.md`) is updated to match.
- **Dev/test profiles compile the wasm-compilation pipeline at `opt-level = 3`**: per-package
  overrides in the workspace profiles speed up test runs that JIT-compile filters while
  keeping the workspace itself debuggable with debug assertions active.
- **Docs: the operations guide gains a CI pre-flight section** for `plecto validate
  --resolve` — validating manifest edits and filter digest updates in CI before they can
  fail closed at reload time.

## [0.5.3] - 2026-07-21

Patch release: the wasmtime line moves to **47.0.1**. No WIT or manifest schema changes;
library APIs are unchanged (`cargo semver-checks` clean against 0.5.2).

### Changed

- **Runtime: wasmtime 46.0.1 → 47.0.1** (`wasmtime-wasi` / `wasmtime-wasi-http` in lockstep,
  `wit-component` 0.252 → 0.254). wasmtime 47 enables the GC and exception-handling
  proposals by default; both are now explicitly disabled in the engine config — filters
  gain no wasm feature the host never decided to lend (deny-by-default, ADR 000096).
  Upstream's `wasi-common` / wasi-threads removal does not affect Plecto.
- **Reference filter `filters/jwt` 0.1.2 → 0.1.3**: republished so the shelf entry picks up
  the guest dependency refresh that landed after the v0.5.2 tag; filter tags are immutable
  (ADR 000080), so the entry takes a new version. No jwt source changes.
- **CI: `actions/checkout` pin comments corrected to `v7.0.0`**: upstream moved the `v7`
  major tag off the pinned commit, tripping zizmor's online `ref-version-mismatch` audit;
  the SHA pin itself is unchanged.

## [0.5.2] - 2026-07-20

Patch release that completes what 0.5.1 started. The 0.5.1 tag's release run pushed
`filters/jwt:0.1.2`, then failed at the immutable-tag guard for `filters/cors:0.1.1`:
rebuilding the shelf under Rust 1.97.1 changed component bytes while those tags stayed
at 0.1.1 (same class of failure as 0.4.1 → 0.4.2). Use 0.5.2.

### Changed

- **Reference-filter shelf republished as 0.1.2**: `filters/cors`, `filters/apikey`, and
  `filters/extauthz` each bump 0.1.1 → 0.1.2 (`filters/jwt` already at 0.1.2 from the
  0.5.1 attempt). No filter source changes beyond the jwt clippy fix already in 0.5.1;
  the compatibility matrix (`docs/reference-filters.md`) is updated to match.

## [0.5.1] - 2026-07-20

Patch release: MSRV / CI / Docker toolchain pin follows Rust **1.97.1** (was 1.96.0).
No WIT or manifest schema changes. The tagged release run did not finish the reference-
filter shelf publish; use **0.5.2**.

### Changed

- **Toolchain / MSRV**: `rust-toolchain.toml`, `Cargo.toml` `rust-version`, CI
  (`dtolnay/rust-toolchain` SHA pin), release bookworm image, and `Dockerfile` all move
  to Rust 1.97.1.
- **Reference filter `filters/jwt` 0.1.1 → 0.1.2**: clippy `question_mark` cleanup in
  `parse_url` under rustc 1.97; filter tags are immutable (ADR 000080), so the shelf
  entry takes a new version.

## [0.5.0] - 2026-07-20

Feature release closing the packaging/CI and container-operations gaps surfaced by
dogfooding field reports: filters were easy to write, but everything *around* them —
producing the signed artifact in CI, delivering file-based secrets, health-checking a
shell-less container — needed out-of-tree workarounds. All three now have first-class,
documented paths (ADR 000094 / 000095).

The minor bump (not a patch) follows the pre-1.0 policy above: one Rust-API breaking
change, listed under **Changed** with its migration note. TOML manifests from 0.4.x are
unaffected — every new manifest section is optional.

### Changed

- **Breaking (Rust embedder API)**: `plecto_control::FilterEntry` gained the
  `config_files` field. Code constructing `FilterEntry` with a struct literal must add
  `config_files: None`; manifests and the CLI are unaffected. (Flagged by
  cargo-semver-checks: adding a field to an externally-constructible struct requires a
  major-position bump.)

### Added

- **`plecto package`** — one-shot CI packaging: conformance-gate a built component, sign it
  and its SBOM with an operator key (ECDSA P-256 PKCS8 PEM, the `sign-blob` scheme), write
  the signed offline OCI image-layout the loader requires, and print only the pinned
  image-manifest digest to stdout (`DIGEST=$(plecto package …)` composes). `--sbom` swaps in
  a supplier-provided in-toto statement. Unlike `plecto dev` it touches no manifest, watches
  nothing, and never generates a key (ADR 000094).
- **`plecto validate --resolve`** — extends static validation with the loader's own
  provenance gate, run without serving: digest-pin resolution plus trusted-signature and
  SBOM-binding verification through the very same code path as a real load
  (`TrustPolicy::verify_artifact`). CI can now prove a manifest + layout pair would load
  before a deploy (ADR 000094).
- **`plecto healthz`** — self-probe for shell-less (distroless) containers: reads
  `[observability] admin_addr` from the manifest (or `--admin-addr`), performs one bounded
  HTTP/1.1 GET, exits 0 on 2xx and 1 otherwise (never the reserved exit code 2). Probes
  `/readyz` by default — what a Compose `service_healthy` start gate means — and `/healthz`
  with `--live`. The multi-replica example now ships a working `healthcheck:` block, and the
  operations guide documents the pattern.
- **`[filter.config_files]`** — file-based secret indirection for filter config: same key
  space as `[filter.config]`, but each value is a path (absolute or manifest-relative) whose
  content — UTF-8, whitespace-trimmed, ≤ 1 MiB — is served through the existing
  `host-config::get` keys. Resolved at every load/reload, so a SIGHUP picks up rotated
  secret files; a key set in both sections, or a missing/unreadable file, fails closed at
  validate and at load. The WIT contract is unchanged (ADR 000095).

## [0.4.2] - 2026-07-19

Patch release that completes what 0.4.1 started. The 0.4.1 tag's release run failed at the
reference-filter publish step: the dependency refresh changed the built component bytes of
the shelf entries while their own versions stayed 0.1.0, and filter tags are immutable
(ADR 000080), so the guard failed closed. 0.4.1 therefore has a container image on GHCR but
no GitHub release; use 0.4.2.

### Changed

- **Reference-filter shelf republished as 0.1.1**: `filters/jwt`, `filters/cors`,
  `filters/apikey`, and `filters/extauthz` each bump 0.1.0 → 0.1.1 to carry the refreshed
  dependencies under a new immutable tag. No filter source changes; the compatibility matrix
  (`docs/reference-filters.md`) is updated to match.

## [0.4.1] - 2026-07-19

Patch release: a routine dependency refresh (`cargo update`) across every workspace lockfile —
the release workspace plus the bench, fuzz, example-filter guest, and spike workspaces. No
source changes; the WIT contract is untouched and `plecto:filter@0.3.0` remains current.

### Changed

- **Dependencies**: notable bumps on the release path include `tokio` 1.53.0, `rustls` 0.23.42,
  `aws-lc-rs` 1.17.3, `bytes` 1.12.1, and `regex` 1.13.1. No API, manifest-schema, or CLI
  changes ride along.

## [0.4.0] - 2026-07-17

Minor (not patch) per the pre-1.0 policy above: `plecto-control`'s public `FilterEntry`
gained fields, which is breaking for external struct-literal constructors (see **Changed**).
The WIT contract is untouched — `plecto:filter@0.3.0` remains current and every deployed
filter keeps loading unmodified.

### Added

- **Trusted-pool lifecycle knobs in the manifest**: a `[[filter]]` entry can now set
  `pool_size` (max concurrent reusable instances), `checkout_timeout_ms` (bounded wait under
  saturation before failing closed), and `max_requests_per_instance` (recycle bound) — the
  ADR 000012 knobs that previously existed only as host `LoadOptions` builders with no
  manifest path to reach them. Trusted-only: declaring any of them under
  `isolation = "untrusted"` (fresh-per-request, no pool) is rejected at validate, as are the
  zero-value typos. The JSON schema (`plecto schema`) picks the fields up automatically.
- **Pooling-allocator residency on `/metrics`**: three new admin gauges —
  `plecto_pool_component_instances`, `plecto_pool_memories`, and
  `plecto_pool_unused_memory_resident_bytes` — surface the trusted engine's wasmtime
  `PoolingAllocatorMetrics`, lowered through the new `plecto_control::PoolResidency` /
  `Control::pool_residency()` so the fast path names no wasmtime types.
- **Maglev demo**: the `load-balancing` example now also runs a `pool-sticky` upstream
  (`lb_algorithm = "maglev"` keyed on the `x-session` header, ADR 000035) behind a `/sticky`
  route — per-key stickiness, the round-robin fallback without the header, and the
  eject-remaps-only-that-key behavior are all observable by hand.
- **Hop-by-hop parity test**: the RFC 9110 §7.6.1 strip list is carried independently by the
  fast path (`plecto-server::headers`) and the guest-output mappers
  (`plecto-host::contract`); a new cross-crate test pins the two lists identical so they can
  no longer drift apart silently (CWE-444 adjacent).

### Changed

- **Library (`plecto-control`) — `FilterEntry` gained the three pool fields above.** The
  struct's fields are public, so external code constructing it with a struct literal must add
  the new fields (`None` keeps host defaults); deserializing from TOML/JSON is unaffected.
  Per the pre-1.0 policy above this rides the next **minor** bump.
- **Graceful shutdown now joins its background supervisors**: `serve_with_shutdown` kept
  handles for the h3 endpoint and the OTLP pump but spawned the admin, health-check, and DNS
  supervisors fire-and-forget, so an embedder could see serve return while those tasks still
  held `Control`. All three are now awaited (bounded, warn on expiry) in the drain sequence —
  the guarantee their doc comments had been promising.
- **Internal simplifications** (no behavior change, all suites green): the transaction core's
  upgrade switch / request body hook / response-chain tail are named phase functions instead
  of one 439-line block; response bodies are boxed `UnsyncBoxBody` (no consumer requires
  `Sync`), which drops the lock wrapper the compression encoder had been paying for it.

### Removed

- **`wit/v0.3.0/` pre-frozen snapshot** (repo-internal): v0.1/v0.2 were frozen when a
  successor replaced them, but v0.3.0 had been snapshotted in the same commit that made it
  current — referenced by nothing except its own CI drift check, and taxing every contract
  edit with a double maintenance step. The freeze-at-replacement pattern is restored; the
  shipped contract `plecto:filter@0.3.0`, its published OCI artifact, and the v0.1/v0.2
  frozen trees are all unchanged.

## [0.3.8] - 2026-07-16

### Changed

- **Host-state writes now group-commit**: `host-kv` / `host-counter` / `host-ratelimit`
  writes to the redb backend are combined by the calling threads themselves (flat combining:
  callers queue ops and an elected caller applies everything queued in one write
  transaction), instead of paying one `begin_write`→`commit` per op on redb's global
  single-writer lock. Contended writes drop ~60% per-op on an 8-thread benchmark; the
  uncontended path is unchanged (the winner runs its op inline, no thread handoff). Per-op
  atomicity, `set`/`delete` immediate durability, fail-closed behavior, and the periodic
  durable-flush bound (now counted per op, advanced only after a successful commit) are all
  preserved (ADR 000093, amends 000004).

### Added

- **Contended-write micro-benchmark** (`plecto-host/benches/kv_backend.rs`): redb vs
  in-memory backend across writer-thread counts, so the host-state write path's scaling is
  measured in CI instead of only at single-threaded load points.
- **CI: semver gate for published crates** — `cargo-semver-checks` compares
  `plecto-host` / `plecto-control` / `plecto-server` against their latest crates.io
  release on every PR, so an accidental breaking change cannot ride a patch bump. CI
  workflows were also hardened (least-privilege permissions, zizmor audit gate,
  action SHA re-pins).

## [0.3.7] - 2026-07-15

### Added

- **Per-source-IP concurrent connection cap** (`MAX_CONNECTIONS_PER_IP`, default 256): a
  fixed hash-slot admission table — the same CWE-770-bounded design as the existing
  `client-ip` native rate limiter, IPv6 coarsened to /64 — enforced on both the TCP and
  QUIC/HTTP-3 accept loops, so a single source can no longer exhaust the global
  `MAX_CONNECTIONS` pool alone (ADR 000092, amends 000027).

### Fixed

- **`RLIMIT_NOFILE` is now raised at startup**: the process's soft file-descriptor limit is
  raised to the hard limit before serving (a POSIX-permitted operation, no `CAP_SYS_RESOURCE`
  required), so the common distro default soft limit (often 1024) no longer causes the accept
  loop to silently stop admitting new connections on EMFILE long before `MAX_CONNECTIONS`
  (10,000) is reached. A warning is logged if the hard limit itself is still too low for that
  ceiling — raising it further needs an operator's own privileged action (systemd
  `LimitNOFILE=`, `docker --ulimit nofile=`) (ADR 000092, amends 000027).

## [0.3.6] - 2026-07-14

### Added

- **`plecto` crate on crates.io**: the `plecto` binary and its operator CLI (serve /
  `validate` / `conformance` / `new-filter` / `dev` / `schema`) now live in a dedicated
  bin crate, so `cargo install plecto` is the first-class source-install path. The
  signature-verified container image remains the primary distribution channel.

### Changed

- **`plecto-server` is now a pure library** — the `[[bin]] plecto` target and the CLI
  modules moved to the new `plecto` crate. Migration: if you previously ran
  `cargo install plecto-server` for the binary, install `plecto` instead; the
  `plecto-server` library API is unchanged. Examples still run as
  `cargo run -p plecto-server --example <name>`.

## [0.3.5] - 2026-07-13

### Added

- crates.io publish preparation (ADR 000090, reconsiders ADR 000047's earlier decline):
  `plecto-host` / `plecto-control` / `plecto-server` now carry full crates.io package metadata
  (description, license, repository, homepage, readme, documentation, keywords, categories).
  The `plecto:filter` WIT contract and the `plecto new-filter` guest template are vendored into
  `crates/host/` and `crates/server/` respectively so `cargo package` can build each crate from
  its own directory alone; `scripts/check_wit_vendoring.py` (wired into CI) guards the vendored
  copies against drifting from their canonical sources.

### Changed

- Fixed the workspace `repository`/`homepage` URLs, which still pointed at the pre-rename
  `Kaikei-e/Plecto` (redirects to the current `Kaikei-e/PlectoProxy`).
- Internal path dependencies (`plecto-host`, `plecto-control`) now declare an explicit `version`
  alongside `path` — required for `cargo package` / `cargo publish` to accept them.

`publish` stays `false` for all three crates in this release; the first actual `cargo publish`
is a separate, not-yet-taken step.

## [0.3.4] - 2026-07-13

### Fixed

- **Server (fast path):** an h2 client's request carries no literal `Host` header (RFC 9113:
  the authority lives in the `:authority` pseudo-header), and the upstream leg is always
  HTTP/1.1 (ADR 000042); the forwarded header set had no `Host` in that case, so hyper's h1
  upstream client synthesized one from the destination URI — the upstream saw its own
  resolved address instead of the client's original authority. The proxy now fills `Host`
  from the client's derived authority whenever the forwarded headers carry none, leaving an
  HTTP/1.1 client's literal `Host` (or a filter's explicit override) untouched. Found via
  external testing of the multi-replica reference (`plecto/examples/multi-replica/`), whose
  TLS scenarios negotiate h2 via ALPN.

## [0.3.3] - 2026-07-13

### Added

- Multi-replica compose reference (ADR 000082 / 000088): a two-replica, L4-LB-fronted topology
  under `plecto/examples/multi-replica/` proves PROXY protocol v2 propagation, graceful replica
  drain, cross-replica session resumption over the shared STEK, and downstream mTLS end to end
  against the released signed image — switchable between TLS scenarios A/B via compose override
  files.
- Signed-image operator quick start (ADR 000084 / 000087): `docs/quickstart/` (English canonical,
  Japanese mirror) walks tag-to-digest resolution, cosign signature verification, and a first
  proxied response with Docker as the only prerequisite; the README gains a condensed Quick
  start section pointing at it.
- Weekly fuzz smoke workflow and a verification map (ADR 000086 / 000089): a scheduled CI
  workflow runs every libFuzzer target from its committed corpus off the PR/merge path, and
  `docs/verification.md` maps each verification claim this project makes to the CI workflow
  that backs it.
- Reference filters as signed OCI artifacts (ADR 000080). Every release now publishes the
  reference filter components — `filters/jwt`, `filters/cors`, `filters/apikey`,
  `filters/extauthz` — as individual CNCF Wasm OCI Artifacts under
  `ghcr.io/kaikei-e/plecto/filters/<name>:<filter-version>`, each cosign-signed (keyless, by
  digest) with an SPDX SBOM attestation of the shipped component bytes. Filters version
  independently of the runtime (immutable tags — content mismatch fails closed); digests and
  the required runtime capability profile land in the release notes, and
  `docs/reference-filters.md` carries the filter × profile compatibility matrix plus the
  verify-then-load recipe. CI builds the shelf with the same script release uses. Test-fixture
  builds no longer count as shipping; the Redis rate-limit reference stays off the shelf until
  its secure path lands (ADR 000081).
- Named runtime capability profiles in the release artifacts (ADR 000079). Every release now
  ships **two** profiles of the binary and the container image: **minimal** (unsuffixed — the
  former single artifact, default features, smallest attack surface) and **capabilities**
  (`-capabilities` suffix on the tarball name and the image tag) with `outbound-http`,
  `outbound-tcp` and `fat-guest` compiled in — what the capability-backed reference filters
  (JWKS-refreshing JWT auth, ext-authz, Redis-backed global rate limit) and TinyGo/Go guests
  need, prebuilt. Compile-time inclusion is not a runtime grant: the manifest's per-filter
  deny-by-default allowlist + SSRF floor (ADR 000036 / 000060) apply unchanged. Both profiles
  carry the full supply-chain discipline (cargo-auditable, SBOM, cosign, draft release);
  per-profile image digests land in the release notes. `plecto --version` now names the
  compiled profile. Source builds pick a profile with `cargo build -p plecto-server --features
  capabilities` or `docker build --build-arg FEATURES=capabilities .`.
- Mutual TLS in both directions (ADR 000078). Downstream: `[listen.client_auth] ca_path`
  makes a verified client certificate **required** on every TLS handshake the listener
  terminates (HTTP/1.1, h2 and h3/QUIC alike — one verifier for both wire faces; required
  mode only). Upstream: `[upstream.tls] client_cert_path` / `client_key_path` present a
  client identity on every TLS leg to that upstream, health probes included (both-or-neither,
  fail-closed). `[resumption]` shared STEK cannot be combined with `[listen.client_auth]`
  (ADR 000062 (b): resumption accepts a ticket without re-running client-certificate
  verification, and a shared key would let that ticket open on every replica);
  per-node resumption stays on, and its tickets carry the verified identity. The new private
  keys must be owner-only on unix (group/other-readable fails the build closed). Revocation
  (CRL/OCSP) and propagation of the verified identity to filters are declared deferred.

### Fixed

- **Control (config-plane):** `[listen.client_auth]` edits did not participate in the manifest
  content hash, so changing only the trust root and reloading via `SIGHUP` could report
  `ReloadOutcome::Unchanged` and silently keep serving the old CA; the CA bytes now ride the
  hash, are read once per build, and are shared with the verifier so the version always
  describes the roots actually enforced. mTLS listeners get their own per-CA-content session
  ticketer (isolated from the anonymous ticketer, re-keyed on CA rotation); the reload gate
  falls through to a full build rather than failing the `SIGHUP` when the version can't be
  computed (e.g. a momentarily unreadable CA file). Also fixed: a maglev table build could loop
  forever on an empty endpoint set or all-zero weights; `strip_prefix` route matching now
  requires a path-segment boundary (`/api` could previously rewrite `/apix/y` into `/x/y`);
  STEK, upstream client-key, and TLS private key material is zeroized on drop.
- **Server (fast path):** a connection that never completed its TLS handshake could hold a
  `MAX_CONNECTIONS` permit indefinitely (a pre-TLS slowloris), now bounded by the header-read
  timeout; h2 gains keep-alive pings so a vanished peer can no longer pin a permit forever; an
  upstream TLS client-config cache had an ABA bug that could serve a stale upstream's TLS
  config after a reload reused its address; request and response `Content-Length` framing is
  now derived by the host from the actual body instead of trusted from filter-declared output
  (CWE-444). QUIC/h3: a TLS reload now applies to new connections, trailers and a body shorter
  than its declared `Content-Length` are surfaced correctly (RFC 9114 §4.1.2) instead of a
  falsely-successful `finish()`, and hop-by-hop guest headers (RFC 9110 §7.6.1) are dropped at
  the filter boundary instead of failing the whole decision.
- **Host (extension plane):** pool breaker/cooldown timing moved from wall-clock to monotonic
  time (a clock adjustment could reopen or permanently disable the breaker), and an instantiate
  failure on the trusted build path now trips the breaker for builds only — idle instance reuse
  stays available, so a transient allocator trip can't take servable traffic down. Instance
  checkout now waits against an absolute deadline instead of restarting on every spurious
  wakeup; a discarded pooled instance's unterminated stdio partial line is no longer silently
  dropped (fat-guest logging); guest status codes are range-validated at the same gate as
  headers instead of being clamped to 502 downstream; Component resource-table growth is now
  bounded the same way the sync host already bounds it.

## [0.3.0] - 2026-07-11

### Added

- Native response compression (ADR 000074 / 000075): an opt-in `[route.compression]` block
  negotiates `gzip` / `br` / `zstd` against the client's `Accept-Encoding` (RFC 9110 §12.5.3
  qvalues; tie-break by the configured server-preference order, default zstd → br → gzip) and
  compresses eligible responses **after** the response filter chain — filters always see the
  identity representation, on every transport (HTTP/1.1, h2, h3). Safety defaults converge with
  industry practice: content-type allowlist (textual web types + `application/wasm`;
  `text/event-stream` excluded), 1 KiB min-length floor, skips for already-encoded /
  `Cache-Control: no-transform` / 204 / 206 / 304 / HEAD, `Vary: Accept-Encoding` on eligible
  responses, strong-ETag weakening, and per-frame flush so streamed bodies keep streaming.
  zstd frames are pinned to an ≤ 8 MiB window (RFC 9659) and the encoder is compress-only.
  No `[route.compression]` block = never transform (deny-by-default; also the per-route BREACH
  opt-out).
- `plecto:filter@0.3.0` (ADR 000073): `on-response` now receives the **as-forwarded request
  snapshot** (the request as it left the request-side chain — an auth filter's stamp and the
  untouched `Origin` both ride it) as its first parameter, and `response-decision` gains a
  **`replace(http-response)`** arm that supplants the upstream response with a synthesised one
  (terminal — the remaining chain is skipped; the upstream body is dropped unread, keeping the
  zero-copy invariant of ADR 000038). `replace` output passes the same fail-closed header
  validation as a request-side `short-circuit`. The fast path's old in-band "non-empty body
  means synthetic" signal is replaced by the typed `ResponseOutcome`. `0.2.0` is frozen at
  `wit/v0.2.0/` and stays loadable through a thin adapter (the request-context parameter is
  dropped) with a one-time deprecation warning, same rail as `0.1.0` (ADR 000071); a fixture
  guest pinned to the frozen 0.2 contract keeps that rail covered in CI. In-tree examples —
  Rust, MoonBit, JS, C — move to 0.3.0 (the TinyGo Tier-B fixture deliberately stays on 0.1.0
  as the V01 adapter's living coverage), and `plecto new-filter` scaffolds 0.3.0.
- `filter-cors` (ADR 000068 / F2 shelf): a CORS reference filter — the ADR 000073 motivating
  case. Preflight `OPTIONS` short-circuits at the gateway; actual responses gain the
  **dynamic origin echo** (`Access-Control-Allow-Origin` reflecting the request's `Origin`,
  read from the as-forwarded snapshot), with operator-owned policy via `[filter.config]`
  (`allowed-origins` / `allow-methods` / `allow-headers` / `allow-credentials` / `max-age`).

### Changed

- Docs sync to current code (HRT): README / README.ja, design-principles, operations, hardening,
  performance notes, writing-a-filter, ROADMAP, and the filter-template README now describe
  `plecto:filter@0.2.0`, six host capabilities including `host-config`, release `v0.2.6`, and 74
  accepted ADRs. Positioning prose names extension-model types rather than other products.
  `plecto new-filter` self-vendors the WIT contract at build time (ADR 000072) rather than
  fetching it via `wkg`. In-tree `filter-template/wit` refreshed to `@0.2.0`.
- Benchmark methodology aligned to industry practice (RFC 9411 KPI shapes, wrk2 schedule-latency,
  k6 open-model docs): authoritative open-loop is now `plecto-loadgen openloop` (CO-safe);
  `ceiling.csv` adds RR/CRR KPI labels; new `industry` phase and `bench/methodology.md`. Load runs
  stay loopback-only; `REQUIRE_OFFLINE=1` refuses a default IPv4 route. Legacy k6 open-loop via
  `OPENLOOP_GEN=k6`.
- Performance snapshot refreshed (2026-07-11 full `run-perf.sh all`): `performance/README.md`
  numbers and `performance/img/*.webp` charts regenerated; open-loop publishes the auto
  70 %-of-peak schedule-latency figure (0 dropped) instead of the old k6-pinned 60k/s path. A
  second full refresh (plus a fresh `cargo bench` criterion pass) the same day, ahead of the
  v0.3.0 release, confirms every fixed-rate/tail regression invariant this report tracks (the
  pooled WASM dispatch floor, the apikey filter's own cost, rate-limit enforcement, round-robin
  exactness) reproduces number-for-number after landing response compression (ADR 000074 / ADR
  000075) — expected, since compression is opt-in and off by default on every measured route.

### Fixed

- `plecto new-filter --lang rust` (ADR 000072): no longer fetches the `plecto:filter` WIT
  contract over the network via `wkg` — a scaffolded filter was generating against the deprecated
  `plecto:filter@0.1.0` contract even after 0.2.0 became current (ADR 000071), because the
  contract version lived as a string the CLI's own subprocess call had to be hand-bumped in
  lockstep with the host. The contract is now self-vendored: `include_str!`-embedded from the
  same `plecto/wit/world.wit` the host's own bindgen reads, and written into the scaffold at
  scaffold time. A released `plecto` binary can now only ever generate the contract version its
  own host runs, offline, with no dependency on registry reachability or publish ordering. The
  `wkg`/OCI distribution channel (ADR 000064) is unchanged for filter authors who don't use this
  CLI.

## [0.2.6] - 2026-07-10

### Added

- `plecto:filter@0.2.0` (ADR 000071): the WIT contract's `header.value` moves from `string` to
  `list<u8>`, so non-UTF-8 header bytes survive the filter boundary end-to-end instead of being
  lossily re-encoded. `plecto:filter@0.1.0` is frozen at `wit/v0.1.0/` and stays loadable — the
  host dual-binds both versions, detecting which one a component targets from its decoded WIT
  imports (not a byte scan, so it can't be fooled by a string a guest merely embeds) and lossily
  projecting headers into a 0.1 guest only for the duration of its call (`continue` never
  rewrites headers, so a value the guest left untouched still flows on as native bytes). Loading
  a 0.1 component now logs a one-time deprecation warning.
- ADR append-only graph checker (`scripts/check_adr_graph.py`, CI-enforced): validates
  `amends`/`supersedes` edges, `status`, and `[[NNNNNN]]` wikilinks across the ADR corpus.

### Changed

- Fast path header handling (`crates/server/src/headers.rs`): ingress/egress now carry header
  values as raw bytes (`HeaderValue::from_bytes`) instead of a lossy UTF-8 projection, and the
  `copy_headers_preserving` byte-recovery heuristic is removed as no longer needed — the contract
  itself now carries the wire bytes.
- A guest-returned header that violates the contract's byte-level rules (CRLF, a control byte, a
  non-token name, oversize) now fails closed as its own `invalid-output` fault (502), kept apart
  from `trap` so a misbehaving-but-alive filter is distinguishable from a crashing one in
  telemetry.
- The example filter fleet — the in-tree Rust filters and the C / MoonBit / JS polyglot
  conformance fixtures alike — moves to `plecto:filter@0.2.0`'s byte-valued headers.
- `design-principles.md`/`.ja.md`, `CLAUDE.md`, and `ROADMAP.md` synced to the current ADR count,
  the sixth basic capability (`host-config`, ADR 000066), and the byte-valued header contract.

## [0.2.5] - 2026-07-10

### Added

- JWT verification reference filter (ADR 000070): `filter-jwt` ships as Program F2's first
  reference — a Resource-Server-style Bearer JWT gate with ES256 and RS256 only (RFC 8725
  aligned), hybrid key supply (static PEM/JWK XOR `jwks_url` fetched once at `init` over outbound
  HTTP), RFC 6750 short-circuit 401 semantics, and on success `modified` with `x-authenticated-user`
  and `x-jwt-issuer` identity stamps. `isolation = "trusted"` is mandatory on both paths. Host
  integration tests cover the static key path, load-time failures, alg rejection, and JWKS init
  failure when outbound is unusable. Control now permits an empty `[filter.outbound_http] allow`
  as deny-all so wasm32-wasip2 guests can link `wasi:http` without granting any destination.

### Fixed

- Filter Dev Kit / `host-config` audit follow-up (ADR 000065 / 000066): PLECTO-E diagnostic
  codes now render on startup load failures and in SIGHUP reload logs; the PLECTO-E table lands
  in `docs/writing-a-filter.md`; dev signing keys are created atomically at mode 0600 with a
  `Zeroizing` reload buffer; `DevSigner` errors are typed with `thiserror`; `.plecto/` gitignore
  is re-asserted on every dev-key use; ADR 000065's implementation record is corrected
  (conformance-before-sign, signer types, inotify claim retracted).
- host (test deps): host JWT test token minting switches `jsonwebtoken` to the `aws_lc_rs`
  backend, dropping the RUSTSEC-2023-0071 `rsa` crate that `rust_crypto` pulled in and that
  `cargo-deny` correctly blocked.

## [0.2.4] - 2026-07-09

### Added

- WIT contract distribution via `wkg` / OCI Artifact (ADR 000064): `plecto:filter` (and the
  experimental, off-by-default `plecto:filter-streaming`) now publish to `ghcr.io` on every tagged
  release, alongside the existing signed binaries/images — `wkg get plecto:filter@<version>` is
  now the canonical way for a filter author to fetch the contract without cloning this repository.
  The release workflow records the published digest in each tag's release notes. Also formally
  establishes the contract compatibility policy (`docs/writing-a-filter.md` §8): additive changes
  are minor, breaking changes are major, and the host keeps loading every contract major version
  for at least two release series after a newer major ships.
- Filter Dev Kit, Rust slice (ADR 000065): `plecto new-filter --lang rust <name>` scaffolds a
  filter project (fetching the `plecto:filter` WIT via `wkg`, ADR 000064) with a generated
  project-local dev signing key, and `plecto dev <filter-dir>` watches `src/`, rebuilds
  (`wasm32-unknown-unknown` + `wit-component`), runs `plecto conformance` against the build
  (world validity, self-signed load-gate, no-trap, deadline compliance), and only on a pass signs
  it with the dev key and reloads the running gateway via the same SIGHUP path `plecto serve`
  uses — a non-conformant build is discarded without touching the manifest, so the running
  gateway never regresses. `plecto conformance <component.wasm> [--json]` also runs standalone
  against any component. New PLECTO-E0001–E0004 diagnostic codes (signature failure / quota
  exceeded / path-normalization rejection / dev-key-in-trust warning) surface as a stable
  code + cause + suggestion + docs four-tuple. `new-filter` scaffolds for Go/MoonBit/C/JS are
  explicitly deferred (a clear error, not a silent skip) — ADR 000065 records the full scope cut.

## [0.2.3] - 2026-07-09

### Added

- Fat-guest minimal WASI grant (ADR 000063, feature-gated `fat-guest`, off by default): a fixed,
  minimal WASI slice (`wasi:io` / `wasi:clocks` / `wasi:random` / `wasi:cli`, plus an empty
  `wasi:filesystem` — never filesystem access, never sockets) opt-in per filter via manifest
  `wasi = "minimal"`, for guest language runtimes that assume some baseline WASI is present.
  Unlocks Go/TinyGo as the first **Tier B** polyglot filter language (`filter-hello-go`),
  alongside the existing zero-WASI **Tier A** trio (Rust / MoonBit / JS / C, ADR 000055). A fat
  guest's stdout/stderr is bridged into its `host-log` (stdout → debug, stderr → warn; 4 KiB/line,
  64 KiB/request combined, truncate-and-warn-once past the budget) — including an unterminated
  final line — so a trap's own diagnostic output (a TinyGo panic message, say) still reaches the
  request's span instead of being lost with the discarded instance. Deny-by-default holds either
  way: a fat guest fails to instantiate unless BOTH the host's `fat-guest` build and the filter's
  `wasi = "minimal"` declaration are present, and the grant alone does not satisfy a
  `wasi:sockets` / `wasi:http` import — those stay separate, allowlisted capabilities
  (`outbound_http` / `outbound_tcp`, ADR 000036 / 000060).

## [0.2.2] - 2026-07-08

### Added

- Opt-in shared TLS session-ticket keys (ADR 000062, manifest `[resumption] stek_file`): replicas
  behind a round-robin load balancer recover TLS 1.3 resumption hit rate by deriving session
  ticket keys deterministically from (key-file contents, cert set) via HKDF, so every replica
  agrees without coordination, while a shared file cannot cross deployments serving different
  certs (the class of issue behind CVE-2025-23419 / CVE-2025-23048). Ticket construction is
  AES-256-CBC + HMAC-SHA-256 (encrypt-then-MAC), matching rustls' own move away from GCM for
  session tickets. Default per-node behavior (ADR 000052) is unchanged when `[resumption]` is
  absent.

## [0.2.1] - 2026-07-08

### Changed

- wit-bindgen bumped to 0.59.0 (from 0.58.0) across every example/bench filter guest and the
  CI toolchain pin (sha256-verified) — the C polyglot example (ADR 000055) now builds against
  this version too. Verified byte-identical Rust codegen for a `stream<u8>`-returning export
  between 0.58.0 and 0.59.0: the ergonomics gap ADR 000025 deferred true `stream<u8>` streaming
  on (a low-level `RawStreamReader` / private `StreamVtable` return type) and the
  wit-bindgen#1554 placeholder gating `wasi:http` convergence (ADR 000020 / 000025) both remain
  open — this release carries no contract or behavior change.

## [0.2.0] - 2026-07-08

### Added

- Two-tier rate limiting (ADR 000061): the native per-route / per-client-IP token bucket is now
  documented as the **local floor** (an immediate, external-call-free flood shed per replica),
  completed by `filter-ratelimit-redis` — a reference filter that holds the actual fleet-wide cap
  over a general fixed-window counter (`INCRBY` plus an unconditional `EXPIRE ... NX`, Redis ≥ 7.0
  / Valkey, no Lua dependency) consulted over the outbound-TCP capability. Running both together
  is now the recommended shape for multi-replica deployments (see the hardening guide).
- `host-config` capability (ADR 000066): a filter's own business settings (backend address,
  window, limit, `on_backend_error`, ...) can now come from the manifest's `[filter.config]`
  instead of being hardcoded in the guest. A missing or invalid required value fails the filter's
  *load* (with `isolation = "trusted"`) rather than every request.
- Outbound TCP capability for filters (ADR 000060, feature-gated `outbound-tcp`): filters can open
  outbound TCP connections (Redis, Valkey, memcached, ...) over `wasi:sockets`, behind the same
  deny-by-default allowlist, SSRF guard, and IP-pin shape as outbound HTTP. `filter-tcp-gate` is
  the minimal example.
- HTTP/3 GOAWAY graceful drain, a `/readyz` drain contract, and tunnel observability (ADR 000059):
  a drain now sends GOAWAY on every h3 connection and lets in-flight requests finish within the
  same drain window TCP already uses, instead of closing connections immediately; `/readyz` flips
  to not-ready ahead of the drain so a front load balancer stops sending new traffic first; a
  live gauge and byte counters make long-lived WebSocket tunnels visible.

### Changed

- **Breaking (manifest)**: `[filter.outbound]` is renamed to `[filter.outbound_http]`, making room
  for the new `[filter.outbound_tcp]` section — update any manifest that declares outbound HTTP
  for a filter.
- The hardening guide now recommends running the local floor and the `filter-ratelimit-redis`
  global filter together as the default multi-replica rate-limiting shape, and corrects an
  earlier reference to the (then-unshipped) reference filter using `outbound-http` — it uses
  `outbound-tcp`.

## [0.1.4] - 2026-07-06

### Added

- PROXY protocol v2 reception (ADR 000057), opt-in per listener via `[listen.proxy_protocol]`
  with a required trusted-CIDR list: a v2 header arriving from a trusted load balancer restores
  the real client IP end to end (including before a TLS handshake), feeding the edge client-IP
  model, rate limiting and access logs. A missing, malformed or untrusted header cuts the
  connection fail-closed; traffic from peers outside the trusted CIDRs passes through unchanged.
- Polyglot filter examples proving the any-language claim: MoonBit, JavaScript (ComponentizeJS)
  and C (wasi-sdk) guests, each built to a zero-WASI header-only component and verified by the
  same conformance assertions as the Rust fixture (the `polyglot-conformance` test suite).
- Fuzzing scaffold: cargo-fuzz, with a first target on the PROXY protocol v2 parser.

### Changed

- Buffered request bodies now count as replayable for upstream retries (ADR 000058). On a
  `filter-body` route the body is already fully buffered, so a retry re-sends it instead of
  giving up: a connect failure (the upstream never received the request) retries for any
  method, a per-try timeout or gateway-class 5xx (502–504) retries idempotent methods only —
  the retry decision table itself is unchanged. Re-sends share one reference-counted buffer
  (no memory copy), stay inside the existing bounded-retry budget (max retries, jittered
  backoff, overall deadline), and the streaming (non-buffered) path behaves exactly as before.

## [0.1.3] - 2026-07-06

### Fixed

- Filter state quotas: `KvQuota`'s read-decide-write accounting is striped across 64
  hash-picked per-key locks (stripe seed per instance, so a tenant cannot precompute keys that
  pile onto another tenant's stripe) — one stalled `charge_and_apply` (e.g. a slow persistent
  write) no longer blocks unrelated keys. The namespace/global tallies moved to their own lock
  whose critical section is pure arithmetic: no backend I/O ever runs under a shared lock.
  Same-key atomicity (the accounting-race fix from 0.1.2) is preserved.

## [0.1.2] - 2026-07-06

### Added

- Stateless TLS 1.3 session resumption (ADR 000052): RFC 5077-style self-encrypted session
  tickets from one process-lifetime ticketer (6 h key rotation / 12 h acceptance window),
  shared by the TCP and QUIC server configs and across manifest reloads — a reload never
  invalidates outstanding tickets, per-session server memory is zero, and 0-RTT stays
  rejected.
- `plecto-loadgen tls`: full-handshake vs resumed-handshake benchmark rungs for the TLS
  termination path.

### Fixed

- server: a request-body buffer-permit acquisition error now fails closed (503) instead of
  silently proceeding without a permit (a latent bypass of the buffered-body concurrency cap);
  the admin (metrics/health) listener gained the same connection cap and header-read hardening
  the data-plane listener already had.
- control: closed a TOCTOU race in outlier detection where two instances crossing their
  failure threshold in the same instant could both eject and exceed `max_ejection_percent`;
  cut a per-request heap allocation and repeated per-request filter-list resolution on the
  routing hot path.
- host: per-filter quota accounting (`host-kv` / `host-counter` / `host-ratelimit`) is atomic
  under concurrency, closing a race where concurrent same-key calls could double-charge or
  double-release budget and drift the quota cap; the untrusted filter lifecycle gained a
  per-filter circuit breaker so a deterministically failing init stops re-paying its full init
  budget on every request; the in-memory trace sink's retained spans are bounded (FIFO
  eviction).

## [0.1.1] - 2026-07-04

### Added

- `[upstream.tls] sni` (ADR 000050): pins the TLS verification name for a forwarded upstream leg
  independently of the connected address — closes the gap where an IP-literal or DNS-expanded
  (`resolve_interval_ms`, ADR 000044) upstream address sends no SNI and is verified against the
  bare IP, which fails unless the certificate carries an IP SAN. `plecto validate` warns (never
  rejects) when `sni` is absent on an upstream that may resolve to a bare IP.

### Changed

- TLS crypto provider consolidated on `aws-lc-rs` (ADR 000051), replacing `ring`, across
  downstream TLS termination, upstream re-encryption, and QUIC/HTTP-3. `sigstore` (cosign
  signature verification, ADR 000006 / 000047) already links aws-lc-rs unconditionally, so this
  removes a second crypto backend rather than adding a new dependency, and gets X25519MLKEM768
  preferred by default (rustls `prefer-post-quantum`) on both the TCP and QUIC paths.

## [0.1.0] - 2026-07-03

The first tagged release. Everything below ships in `v0.1.0`; the highlights of the
pre-release history are summarised first, the final pre-tag additions follow.

### Highlights (initial release)

- **Fast path**: HTTP/1.1, HTTP/2 (TLS+ALPN), HTTP/3 (QUIC, same port, Alt-Svc advertised);
  rustls TLS termination with SNI selection and certificate hot reload.
- **Routing**: host / path-prefix / method / header / query matching (most-specific wins),
  weighted traffic splits (canary), prefix strip, fail-closed ingress path normalization.
- **Resilience**: round-robin / weighted least-request (P2C) / weighted Maglev load balancing,
  active + passive health checks (pessimistic start), outlier detection, per-upstream circuit
  breaker, two-tier timeouts (per-try + overall), jittered bounded retries, native per-route
  rate limiting.
- **Extension plane**: `plecto:filter` WASM Component Model filters (any language), pooled
  instances, deny-by-default capabilities (log / clock / KV / counter / rate-limit /
  outbound-HTTP with SSRF guard), per-filter quotas and deadlines, cosign + SBOM
  verify-then-load, fail-closed trap handling.
- **Operations**: declarative TOML manifest (strict parse), SIGHUP hot reload + graceful
  shutdown, Prometheus metrics + health/readiness admin endpoint, structured JSON logs,
  opt-in access log, OTLP trace export, redb persistent filter state.

### Added

- HTTP/1.1 Upgrade / WebSocket tunnelling (`[route.upgrade]`, ADR 000048): a per-route token
  allowlist (the h2c-smuggling mitigation shape; `h2c` is rejected at validation) re-issues the
  handshake upstream and splices a bidirectional tunnel on a verified 101, with an
  activity-reset idle timeout (default 5 min, `0` disables) and drain-aware shutdown.
- `plecto schema`: the manifest's JSON Schema (draft-07) on stdout, derived from the parsing
  structs themselves — editor completion (taplo / Even Better TOML) and CI validation from one
  generated artifact (ADR 000049).
- Upstream TLS re-encryption (`[upstream.tls]`, ADR 000042): per-upstream rustls client with
  ALPN-negotiated HTTP/2 / HTTP/1.1, optional custom CA (`ca_path`), `TE: trailers` pass-through
  and response-trailer forwarding — gRPC now works end-to-end through the proxy. Health probes
  follow the upstream scheme; certificate verification has no off switch (fail-closed).
- `plecto validate <manifest>` (config-test shape): static manifest validation for CI and
  pre-reload checks — strict parse plus every fail-closed startup check that needs no artifact —
  and `plecto --version`.
- `[listen]` manifest section: the data-plane bind address (`addr`) and the Alt-Svc h3
  advertisement port (`advertised_port`) are declared in the manifest, fixing container
  deployments (`0.0.0.0` binds; internal-vs-published port mismatch).
- Periodic DNS re-resolution (`resolve_interval_ms` on `[[upstream]]`): each A/AAAA record a
  hostname resolves to becomes a load-balancing endpoint with its own health, refreshed on an
  interval — Compose service names and k8s headless Services now track container re-creation.
- Release engineering: reference `Dockerfile` (distroless runtime), tag-triggered release
  workflow producing signed binaries (cosign keyless + SBOM) and a signed multi-arch GHCR image.
