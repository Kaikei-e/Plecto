# Verification map

[日本語](verification.ja.md)

What Plecto verifies, and where. This page is a **map to the machinery, not a ledger**:
the record of every item below is the corresponding workflow being green on the default
branch (or on the tag, for release jobs) — no separate scoreboard is maintained, so this
page cannot silently drift from what actually runs
([ADR 000086](ADR/000086.md) / [ADR 000089](ADR/000089.md)).

CI is split **PR-light / merge-heavy** deliberately: pull requests get the fast,
high-signal jobs; expensive builds run on `main` (and are what the release gate
requires). Scheduled jobs cover what neither needs to block on.

| What is verified | Job (workflow) | When |
| --- | --- | --- |
| Formatting (`cargo fmt --check`) | `fmt` ([ci.yml](../.github/workflows/ci.yml)) | every PR + main |
| Lints, all features, warnings-as-errors | `clippy` (ci.yml) | every PR + main |
| Test suite, minimal profile (default features) | `test` (ci.yml) | every PR + main |
| Test suite, capability superset + **polyglot conformance** (MoonBit / JS / C zero-WASI guests, Go/TinyGo fat guests — same assertions for every language) | `test-features` (ci.yml) | every PR + main |
| Reference filters encode + import floor | `shelf` (ci.yml) | every PR + main |
| Guest crate lints | `guest-lint` (ci.yml) | every PR + main |
| Supply-chain policy: licenses, advisories, and sources for the primary workspace; RustSec advisories for every tracked independent `Cargo.lock` | `cargo-deny` (ci.yml) | every PR + main |
| Public-API semver of the crates.io library crates, diffed against the newest published version | `semver-checks` (ci.yml) | every PR + main |
| Workflow security lint (`zizmor`) over `.github/workflows/` | `workflow-lint` (ci.yml) | every PR + main |
| ADR graph, one gate (`docdag validate`): frontmatter YAML validity, typed-edge invariants, `amended_by` reciprocity, wikilink resolution in body and frontmatter, and — on a PR — append-only history against the base branch **and** WIT/template vendoring drift (`scripts/check_wit_vendoring.py`) | `docs` / `fmt` (ci.yml) | every PR + main |
| Release-profile builds of both capability profiles | `release-parity` (ci.yml) | main only (merge-heavy) |
| **Fuzzing** — every libfuzzer target (`plecto/fuzz/`), bounded run from the committed corpus | `fuzz` ([fuzz.yml](../.github/workflows/fuzz.yml)) | weekly + on demand |
| Release gate: a tag only releases if `main` CI was green for that commit | `gate` ([release.yml](../.github/workflows/release.yml)) | every tag |
| Signed artifacts: cargo-auditable binaries, SPDX SBOM, cosign keyless signatures **by digest**, provenance/SBOM attestations, the WIT contract as an OCI artifact, signed reference-filter OCI artifacts | `binaries` / `container-*` / `wit-publish` / `filter-publish` (release.yml) | every tag |
| Unsolicited-PR policy (invitation-only contributions) | [pr-policy.yml](../.github/workflows/pr-policy.yml) | every PR when opened |

The independent-lock gate discovers tracked lockfiles rather than keeping a hand-maintained list,
so a newly committed guest or fixture workspace is covered automatically. No independent lockfile
currently carries any advisory exceptions (`filter-jwt` cleared `RUSTSEC-2023-0071` and
`RUSTSEC-2026-0387` upon moving to `rsa 0.10` / `p256 0.14` / `crypto-bigint 0.7.11`).

Honest bounds, stated rather than implied:

- **Fuzzing is a weekly, time-bounded smoke** — minutes per target from the committed
  corpus, not a continuous fuzzing farm. Its first target is the PROXY protocol v2
  parser, the untrusted-input surface introduced by [ADR 000057](ADR/000057.md).
- **Benchmarks** ([bench.yml](../.github/workflows/bench.yml)) measure, they do not
  gate; published numbers live in [performance/](../performance/README.md).
- What each verification *means* — and what it deliberately does not claim — is
  recorded in the ADRs linked throughout; the contract compatibility promise is
  [ADR 000085](ADR/000085.md) and the longevity discipline is
  [ADR 000086](ADR/000086.md).
