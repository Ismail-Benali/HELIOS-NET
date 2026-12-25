# Licensing and Supply-Chain Release Gates

**Status:** Maintainer checklist; not legal advice or a legal clearance.  
**Reviewed baseline:** `master` at `0f40df7659f9c655642c6db2b21502da644b9395` (2026-12-25).  
**Release status:** Pre-release; do not infer that a passing dependency scan is a complete license audit.

## 1. Repository license facts

- Root `LICENSE` contains the GNU Affero General Public License, version 3 (AGPL-3.0).
- `pyproject.toml` points package metadata to `LICENSE` and declares the AGPL v3 classifier.
- Package metadata lists Python >=3.12, version `2.0.0b1`, and beta development status.
- The package has no mandatory Python runtime dependencies in `project.dependencies`.
- The optional `distributed` extra declares `redis>=5.0,<7.0`.
- `requirements-dev.txt` contains development/test tools; it is not a runtime dependency manifest.
- `rust-core/Cargo.toml` and `transport/goscan/go.mod` currently declare no third-party module dependencies in their manifests.

**Important:** this is a manifest-level snapshot, not proof that every transitive, downloaded, vendored, generated, bundled, or dynamically loaded component has been inventoried.

## 2. AGPL-3.0 release implications to review

Before distributing binaries, offering a hosted service, or accepting external contributions, obtain qualified legal review of the actual distribution and deployment model. In particular, verify:
- Whether the root license is intended to cover every repository component, native core, generated artifact, bundled executable, documentation asset, and future subproject.
- Whether third-party components have compatible licenses and whether their notices/source-offer obligations are met.
- How source code for the exact corresponding deployed version will be made available when AGPL network-interaction obligations apply.
- How modified versions, build scripts, installation instructions, copyright notices, and license texts are delivered.
- Whether any separately licensed assets, trademarks, datasets, signatures, fixtures, or test corpora require additional notices or permissions.
- Whether contributor agreements or a documented inbound=outbound policy are needed for external contributions.

Do not describe the project as dual-licensed or offer commercial exceptions unless a separate, documented rights and licensing process has been approved.

## 3. Current supply-chain evidence and gaps

The current Security workflow runs CodeQL, Trivy filesystem scanning, and Dependency Review on pull requests. Its dependency-review allow-list currently includes MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Python-2.0, and Unlicense.

This is useful automated screening, but it is not a complete legal review:
- Dependency Review evaluates dependency changes represented to GitHub; it does not establish rights for arbitrary assets or all manually bundled material.
- Trivy and CodeQL do not determine license compatibility.
- The workflow does not currently establish a versioned, retained SBOM/release manifest for every shipped artifact.
- A license allow-list is a policy filter, not proof that a dependency is correctly classified or that all notices are included.

## 4. Required release gates

| Gate | Evidence required | Status |
|---|---|---|
| L1 — License scope | Written maintainer decision covering all repository components and artifacts | Open |
| L2 — Third-party inventory | Complete direct/transitive inventory for Python, Go, Rust, native binaries, build tools and bundled assets | Open |
| L3 — License/notice review | Per-component license, copyright, attribution and obligation review | Open |
| L4 — SBOM | Machine-readable SPDX or CycloneDX SBOM tied to each release artifact and immutable source commit | Open |
| L5 — Reproducible provenance | Build inputs, toolchain versions, artifact hashes and provenance retained per release | Open |
| L6 — Source correspondence | Documented process to publish exact corresponding source and modifications where required | Open |
| L7 — Release packaging | License texts, third-party notices and required attributions included and tested in source/binary packages | Open |
| L8 — Legal sign-off | Qualified review of AGPL scope, network use, distribution, contributions and any exceptions | Open |

## 5. Recommended implementation sequence

1. Decide and document the intended license scope for Python, C, Go, Rust, generated code and all shipped artifacts.
2. Generate complete dependency inventories from clean, locked release builds on supported platforms; record optional-feature variants separately.
3. Produce an SPDX or CycloneDX SBOM for each release artifact and attach its source commit and artifact digest.
4. Add an automated license-policy check, but keep manual review for ambiguous, dual, custom, or missing licenses.
5. Package root and third-party notices into source distributions, wheels, native bundles and container images as applicable.
6. Add a release test that extracts each artifact and verifies required license/notice files and source correspondence metadata.
7. Obtain legal review before public stable release or commercial licensing representations.

## 6. Stop conditions

Do not:
- Claim that passing Dependency Review equals legal clearance.
- Claim all dependencies are license-compatible until the complete transitive and artifact inventory is reviewed.
- Ship a release without the applicable license and third-party notices.
- Change the root license or add a commercial exception without rights-holder approval and a documented decision.
- Treat a generated SBOM as proof of legal compliance by itself.

This document records observable repository facts and the evidence still required. It does not change the project's license or grant additional rights.
