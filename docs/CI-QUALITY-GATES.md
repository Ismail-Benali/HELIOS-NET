# Fuzzing and Coverage Quality Gates

## Fuzzing

The `Fuzz (Nightly)` workflow runs daily at 03:17 UTC and remains manually
dispatchable. The Go and C harnesses are executed with Bash strict mode
(`set -euo pipefail`). Output may be shortened for the Actions log, but the
pipeline preserves the harness exit status. A dedicated negative-control step
runs an intentionally failing command through the same output pipeline and
fails if that failure is masked.

A normal fuzz run must complete without sanitizer findings, crashes, or non-zero
harness exit status. Any failing target is a CI failure and must be triaged
before the workflow is considered green.

## Coverage

Python coverage is currently **informational**, not a merge gate. The repository
does not yet have a measured, reviewed baseline from which to set a defensible
minimum threshold. The workflow runs on pull requests and pushes to `master`,
retains the XML report as a GitHub Actions artifact, and attempts a Codecov
upload. Codecov upload failure is non-blocking because reporting availability
must not be confused with test correctness.

No `--cov-fail-under` threshold is configured. A minimum may be introduced
only after the baseline is measured, reviewed, and documented with an explicit
scope for generated/native code and excluded files.
