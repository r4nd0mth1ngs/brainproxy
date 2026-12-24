#!/usr/bin/env bash
# The checks CI runs. Use before every commit: scripts/check.sh && git commit ...
set -euo pipefail
cd "$(dirname "$0")/.."
# Line tables only, as CI builds: enough for a test's backtrace, and much less to build and link
# than full debug info. Cargo keeps these artifacts beside a plain `cargo build`'s, so switching
# between the two doesn't rebuild either.
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-line-tables-only}"
cargo fmt --check
cargo clippy --all-targets -q -- -D warnings
if cargo nextest --version > /dev/null 2>&1; then
    # As CI runs them: every test its own process, all binaries at once. Plain `cargo test` runs
    # the binaries one after another, each waiting on its slowest test.
    cargo nextest run --profile ci --cargo-quiet --status-level fail --final-status-level slow
    # nextest doesn't run doctests.
    cargo test -q --doc
else
    echo "cargo-nextest not found; running cargo test (much slower): cargo install cargo-nextest --locked" >&2
    log=$(mktemp "${TMPDIR:-/tmp}/brainproxy-test.XXXXXX")
    cargo test -q 2>&1 | tee "$log" | grep -E "^test result" || true
    # (`! grep` would not stop the script: set -e ignores negated commands.)
    if grep -qE "FAILED|panicked|^error" "$log"; then
        echo "tests failed (see $log)" >&2
        exit 1
    fi
fi
python3 -q scripts/test_zap_drift.py
python3 -q scripts/test_version_feed.py
echo "checks passed"
