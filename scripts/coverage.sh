#!/usr/bin/env bash
# Enforce 100% line, function, and region coverage across src/ using
# rustc's built-in source-based coverage (-C instrument-coverage) + llvm-cov.
#
# Usage:
#   scripts/coverage.sh          # run tests, print report, enforce 100% gate
#   scripts/coverage.sh --html   # also write HTML report to target/coverage/html
set -euo pipefail

HTML=0
if [ "${1:-}" = "--html" ]; then
    HTML=1
elif [ "$#" -gt 0 ]; then
    echo "usage: $0 [--html]" >&2
    exit 2
fi

command -v jq >/dev/null || { echo "error: jq is required" >&2; exit 1; }

# Prefer rustup's llvm-tools (matches rustc's LLVM version in CI and locally
# when installed), falling back to system llvm-profdata / llvm-cov on PATH.
SYSROOT="$(rustc --print sysroot)"
HOST="$(rustc -vV | awk '/^host:/ {print $2}')"
RUST_LLVM_BIN="$SYSROOT/lib/rustlib/$HOST/bin"

if [ -x "$RUST_LLVM_BIN/llvm-profdata" ] && [ -x "$RUST_LLVM_BIN/llvm-cov" ]; then
    LLVM_PROFDATA="$RUST_LLVM_BIN/llvm-profdata"
    LLVM_COV="$RUST_LLVM_BIN/llvm-cov"
else
    LLVM_PROFDATA="$(command -v llvm-profdata || true)"
    LLVM_COV="$(command -v llvm-cov || true)"
fi

if [ -z "$LLVM_PROFDATA" ] || [ -z "$LLVM_COV" ]; then
    echo "error: llvm-profdata and llvm-cov not found." >&2
    echo "Install with: rustup component add llvm-tools" >&2
    exit 1
fi

COV_DIR="target/coverage"
PROF_DIR="$COV_DIR/profraw"
PROFDATA="$COV_DIR/susu.profdata"

rm -rf "$PROF_DIR" "$PROFDATA"
mkdir -p "$PROF_DIR"

export CARGO_TARGET_DIR="$COV_DIR"
export RUSTFLAGS="-C instrument-coverage"
export LLVM_PROFILE_FILE="$PWD/$PROF_DIR/susu-%p-%m.profraw"

# Build test + binary artifacts and collect their executable paths.
mapfile -t OBJECTS < <(
    cargo test --all-targets --no-run --message-format=json \
        | jq -r 'select(.reason == "compiler-artifact" and .executable != null) | .executable' \
        | sort -u
)

if [ "${#OBJECTS[@]}" -eq 0 ]; then
    echo "error: no instrumented test binaries were produced" >&2
    exit 1
fi

# Run the full test suite (unit + integration) to generate .profraw files.
cargo test --all-targets

shopt -s nullglob
PROFRAW_FILES=("$PROF_DIR"/*.profraw)
shopt -u nullglob
if [ "${#PROFRAW_FILES[@]}" -eq 0 ]; then
    echo "error: no .profraw files were generated" >&2
    exit 1
fi

"$LLVM_PROFDATA" merge -sparse "${PROFRAW_FILES[@]}" -o "$PROFDATA"

OBJECT_ARGS=()
for obj in "${OBJECTS[@]}"; do
    OBJECT_ARGS+=(-object "$obj")
done

IGNORE_REGEX='(/\.cargo/|/\.rustup/|/rustc/|/tests/)'

echo ""
"$LLVM_COV" report \
    --use-color \
    --ignore-filename-regex="$IGNORE_REGEX" \
    --instr-profile="$PROFDATA" \
    "${OBJECT_ARGS[@]}"

if [ "$HTML" -eq 1 ]; then
    HTML_DIR="$COV_DIR/html"
    rm -rf "$HTML_DIR"
    "$LLVM_COV" show \
        --format=html \
        --output-dir="$HTML_DIR" \
        --show-line-counts-or-regions \
        --ignore-filename-regex="$IGNORE_REGEX" \
        --instr-profile="$PROFDATA" \
        "${OBJECT_ARGS[@]}"
    echo ""
    echo "wrote HTML coverage report to $HTML_DIR/index.html"
fi

SUMMARY="$(
    "$LLVM_COV" export \
        --summary-only \
        --ignore-filename-regex="$IGNORE_REGEX" \
        --instr-profile="$PROFDATA" \
        "${OBJECT_ARGS[@]}"
)"

LINES_COUNT="$(jq -r '.data[0].totals.lines.count' <<<"$SUMMARY")"
LINES_PCT="$(jq -r '.data[0].totals.lines.percent' <<<"$SUMMARY")"
FUNCS_PCT="$(jq -r '.data[0].totals.functions.percent' <<<"$SUMMARY")"
REGIONS_PCT="$(jq -r '.data[0].totals.regions.percent' <<<"$SUMMARY")"

if [ "$LINES_COUNT" -eq 0 ]; then
    echo "error: 0 coverable lines found" >&2
    exit 1
fi

FAIL=0
for metric in "lines:$LINES_PCT" "functions:$FUNCS_PCT" "regions:$REGIONS_PCT"; do
    name="${metric%%:*}"
    pct="${metric#*:}"
    if ! jq -e --argjson p "$pct" '$p == 100' >/dev/null <<<"{}"; then
        echo "error: $name coverage is ${pct}% (required: 100%)" >&2
        FAIL=1
    fi
done

if [ "$FAIL" -ne 0 ]; then
    echo "" >&2
    echo "Uncovered lines/regions:" >&2
    "$LLVM_COV" show \
        --show-line-counts-or-regions \
        --ignore-filename-regex="$IGNORE_REGEX" \
        --instr-profile="$PROFDATA" \
        "${OBJECT_ARGS[@]}" >&2
    exit 1
fi

echo ""
echo "coverage gate passed: 100% lines, functions, and regions."
