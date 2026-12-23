#!/usr/bin/env bash
set -u
echo "SleeperWake engines"
if command -v cargo >/dev/null 2>&1; then (cd native/rust && cargo build --release) && echo "rust: built"; else echo "rust: skipped (no cargo)"; fi
if command -v go >/dev/null 2>&1; then (cd native/go && go build -o sleeperwake-audit .) && echo "go: built"; else echo "go: skipped (no go)"; fi
if command -v node >/dev/null 2>&1; then node native/typescript/guard.ts demo >/dev/null && echo "typescript: ok"; else echo "typescript: skipped (no node)"; fi
python3 sleeperwake.py --version
