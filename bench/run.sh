#!/usr/bin/env bash
# Runs every HC640 benchmark three times and writes the unprocessed output, with the machine,
# toolchain and revision it ran on, to bench/raw/<date>-<revision>.txt.
# Usage: bench/run.sh            (from the repository root)
set -euo pipefail
cd "$(dirname "$0")/.."
rev=$(git rev-parse --short HEAD)
dirty=$(git status --porcelain --untracked-files=no | grep -q . && echo " (uncommitted changes)" || true)
mkdir -p bench/raw
out="bench/raw/$(date -u +%Y-%m-%d)-$rev.txt"
cargo build --release --example bench --bin hc640 >/dev/null 2>&1
{
  echo "# HC640 benchmark, unprocessed output"
  echo "date (UTC):  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "revision:    $rev$dirty"
  echo "rustc:       $(rustc --version)"
  echo "cpu:         $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
  echo "cores:       $(nproc)"
  echo "cpu flags:   $(grep -m1 -o -w -E 'avx2|avx512f|aes|sha_ni' /proc/cpuinfo | sort -u | tr '\n' ' ')"
  echo "memory:      $(grep MemTotal /proc/meminfo | awk '{print $2/1048576 " GiB"}')"
  echo "kernel:      $(uname -sr)"
  echo "virtualised: $(grep -q -w hypervisor /proc/cpuinfo && echo yes || echo no)"
  echo "profile:     cargo --release (see Cargo.toml)"
  for run in 1 2 3; do
    echo; echo "=== examples/bench.rs, run $run of 3 ==="
    ./target/release/examples/bench
  done
  echo; echo "=== CLI: 256 MiB binary stream, encrypt then decrypt, per suite (3 runs each, seconds) ==="
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  head -c $((256 << 20)) /dev/urandom > "$tmp/in"
  key=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
  for s in xchacha cascade-v4 cascade hc640v4 hc640; do
    for run in 1 2 3; do
      t0=$(date +%s.%N)
      ./target/release/hc640 encrypt --key "$key" --suite "$s" --style binary < "$tmp/in" > "$tmp/ct" 2>/dev/null
      t1=$(date +%s.%N)
      ./target/release/hc640 decrypt --key "$key" --out "$tmp/pt" < "$tmp/ct" 2>/dev/null
      t2=$(date +%s.%N)
      cmp -s "$tmp/in" "$tmp/pt" || { echo "ROUND TRIP FAILED for $s"; exit 1; }
      rm -f "$tmp/pt"
      awk -v s="$s" -v r="$run" -v a="$t0" -v b="$t1" -v c="$t2" \
        'BEGIN { printf "%-11s run %d: encrypt %.2f s (%.0f MB/s), decrypt %.2f s (%.0f MB/s)\n", s, r, b-a, 268.435456/(b-a), c-b, 268.435456/(c-b) }'
    done
  done
} > "$out"
echo "wrote $out"
