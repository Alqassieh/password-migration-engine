#!/usr/bin/env bash
#
# crack_demo.sh - Mandatory failure case for the Password Storage Migration project.
#
# Runs the SAME offline wordlist attack (John the Ripper) against the SAME slice of
# accounts twice:
#   1. BEFORE migration - unsalted MD5         (john --format=raw-md5)
#   2. AFTER  migration - Argon2id, per-user salt (john --format=argon2)
# and reports how many fall, split into weak vs strong, within an equal time budget.
#
# Requires: cargo, and John the Ripper *jumbo* (the stock build has no argon2 format).
#
# Config via environment variables:
#   BUDGET=60            seconds given to each cracking stage          (default 60)
#   JOHN=/path/to/john   John the Ripper binary (jumbo)                (default: first on PATH)
#   WORDLIST=/path/list  wordlist to use                              (default: auto-detected)
#   DEMO_DIR=john_demo   output folder for the hash files             (default john_demo)
#   COUNT=400            attack only the first N accounts             (default: all)
#                        - the full table is the authoritative run, but migrating every
#                          account at full Argon2 strength is slow, so COUNT gives a fast slice.
#
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

BUDGET="${BUDGET:-60}"
JOHN="${JOHN:-john}"
DEMO_DIR="${DEMO_DIR:-john_demo}"
WORDLIST="${WORDLIST:-}"
COUNT="${COUNT:-}"

note() { printf '\n\033[1m%s\033[0m\n' "$*"; }

# --- locate John (jumbo) ---------------------------------------------------
if ! command -v "$JOHN" >/dev/null 2>&1; then
    cat >&2 <<EOF
error: John the Ripper not found (looked for '$JOHN').

Install the *jumbo* build (needed for the argon2 format):
  Debian/Ubuntu/WSL:  sudo apt-get install john   # may be too old for argon2; prefer the source build
  From source:        git clone --depth 1 https://github.com/openwall/john
                      cd john/src && ./configure && make -sj\$(nproc)
                      then run:  JOHN=../run/john ./crack_demo.sh
  Windows:            use WSL, or the official "1.9.0-jumbo-1" Windows binaries.
EOF
    exit 1
fi
if ! "$JOHN" --list=formats 2>/dev/null | tr ',' '\n' | grep -qi 'argon2'; then
    echo "error: this John build has no 'argon2' format - you have the stock build, not jumbo." >&2
    echo "       Build jumbo from source (see the notes above) and point JOHN at run/john." >&2
    exit 1
fi

# --- locate a wordlist -----------------------------------------------------
if [ -z "$WORDLIST" ]; then
    john_dir="$(dirname "$(command -v "$JOHN")")"
    for cand in \
        /usr/share/wordlists/rockyou.txt \
        /usr/share/john/password.lst \
        "$john_dir/password.lst" \
        "$john_dir/../run/password.lst" \
        "$john_dir/../share/john/password.lst"; do
        if [ -f "$cand" ]; then WORDLIST="$cand"; break; fi
    done
fi
if [ -z "$WORDLIST" ] || [ ! -f "$WORDLIST" ]; then
    echo "error: no wordlist found. Set WORDLIST=/path/to/rockyou.txt (or John's password.lst)." >&2
    exit 1
fi

# --- get the hash files ----------------------------------------------------
# Prefer a fresh export (cargo, or an already-built binary). If neither is here
# - e.g. you run this in WSL but built the project in RustRover on Windows -
# fall back to hash files already in $DEMO_DIR (generate them once with
# `cargo run -- export` on whatever machine has Rust).
note "Preparing the hash slices..."
BIN=""
if command -v cargo >/dev/null 2>&1; then
    cargo build --release --quiet && BIN="target/release/password-migration"
fi
if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then
    for b in target/release/password-migration target/release/password-migration.exe; do
        [ -x "$b" ] && BIN="$b" && break
    done
fi
if [ -n "$BIN" ] && [ -x "$BIN" ]; then
    export_args=(export --dir "$DEMO_DIR")
    [ -n "$COUNT" ] && export_args+=(--count "$COUNT")
    "$BIN" "${export_args[@]}" | sed -n '/^Wrote/,$p'
elif [ -f "$DEMO_DIR/md5_slice.txt" ] && [ -f "$DEMO_DIR/argon2_slice.txt" ] && [ -f "$DEMO_DIR/answer_key.txt" ]; then
    echo "note: no cargo or built binary here - using the existing files in $DEMO_DIR/"
    echo "      (regenerate with 'cargo run -- export' if the dataset changed)"
else
    echo "error: no cargo, no built binary, and no hash files in $DEMO_DIR/." >&2
    echo "       Generate them once with:  cargo run -- export" >&2
    exit 1
fi

MD5_FILE="$DEMO_DIR/md5_slice.txt"
ARGON_FILE="$DEMO_DIR/argon2_slice.txt"
KEY="$DEMO_DIR/answer_key.txt"
POT="$HERE/$DEMO_DIR/john.pot"
TOTAL=$(wc -l < "$MD5_FILE" | tr -d ' ')
WEAK=$(grep -c ':weak$' "$KEY")
STRONG=$(grep -c ':strong$' "$KEY")

echo "Wordlist: $WORDLIST ($(wc -l < "$WORDLIST" | tr -d ' ') entries)"
echo "Accounts: $TOTAL  ($WEAK weak / $STRONG strong)   budget: ${BUDGET}s per stage"

# --- run one cracking stage ------------------------------------------------
# args: <label> <format> <hash-file>
# prints: cracked weak/strong, elapsed, and John's own speed line.
run_stage() {
    local label="$1" fmt="$2" file="$3"
    rm -f "$POT"
    local log start end
    log="$(mktemp)"
    start=$(date +%s.%N)
    # || true: John exits non-zero when the time budget interrupts it.
    "$JOHN" --format="$fmt" --wordlist="$WORDLIST" --max-run-time="$BUDGET" \
            --pot="$POT" "$file" >"$log" 2>&1 || true
    end=$(date +%s.%N)

    "$JOHN" --show --format="$fmt" --pot="$POT" "$file" 2>/dev/null \
        | grep -E '^user' | cut -d: -f1 | sort > "$DEMO_DIR/.cracked"
    local cw cs
    cw=$(join -t: "$DEMO_DIR/.cracked" <(sort "$KEY") | grep -c ':weak$' || true)
    cs=$(join -t: "$DEMO_DIR/.cracked" <(sort "$KEY") | grep -c ':strong$' || true)
    # The trailing "...C/s" token is John's real throughput (candidate hashes/sec across all salts).
    local speed
    speed=$(grep -oE '[0-9.]+[KMGT]?C/s' "$log" | tail -1 || true)

    printf '\n  %s\n' "$label"
    printf '    cracked: %s weak + %s strong = %s of %s   (elapsed %.1fs)\n' \
        "$cw" "$cs" "$((cw + cs))" "$TOTAL" "$(echo "$end - $start" | bc)"
    [ -n "$speed" ] && printf '    throughput: %s (candidate hashes/sec across all salts)\n' "$speed"
    rm -f "$log"
}

note "=== BEFORE migration: unsalted MD5 (john --format=raw-md5) ==="
run_stage "offline dictionary attack on MD5" raw-md5 "$MD5_FILE"

note "=== AFTER migration: Argon2id, per-user salt (john --format=argon2) ==="
run_stage "same attack, same wordlist, same budget" argon2 "$ARGON_FILE"

rm -f "$DEMO_DIR/.cracked"
note "Done. Weak passwords are the residual risk either way; Argon2id turns an instant"
echo "break of every weak account into slow, per-account work, and never yields the strong ones."
