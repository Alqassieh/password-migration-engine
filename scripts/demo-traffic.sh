#!/usr/bin/env bash
# Sends demo login traffic to a running `serve` and prints one line of HTTP status counts.
#
#   scripts/demo-traffic.sh [BASE_URL] [N]     (defaults: http://127.0.0.1:8080 and 40)
#
# Reads the first N rows of sim_credentials.csv (synthetic accounts; simulation only; the same accounts that
# `seed` creates). Row by row: 7 in 10 log in with the correct password, 2 in 10 with a wrong one, and 1 in 10
# tries an unknown username. Needs only bash and curl. Never prints a password: each request body goes to curl
# on stdin, so it is not on the command line either.
#
# Every request comes from this one IP, and the server's IP throttle answers the first 6 failures and refuses
# everything after them with 429 (by design, for up to an hour). So the correct logins are sent first, then the
# wrong passwords, then the unknown users; a rerun soon after gets 429 until the backoff ends.
set -u

base=${1:-http://127.0.0.1:8080}
count=${2:-40}
csv=${PME_CREDENTIALS:-"$(cd "$(dirname "$0")/.." && pwd)/sim_credentials.csv"}

case $count in
  '' | *[!0-9]*) echo "error: N must be a whole number (got '$count')" >&2; exit 2 ;;
esac
if [ ! -r "$csv" ]; then
  echo "error: cannot read $csv (set PME_CREDENTIALS to its path)" >&2
  exit 2
fi
command -v curl > /dev/null || { echo "error: curl is not installed" >&2; exit 2; }

json_string() { # escape \ and " for a JSON string
  local s=${1//\\/\\\\}
  printf '"%s"' "${s//\"/\\\"}"
}

declare -A seen=()
correct=0 wrong=0 unknown=0 i=0

login() { # username password
  local body code
  body="{\"username\":$(json_string "$1"),\"password\":$(json_string "$2")}"
  code=$(printf '%s' "$body" | curl -s -o /dev/null -w '%{http_code}' --max-time 15 \
    -H 'Content-Type: application/json' --data-binary @- "$base/login") || code=${code:-000}
  seen[$code]=$(( ${seen[$code]:-0} + 1 ))
}

# Pass 1: correct passwords; pass 2: wrong passwords; pass 3: unknown usernames. Row i is used in exactly one.
for pass in 1 2 3; do
  i=0
  while IFS=, read -r _id username password _weak; do
    i=$((i + 1))
    case "$pass:$((i % 10))" in
      2:7 | 2:8) login "$username" "not-the-password-$i"; wrong=$((wrong + 1)) ;;
      3:9) login "nobody-$i" "not-the-password-$i"; unknown=$((unknown + 1)) ;;
      1:7 | 1:8 | 1:9 | 2:* | 3:*) ;;
      1:*) login "$username" "$password"; correct=$((correct + 1)) ;;
    esac
  done < <(tail -n +2 "$csv" | head -n "$count")
done

summary=""
for code in $(printf '%s\n' "${!seen[@]}" | sort); do
  summary="$summary $code=${seen[$code]}"
done
echo "sent $((correct + wrong + unknown)) logins to $base/login ($correct correct password, $wrong wrong password, $unknown unknown user):${summary:- none}"
