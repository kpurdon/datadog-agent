#!/usr/bin/env bash
# Pushes the image for CI to publish when registry.datadoghq.com misses its digest, or with --latest, when :latest
# isn't that digest, then prints the outcome as dotenv lines. Other arguments go to the push.
set -euo pipefail

crane=$1 digest_file=$2 push=$3
shift 3
latest=false
push_args=()
for arg; do
  if [[ $arg == --latest ]]; then latest=true; else push_args+=("$arg"); fi
done

registry=registry.datadoghq.com/fakeintake
digest=$(<"$digest_file")

# Succeeds if found, fails if missing (S3 answers 404), and exits on any other error.
found() {
  local error
  error=$("$crane" "$@" 2>&1 >/dev/null) && return 0
  [[ $error == *"status code 404 "* ]] || { echo "$error" >&2; exit 1; }
  return 1
}

published=true
found manifest "$registry@$digest" || published=false
latest_current=true
if [[ $latest == true ]]; then
  latest_digest=$("$crane" digest "$registry:latest")
  [[ $latest_digest == "$digest" ]] || latest_current=false
fi

pushed=false
if [[ $published == false || $latest_current == false ]]; then
  "$push" "${push_args[@]}" >&2
  pushed=true
fi

printf 'FAKEINTAKE_DIGEST=%s\nFAKEINTAKE_PUBLISHED=%s\nFAKEINTAKE_LATEST_CURRENT=%s\nFAKEINTAKE_PUSHED=%s\n' \
  "$digest" "$published" "$latest_current" "$pushed"
