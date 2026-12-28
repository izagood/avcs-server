#!/usr/bin/env bash
# Fetches the TypeScript server that the tests compare with into reference/, and the avcs repository
# with the conformance suite into reference-avcs/. The TypeScript was removed from both repositories.
# These are the last commits that have it.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

get() {
  local dir=$1 repository=$2 commit=$3
  if [ "$(git -C "$dir" rev-parse --show-toplevel 2>/dev/null)" != "$PWD/$dir" ]; then
    git init -q "$dir"
  fi
  git -C "$dir" fetch -q --depth 1 "https://github.com/$repository.git" "$commit"
  git -C "$dir" -c advice.detachedHead=false checkout -q --force "$commit"
  (cd "$dir" && npm ci --ignore-scripts --no-audit --no-fund)
}

get reference izagood/avcs-server 1460aaf005fd4ce90d9482d5025d4ec9d31478dc
get reference-avcs izagood/avcs 5bb716d90e62aea5aa381d99956a40252ac8940a
