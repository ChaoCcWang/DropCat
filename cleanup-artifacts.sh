#!/usr/bin/env bash
set -euo pipefail

apply=false
case "$#:${1-}" in
  0:) ;;
  1:--apply) apply=true ;;
  *) printf 'Usage: bash %s [--apply]\n' "$0" >&2; exit 2 ;;
esac

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
root=$(pwd -P)
if [[ "$(git rev-parse --show-toplevel)" != "$root" ]]; then
  printf 'Place this script at the repository root.\n' >&2
  exit 1
fi

paths=(
  apps/macos/.build
  apps/macos/dist
  apps/windows/dist
  apps/windows/release-dist
  apps/windows/src-tauri/target
  crates/dropcat-core/target
  crates/dropcat-relay-proto/target
  crates/dropcat-relay/target
  crates/dropcat-storage/target
  release-dist-local
)

if [[ -n "$(git ls-files -- "${paths[@]}")" ]]; then
  printf 'Aborted: a cleanup path contains tracked files.\n' >&2
  exit 1
fi

printf 'Repository: %s\n' "$root"
for path in "${paths[@]}"; do
  component=$path
  while :; do
    if [[ -L "$component" ]]; then
      printf 'Aborted: symbolic link at %s\n' "$component" >&2
      exit 1
    fi
    [[ "$component" == */* ]] || break
    component=${component%/*}
  done
  if [[ ! -e "$path" ]]; then
    printf 'Already absent: %s\n' "$path"
    continue
  fi
  if [[ ! -d "$path" ]]; then
    printf 'Aborted: not a directory: %s\n' "$path" >&2
    exit 1
  fi
  protected=$(find "$path" \( -iname '*.sqlite*' -o -iname '*.dpapi' -o -iname '*.key' -o -iname '*.pem' \) -print)
  if [[ -n "$protected" ]]; then
    printf 'Aborted: possible database or key files in %s\n' "$path" >&2
    exit 1
  fi
  du -sh "$path"
done

if [[ "$apply" == false ]]; then
  printf '\nPreview only. Close any running builds, then pass --apply to delete these directories permanently.\n'
  df -h .
  exit 0
fi

rm -rf -- "${paths[@]}"
for path in "${paths[@]}"; do
  if [[ -e "$path" || -L "$path" ]]; then
    printf 'Cleanup incomplete: %s\n' "$path" >&2
    exit 1
  fi
done
printf '\nCleanup verified. Disk space now:\n'
df -h .
