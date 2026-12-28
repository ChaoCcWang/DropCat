#!/usr/bin/env bash
# Clone a Homebrew Tap repository, render updated Formula/Cask via
# scripts/render-homebrew-tap.py, and push with rebase retry to avoid
# races when macos-release.yml and runtime-release.yml finish concurrently.

set -euo pipefail

usage() {
  cat <<'EOF' >&2
Usage:
  HOMEBREW_TAP_TOKEN=<pat> scripts/push-homebrew-tap.sh \
    --tap-repo <owner/homebrew-dropcat> \
    --commit-message <MSG> \
    -- <args passed verbatim to scripts/render-homebrew-tap.py (excluding --out-dir)>
EOF
  exit 2
}

TAP_REPO=""
COMMIT_MSG=""
RENDER_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tap-repo)        TAP_REPO="${2:-}"; shift 2 ;;
    --commit-message)  COMMIT_MSG="${2:-}"; shift 2 ;;
    --)                shift; RENDER_ARGS=("$@"); break ;;
    -h|--help)         usage ;;
    *)                 echo "Unknown argument: $1" >&2; usage ;;
  esac
done

if [[ -z "${TAP_REPO}" || -z "${COMMIT_MSG}" || "${#RENDER_ARGS[@]}" -eq 0 ]]; then
  usage
fi

if [[ -z "${HOMEBREW_TAP_TOKEN:-}" ]]; then
  echo "HOMEBREW_TAP_TOKEN is not set; skipping Homebrew Tap push."
  exit 0
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUTH_HEADER="AUTHORIZATION: basic $(printf 'x-access-token:%s' "${HOMEBREW_TAP_TOKEN}" | base64 | tr -d '\n')"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/dropcat-tap.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

TAP_DIR="${WORK_DIR}/tap"
git -c "http.https://github.com/.extraheader=${AUTH_HEADER}" \
  clone "https://github.com/${TAP_REPO}.git" "${TAP_DIR}"

git -C "${TAP_DIR}" config user.name "${GIT_AUTHOR_NAME:-github-actions[bot]}"
git -C "${TAP_DIR}" config user.email "${GIT_AUTHOR_EMAIL:-41898282+github-actions[bot]@users.noreply.github.com}"

# Ensure default branch exists even for a brand-new empty Tap repository.
if ! git -C "${TAP_DIR}" rev-parse --verify HEAD >/dev/null 2>&1; then
  git -C "${TAP_DIR}" checkout -B main
fi

python3 "${SCRIPT_DIR}/render-homebrew-tap.py" \
  "${RENDER_ARGS[@]}" \
  --out-dir "${TAP_DIR}"

git -C "${TAP_DIR}" add -A
if git -C "${TAP_DIR}" diff --cached --quiet; then
  echo "Homebrew Tap (${TAP_REPO}) is already up to date."
  exit 0
fi

git -C "${TAP_DIR}" commit -m "${COMMIT_MSG}"

BRANCH="$(git -C "${TAP_DIR}" rev-parse --abbrev-ref HEAD)"
for attempt in 1 2 3; do
  if git -C "${TAP_DIR}" -c "http.https://github.com/.extraheader=${AUTH_HEADER}" \
    push origin "HEAD:${BRANCH}"; then
    echo "Updated Homebrew Tap ${TAP_REPO} (${BRANCH})."
    exit 0
  fi
  echo "Push attempt ${attempt} failed; rebasing onto origin/${BRANCH} and retrying..."
  git -C "${TAP_DIR}" -c "http.https://github.com/.extraheader=${AUTH_HEADER}" \
    pull --rebase origin "${BRANCH}"
done

echo "::error::Failed to push updates to Homebrew Tap ${TAP_REPO} after 3 attempts." >&2
exit 1
