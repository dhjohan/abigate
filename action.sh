#!/usr/bin/env bash
# Entrypoint of the composite action in action.yml. Kept in a standalone
# script so the CI rehearsal can execute the exact code path the action runs
# instead of a divergent copy of it.
#
# Contract:
#   - inputs arrive as INPUT_* environment variables (never as shell-interpolated text)
#   - the artifact is downloaded into $RUNNER_TEMP (never the workspace)
#   - SHA256 is verified BEFORE chmod +x and BEFORE any execution (verify-then-execute)
#   - if a GitHub token is present, the attestation is verified as the strong layer
#   - the tool's 0/1/2 exit code is propagated untouched
set -euo pipefail

fail() { printf 'abigate action: %s\n' "$*" >&2; exit 1; }

os="${RUNNER_OS:-}"
arch="${RUNNER_ARCH:-}"
case "$os" in
  Linux) ;;
  "") fail "RUNNER_OS is not set; this action must run on a GitHub Actions runner" ;;
  *) fail "unsupported OS '${os}': abigate release binaries are only built for Linux (x86_64 and aarch64). Nothing was downloaded or executed." ;;
esac
case "$arch" in
  X64)   triple=x86_64-unknown-linux-musl ;;
  ARM64) triple=aarch64-unknown-linux-musl ;;
  *) fail "unsupported architecture '${arch}': abigate release binaries are only built for x86_64 and aarch64. Nothing was downloaded or executed." ;;
esac

version="${INPUT_VERSION:-}"
version="${version#v}" # accept a leading 'v' for convenience; the release tag carries it
[ -n "$version" ] || fail "input 'version' is required (e.g. 0.1.0-alpha.6); there is no 'latest' default"
case "$version" in
  *..*|*[!0-9A-Za-z.+-]*|'') fail "input 'version' contains invalid characters: '${version}'" ;;
esac

asset="abigate-${version}-${triple}"
base="${INPUT_DOWNLOAD_BASE_URL:-https://github.com/dhjohan/abigate/releases/download}"
case "$base" in
  https://*) ;;
  http://127.0.0.1*|http://localhost*|http://\[::1\]*) ;;
  *) fail "input 'download-base-url' must use https:// (plain http is accepted only for loopback, which exists for the CI rehearsal): '${base}'" ;;
esac
base="${base%/}"
url="${base}/v${version}"

tmp="${RUNNER_TEMP:?RUNNER_TEMP is not set; this action must run on a GitHub Actions runner}"
workdir="$(mktemp -d "${tmp}/abigate-action.XXXXXX")"
trap 'rm -rf "$workdir"' EXIT

echo "abigate action: fetching ${asset} from ${url}"
curl --fail --location --show-error --retry 2 --tlsv1.2 --proto '=https,http' --proto-redir '=https' \
  -o "${workdir}/${asset}" "${url}/${asset}" \
  || fail "download of ${url}/${asset} failed"
curl --fail --location --show-error --retry 2 --tlsv1.2 --proto '=https,http' --proto-redir '=https' \
  -o "${workdir}/SHA256SUMS" "${url}/SHA256SUMS" \
  || fail "download of ${url}/SHA256SUMS failed"

# Verify-then-execute: the checksum gate runs before chmod and before exec.
expected="$(awk -v a="$asset" '{ n = $2; sub(/^\*/, "", n); if (n == a) { print $1; exit } }' "${workdir}/SHA256SUMS")"
[ -n "$expected" ] || fail "SHA256SUMS has no entry for ${asset}"
actual="$(sha256sum "${workdir}/${asset}" | awk '{print $1}')"
[ "$expected" = "$actual" ] \
  || fail "SHA256 mismatch for ${asset}: expected ${expected}, got ${actual}. The asset was NOT executed."
echo "abigate action: SHA256 verified for ${asset}"

token="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
if [ -n "$token" ]; then
  command -v gh >/dev/null 2>&1 \
    || fail "a GitHub token is present but the 'gh' CLI is not installed; cannot verify the attestation"
  (cd "$workdir" && GH_TOKEN="$token" gh attestation verify "${asset}" --repo dhjohan/abigate) \
    || fail "attestation verification failed for ${asset}"
  echo "abigate action: attestation verified for ${asset}"
else
  echo "::notice::abigate: no GitHub token in the environment; skipping attestation verification (checksum verification still enforced). Set GITHUB_TOKEN to enable it."
fi

chmod 0755 "${workdir}/${asset}"

mapfile -t artifacts < <(printf '%s\n' "${INPUT_ARTIFACT:-}" | sed -e 's/\r$//' -e '/^[[:space:]]*$/d')
[ "${#artifacts[@]}" -gt 0 ] || fail "input 'artifact' is empty; provide at least one path (one per line)"

read -ra checks <<< "${INPUT_CHECKS:-check}"
[ "${#checks[@]}" -ge 1 ] || fail "input 'checks' is empty"

extra=()
if [ -n "${INPUT_EXTRA_ARGS:-}" ]; then
  read -ra extra <<< "${INPUT_EXTRA_ARGS}"
fi

set +e
"${workdir}/${asset}" "${checks[@]}" "${artifacts[@]}" --target "${INPUT_TARGETS:-rhel8}" "${extra[@]}"
code=$?
set -e
echo "abigate action: abigate exited with code ${code}"
exit "$code"
