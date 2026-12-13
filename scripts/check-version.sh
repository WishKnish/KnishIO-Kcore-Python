#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
#
# Version consistency gate for the KnishIO kcore Python binding (knishio-kcore).
#
#   check-version.sh              -> every place this repo declares its version must agree
#   check-version.sh 0.5.0        -> ...and they must all equal that value (the release tag)
#
# The package version is the version of the kcore it bundles, so __version__ (which setup.py
# reads), KCORE_VERSION, the kcore pin file and the README must all name the same version. It also
# fails while knishio_kcore/_kcore/UNPINNED exists: a library fetched with --from-dir, whose
# release tarball was never checked against a sha256 pin, must not be released.
#
# A script, not inline YAML, so it runs locally, in CI on every push and in the publish job from
# one definition.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

expected="${1:-}"
# Tolerate a leading 'v' so callers can pass a raw tag ref without pre-stripping.
expected="${expected#v}"

declare -a names=() values=()

collect() {
  names+=("$1")
  values+=("$2")
}

# --- version sources for this repo ------------------------------------------------------
collect "knishio_kcore __version__" \
  "$(sed -n "s/^__version__ = '\([^']*\)'.*/\1/p" knishio_kcore/__init__.py | head -1)"
collect "knishio_kcore KCORE_VERSION" \
  "$(sed -n "s/^KCORE_VERSION = '\([^']*\)'.*/\1/p" knishio_kcore/__init__.py | head -1)"
collect "scripts/kcore-pins.json version" \
  "$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' scripts/kcore-pins.json | head -1)"
# shellcheck disable=SC2016  # the backticks are literal Markdown, not command substitution
collect "README.md kcore version" \
  "$(sed -n 's/^| `KCORE_VERSION`.*bundles kcore `\([^`]*\)`.*/\1/p' README.md | head -1)"
# -----------------------------------------------------------------------------------------

mismatches=()

for i in "${!names[@]}"; do
  if [[ -z "${values[$i]}" ]]; then
    mismatches+=("${names[$i]}: could not parse a version — the source moved or the pattern is stale")
  fi
done

# Every declared source must agree with the first one.
reference="${values[0]}"
for i in "${!names[@]}"; do
  [[ -n "${values[$i]}" ]] || continue
  if [[ "${values[$i]}" != "$reference" ]]; then
    mismatches+=("${names[$i]} is '${values[$i]}' but ${names[0]} is '$reference'")
  fi
done

# And, when a version was supplied, they must all equal it.
if [[ -n "$expected" ]]; then
  for i in "${!names[@]}"; do
    [[ -n "${values[$i]}" ]] || continue
    if [[ "${values[$i]}" != "$expected" ]]; then
      mismatches+=("${names[$i]} is '${values[$i]}' but the expected version is '$expected'")
    fi
  done
fi

if [[ -e knishio_kcore/_kcore/UNPINNED ]]; then
  mismatches+=("knishio_kcore/_kcore/UNPINNED exists: the bundled kcore was fetched with --from-dir, not from a sha256-pinned release")
fi

for i in "${!names[@]}"; do
  printf '  %-34s %s\n' "${names[$i]}" "${values[$i]:-<unparsed>}"
done
[[ -n "$expected" ]] && printf '  %-34s %s\n' "expected (tag)" "$expected"

if [[ ${#mismatches[@]} -gt 0 ]]; then
  echo "::error::version consistency check FAILED"
  printf '::error::%s\n' "${mismatches[@]}"
  exit 1
fi

echo "OK: version is $reference${expected:+ and matches the expected $expected}"

# Export for downstream workflow steps when running under Actions.
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  echo "version=$reference" >> "$GITHUB_OUTPUT"
fi
