#!/bin/sh
# Prints "<version> <yyyymmdd> <short sha>" for a snapshot build, or
# "<version> release -" for a v<version> tag, which must match Cargo.toml.
set -eu
base=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
case ${GITHUB_REF:-} in
refs/tags/v*)
    if [ "${GITHUB_REF#refs/tags/v}" != "$base" ]; then
        echo "tag ${GITHUB_REF#refs/tags/} does not match version $base in Cargo.toml" >&2
        exit 1
    fi
    echo "$base release -"
    ;;
*)
    echo "$base $(date -u +%Y%m%d) $(echo "${GITHUB_SHA:-unknown}" | cut -c1-7)"
    ;;
esac
