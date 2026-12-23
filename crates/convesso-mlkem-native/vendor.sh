#!/bin/sh
# Copies the portable C of mlkem-native, at the pinned release, into
# mlkem-native/ beside this script:
#
#   sh crates/convesso-mlkem-native/vendor.sh <clone of github.com/pq-code-package/mlkem-native>
#
# Only the library and its licence are copied, as committed (LF endings), and
# without the assembly backends: convesso builds the portable C on every
# target. To move the pin, change TAG and COMMIT together, run this again, and
# run the vectors on every target.
set -eu

TAG=v2.1.0
COMMIT=4d69d6b0358e678e3a694ea1bb8404a41770f68e

src="${1:?usage: vendor.sh <clone of mlkem-native>}"
out="$(cd "$(dirname "$0")" && pwd)/mlkem-native"

found="$(git -C "$src" rev-parse "$TAG^{commit}")"
if [ "$found" != "$COMMIT" ]; then
    echo "$TAG is $found in that clone, not $COMMIT" >&2
    exit 1
fi

rm -rf "$out"
mkdir -p "$out"
git -C "$src" -c core.autocrlf=false archive "$COMMIT" LICENSE mlkem \
    | tar -x -C "$out" \
        --exclude=mlkem/src/native \
        --exclude=mlkem/src/fips202/native \
        --exclude=mlkem/mlkem_native_asm.S
echo "mlkem-native $TAG ($COMMIT) copied into $out"
