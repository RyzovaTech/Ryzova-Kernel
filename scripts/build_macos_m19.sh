#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Build the hosted POSIX lab runner. The native runner uses m8_build.rc.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
pro="$root/ryzova-foundations/compact-macos-pro"
out=${1:-m19-media}
shift || true
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic -O2 -pthread "$@" \
    "$root"/ryzova/compat/macos/{m8_image,m8_heap,m8_fma,m8_start}.c \
    "$root"/ryzova/compat/windows/{cpu,loader,api,crt,sync_objects,files}.c \
    "$pro"/m15/ryz_macho_m15.c "$pro"/m16/ryz_media_m16.c \
    "$pro"/m17/ryz_objc_gcd_m17.c "$pro"/m18/ryz_rt_m18.c \
    "$pro"/m19/ryz_media_runner.c -o "$out"
