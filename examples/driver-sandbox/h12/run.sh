#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
cd "$(dirname "$0")"
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
port=../../../sys/src/9/port
usb=../../../sys/src/cmd/nusb/lib
set -- -Wall -Wextra -Werror -I"$usb" -I"$port" -I../h2 -I. -DH2_TEST
"${CC:-cc}" -std=gnu11 "$@" -Wno-main -Wno-unknown-pragmas -fplan9-extensions \
    -fno-builtin -ffreestanding -nostdinc -fsyntax-only '-DUSED(x)=((void)(x))' \
    -DH3_BROKER -DH5_RUNTIME -DH7_RUNTIME -DH9_RUNTIME -DH11_RUNTIME \
    -DH8_NATIVE -DH9_NATIVE -DH11_NATIVE -DH2_QEMU -I../../../amd64/include -I../../../sys/include \
    -DH12_RUNTIME ../h2/native.c ../h8/usb.c ../h11/framework.c ../h11/capacity.c watch.c read.c status.c
"${CC:-cc}" -std=gnu11 "$@" -Wno-main -Wno-unknown-pragmas -fplan9-extensions \
    -fno-builtin -ffreestanding -nostdinc -fsyntax-only '-DUSED(x)=((void)(x))' \
    -DH5_RUNTIME -DH12_CHILD -DH11_NATIVE -I../../../amd64/include -I../../../sys/include \
    ../h2/native.c worker.c status.c
if [ "${SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -no-pie
fi
set -- -std=c11 -O2 "$@" -DH3_BROKER -DH5_RUNTIME -DH7_RUNTIME -DH9_RUNTIME -DH12_RUNTIME -DH12_HOST_TEST
"${CC:-cc}" "$@" -Dh2worker=h2legacyworker -c ../h2/session.c -o "$build/profile.o"
"${CC:-cc}" "$@" -Dh2worker=h11worker -c ../h11/worker.c -o "$build/capacity.o"
"${CC:-cc}" "$@" ../h11/framework.c ../h11/storage.c ../h11/capacity.c ../h11/decode.c \
    status.c read.c watch.c worker.c tests/transport.c "$build/capacity.o" \
    ../h9/port.c ../h8/config.c ../h7/session.c ../h6/class.c ../h5/vm.c ../h5/module.c ../h4/manifest.c ../h4/store.c \
    ../h3/sdk.c ../h2/host.c "$build/profile.o" ../hid.c "$port/ryzovadrvmatch.c" "$usb/m1class.c" -o "$build/h12test"
H12TEST="$build/h12test" python3 -B tests/cli.py
python3 -B tests/capture.py
