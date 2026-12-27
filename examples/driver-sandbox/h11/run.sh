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
    ../h2/native.c ../h8/usb.c framework.c storage.c capacity.c decode.c usb.c
"${CC:-cc}" -std=gnu11 "$@" -Wno-main -Wno-unknown-pragmas -fplan9-extensions \
    -fno-builtin -ffreestanding -nostdinc -fsyntax-only '-DUSED(x)=((void)(x))' \
    -DH5_RUNTIME -DH11_CHILD -DH11_NATIVE -I../../../amd64/include -I../../../sys/include \
    ../h2/native.c worker.c decode.c
if [ "${SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -no-pie
fi
set -- -std=c11 -O2 "$@" -DH3_BROKER -DH5_RUNTIME -DH7_RUNTIME -DH9_RUNTIME -DH11_HOST_TEST
"${CC:-cc}" "$@" -Dh2worker=h2legacyworker -c ../h2/session.c -o "$build/profile.o"
"${CC:-cc}" "$@" framework.c storage.c capacity.c decode.c worker.c tests/transport.c \
    ../h9/port.c ../h8/config.c ../h7/session.c ../h6/class.c ../h5/vm.c ../h5/module.c ../h4/manifest.c ../h4/store.c \
    ../h3/sdk.c ../h2/host.c "$build/profile.o" ../hid.c "$port/ryzovadrvmatch.c" "$usb/m1class.c" -o "$build/h11test"
H11TEST="$build/h11test" python3 -B tests/cli.py
