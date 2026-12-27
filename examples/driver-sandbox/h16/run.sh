#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
cd "$(dirname "$0")"
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
port=../../../sys/src/9/port
usb=../../../sys/src/cmd/nusb/lib
set -- -Wall -Wextra -Werror -I"$usb" -I"$port" -I../h2 -I. -DH2_TEST -DH3_BROKER \
    -DH5_RUNTIME -DH7_RUNTIME -DH9_RUNTIME -DH11_RUNTIME -DH16_RUNTIME
"${CC:-cc}" -std=gnu11 "$@" -Wno-main -Wno-unknown-pragmas -fplan9-extensions \
    -fno-builtin -ffreestanding -nostdinc -fsyntax-only '-DUSED(x)=((void)(x))' \
    -DH8_NATIVE -DH9_NATIVE -DH11_NATIVE -DH2_QEMU -I../../../amd64/include -I../../../sys/include \
    guard.c drivers.c ../h8/broker.c ../h8/usb.c ../h11/framework.c
if [ "${SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -no-pie
fi
PYTHONPATH=../h8 python3 -B - >"$build/fixture.h" <<'PY'
from peripheral import DEVICE, CONFIG, KEYS, MOTION
for name, data in (("info", DEVICE), ("config", CONFIG), ("keys", KEYS), ("motion", MOTION)):
    print("static unsigned char %s[] = {%s};" % (name, ",".join(map(str, data))))
PY
set -- -std=c11 -O2 -I"$build" "$@"
"${CC:-cc}" "$@" -Dh2worker=h2legacyworker -c ../h2/session.c -o "$build/profile.o"
"${CC:-cc}" "$@" -Dh2worker=hidworker -c ../h7/worker.c -o "$build/hidworker.o"
"${CC:-cc}" "$@" -DH11_HOST_TEST -Dh2worker=diskworker -Dfault=diskfault -c ../h11/worker.c -o "$build/diskworker.o"
"${CC:-cc}" "$@" -Wl,--wrap=h2start guard.c drivers.c tests/transport.c ../h11/framework.c ../h11/storage.c \
    ../h11/capacity.c ../h11/decode.c ../h9/port.c ../h8/config.c ../h8/broker.c ../h7/session.c \
    ../h7/layout.c ../h6/class.c ../h5/module.c ../h5/vm.c ../h4/manifest.c ../h4/store.c ../h3/sdk.c \
    ../h2/host.c "$build"/*.o ../hid.c "$port/ryzovadrvmatch.c" "$usb/m1class.c" -o "$build/h16test"
H16TEST="$build/h16test" python3 -B tests/cli.py
