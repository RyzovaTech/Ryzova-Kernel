#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
cd "$(dirname "$0")"
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
port=../../../sys/src/9/port
usb=../../../sys/src/cmd/nusb/lib
auto=
profiles=
recovery=
replacement=
health=
isolation=
containment=
inspect=
match=
diagnose=
watch=
history=
reliability=
follow=
guide=
survey=
monitor=
case "${1:-}" in
    '') extra='' ;;
    --groups) extra='../h18/groups.c' ;;
    --recovery) extra='../h18/groups.c'; auto=1; profiles=1; recovery=1 ;;
    --health) extra='../h18/groups.c'; auto=1; profiles=1; recovery=1; replacement=1; health=1 ;;
    --containment) extra='../h18/groups.c'; auto=1; profiles=1; recovery=1; replacement=1; health=1; isolation=1; containment=1 ;;
    --inspect) extra='../h18/groups.c'; auto=1; profiles=1; recovery=1; replacement=1; health=1; isolation=1; containment=1; inspect=1 ;;
    --match|--diagnose|--watch|--history|--reliability|--follow|--guide|--survey|--monitor) extra='../h18/groups.c'; auto=1; profiles=1; recovery=1; replacement=1; health=1; isolation=1; containment=1; inspect=1; match=1 ;;
    --isolation) extra='../h18/groups.c'; auto=1; profiles=1; recovery=1; replacement=1; health=1; isolation=1 ;;
    --replacement) extra='../h18/groups.c'; auto=1; profiles=1; recovery=1; replacement=1 ;;
    --profiles) extra='../h18/groups.c'; auto=1; profiles=1 ;;
    --auto) extra='../h18/groups.c'; auto=1 ;;
    *) exit 2 ;;
esac
if [ "${1:-}" = --monitor ]; then
    monitor=1
fi
if [ "${1:-}" = --survey ] || [ -n "$monitor" ]; then
    survey=1
fi
if [ "${1:-}" = --guide ] || [ -n "$survey" ]; then
    guide=1
fi
if [ "${1:-}" = --follow ] || [ -n "$guide" ]; then
    follow=1
fi
if [ "${1:-}" = --reliability ] || [ -n "$follow" ]; then
    reliability=1
fi
if [ "${1:-}" = --history ] || [ -n "$reliability" ]; then
    history=1
    watch=1
    diagnose=1
elif [ "${1:-}" = --watch ]; then
    watch=1
    diagnose=1
elif [ "${1:-}" = --diagnose ]; then
    diagnose=1
fi
set -- -Wall -Wextra -Werror -I"$usb" -I"$port" -I../h2 -I../h16 -I. -DH2_TEST -DH3_BROKER \
    -DH5_RUNTIME -DH7_RUNTIME -DH9_RUNTIME -DH11_RUNTIME -DH16_RUNTIME -DH10_RUNTIME -DH17_RUNTIME
if [ -n "$extra" ]; then
    set -- "$@" -DH18_RUNTIME
fi
if [ -n "$recovery" ]; then
    set -- "$@" -DH21_RUNTIME
fi
if [ -n "$replacement" ]; then
    set -- "$@" -DH22_RUNTIME
fi
if [ -n "$health" ]; then
    set -- "$@" -DH23_RUNTIME
fi
if [ -n "$isolation" ]; then
    set -- "$@" -DH24_RUNTIME
fi
if [ -n "$containment" ]; then
    set -- "$@" -DH25_RUNTIME
fi
native=
plan=
if [ -n "$auto" ]; then
    set -- "$@" -DH19_RUNTIME
    plan="../h19/plan.c ../h15/key.c"
    native=../h15/native.c
    if [ -n "$profiles" ]; then
        set -- "$@" -DH20_RUNTIME
        plan="$plan ../h20/profiles.c"
    fi
fi
if [ -n "$health" ]; then
    plan="$plan ../h23/health.c"
fi
if [ -n "$containment" ]; then
    plan="$plan ../h25/policy.c"
fi
if [ -n "$inspect" ]; then
    set -- "$@" -DH26_RUNTIME
    plan="$plan ../h26/inspect.c"
fi
if [ -n "$match" ]; then
    set -- "$@" -DH27_RUNTIME
    plan="$plan ../h27/match.c"
fi
if [ -n "$diagnose" ]; then
    set -- "$@" -DH28_RUNTIME
    plan="$plan ../h28/diagnose.c"
fi
if [ -n "$watch" ]; then
    set -- "$@" -DH29_RUNTIME
    plan="$plan ../h29/watch.c"
fi
if [ -n "$history" ]; then
    set -- "$@" -DH30_RUNTIME
    plan="$plan ../h30/history.c"
fi
if [ -n "$reliability" ]; then
    set -- "$@" -DH31_RUNTIME
    plan="$plan ../h31/reliability.c"
fi
if [ -n "$follow" ]; then
    set -- "$@" -DH32_RUNTIME
    plan="$plan ../h32/follow.c"
fi
if [ -n "$guide" ]; then
    set -- "$@" -DH33_RUNTIME
    plan="$plan ../h33/guide.c"
fi
if [ -n "$survey" ]; then
    set -- "$@" -DH34_RUNTIME
    plan="$plan ../h34/survey.c"
fi
if [ -n "$monitor" ]; then
    set -- "$@" -DH35_RUNTIME
    plan="$plan ../h35/monitor.c"
fi
"${CC:-cc}" -std=gnu11 "$@" -Wno-main -Wno-unknown-pragmas -fplan9-extensions \
    -fno-builtin -ffreestanding -nostdinc -fsyntax-only '-DUSED(x)=((void)(x))' \
    -DH8_NATIVE -DH9_NATIVE -DH11_NATIVE -DH2_QEMU -I../../../amd64/include -I../../../sys/include \
    $extra $native $plan ../h2/native.c ../h10/manager.c route.c ../h16/guard.c ../h16/drivers.c ../h8/broker.c ../h8/usb.c ../h11/framework.c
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
if [ -n "$extra" ] && [ -z "$auto" ]; then
    "${CC:-cc}" "$@" route.c ../h18/tests/notices.c -o "$build/notices"
    "$build/notices" >"$build/actual"
    printf 'H18[2] text!+\nH18[2] !report\n' >"$build/expected"
    cmp "$build/expected" "$build/actual"
    echo 'PASS H18 detach notices and fragmented reports'
fi
if [ -n "$monitor" ]; then
    "${CC:-cc}" "$@" ../h35/tests/time.c -o "$build/gaps"
    "$build/gaps" >"$build/gaps.log"
    test "$(grep -c '^H35_BEGIN kind=reset ' "$build/gaps.log")" = 2
    test "$(grep -c '^H35_END ' "$build/gaps.log")" = 5
    test "$(sed -n 's/^H35_PORT event=\([a-z]*\) .*/\1/p' "$build/gaps.log" | tr '\n' ' ')" = 'attached present detached '
    echo 'PASS H35 exact gap boundary, long pause, clock rollback and resumed tracking'
fi
if [ -n "$follow" ]; then
    "${CC:-cc}" "$@" ../h32/tests/timing.c ../h31/reliability.c -o "$build/timing"
    "$build/timing" >"$build/timing.log"
    grep -q '^H32_END query=follow active=0 closed=16 retained=16 overwritten=16 saturated=0$' "$build/timing.log"
    echo 'PASS H32 stability, gap, same-poll rearm, backward clock and bounded closure history'
fi
if [ -n "$reliability" ]; then
    "${CC:-cc}" "$@" -UH32_RUNTIME ../h31/tests/windows.c -o "$build/windows"
    "$build/windows" >"$build/windows.log"
    grep -q '^H31_END query=alerts active=1 issued=1 skipped=1 clock_resets=0 saturated=0 threshold=3 window_ms=60000$' "$build/windows.log"
    test "$(grep -c '^H31_LIMIT ' "$build/windows.log")" = 1
    echo 'PASS H31 threshold, expiry, rearm, clock rollback, capacity and saturation'
fi
if [ -n "$history" ]; then
    "${CC:-cc}" "$@" -UH31_RUNTIME ../h30/tests/counters.c -o "$build/counters"
    "$build/counters" >"$build/counters.log"
    grep -q '^H30_END query=health shown=2 retained=32 overwritten=2147483647 saturated=1 clock_adjusted=1$' "$build/counters.log"
    echo 'PASS H30 counters, backward clock, long uptime and session reset'
fi
if [ -n "$health" ]; then
    "${CC:-cc}" "$@" route.c ../h23/tests/records.c -o "$build/records"
    "$build/records" >"$build/records.log"
    grep -q '^H23_END query=health slot=2 retained=32 overwritten=2147483647 saturated=1$' "$build/records.log"
    if [ -n "$containment" ]; then
        grep "^PASS H25 operation accounting and private channel scope$" "$build/records.log"
    fi
    echo 'PASS H23 event framing, channel identity, invalid codes and saturation'
    if [ -n "$isolation" ]; then
        grep "^PASS H24 private review acknowledgement$" "$build/records.log"
    fi
fi
if [ -n "$auto" ]; then
    set -- "$@" $plan ../h19/tests/bus.c
fi
if [ -n "$inspect" ]; then
    set -- "$@" -Wl,--wrap=h11snapshot,--wrap=h15walk ../h26/tests/transport.c
fi
if [ -n "$extra" ]; then
    set -- "$@" -Wl,--wrap=h9here,--wrap=h9find ../h18/tests/roots.c "$extra"
fi
"${CC:-cc}" "$@" -Wl,--wrap=h2start ../h10/manager.c route.c ../h16/guard.c ../h16/drivers.c ../h16/tests/transport.c ../h11/framework.c ../h11/storage.c \
    ../h11/capacity.c ../h11/decode.c ../h9/port.c ../h8/config.c ../h8/broker.c ../h7/session.c \
    ../h7/layout.c ../h6/class.c ../h5/module.c ../h5/vm.c ../h4/manifest.c ../h4/store.c ../h3/sdk.c \
    ../h2/host.c "$build"/*.o ../hid.c "$port/ryzovadrvmatch.c" "$usb/m1class.c" -o "$build/h17test"
if [ -n "$profiles" ]; then
    python3 -B ../h20/tests/console.py
fi
if [ -n "$health" ]; then
    tests=../h23/tests/health.py
    if [ -n "$isolation" ]; then
        tests=../h24/tests/isolation.py
    fi
    if [ -n "$containment" ]; then
        tests=../h25/tests/containment.py
    fi
    if [ -n "$inspect" ]; then
        H17TEST="$build/h17test" PYTHONPATH=tests:../h19/tests:../h8 python3 -B ../h26/tests/inventory.py
    fi
    if [ -n "$match" ]; then
        H17TEST="$build/h17test" PYTHONPATH=tests:../h19/tests:../h20/tests:../h26/tests:../h8 python3 -B ../h27/tests/matching.py
    fi
    if [ -n "$diagnose" ]; then
        H17TEST="$build/h17test" PYTHONPATH=tests:../h19/tests:../h26/tests:../h27/tests:../h8 python3 -B ../h28/tests/diagnostics.py
    fi
    if [ -n "$watch" ]; then
        H17TEST="$build/h17test" PYTHONPATH=tests:../h19/tests:../h26/tests:../h27/tests:../h8 python3 -B ../h29/tests/watch.py
    fi
    if [ -n "$history" ]; then
        H17TEST="$build/h17test" PYTHONPATH=tests:../h19/tests:../h26/tests:../h27/tests:../h29/tests:../h8 python3 -B ../h30/tests/history.py
    fi
    if [ -n "$reliability" ]; then
        H17TEST="$build/h17test" PYTHONPATH=tests:../h19/tests:../h26/tests:../h27/tests:../h29/tests:../h30/tests:../h8 python3 -B ../h31/tests/reliability.py
    fi
    if [ -n "$follow" ]; then
        H17TEST="$build/h17test" PYTHONPATH=tests:../h19/tests:../h26/tests:../h27/tests:../h29/tests:../h31/tests:../h8 python3 -B ../h32/tests/follow.py
    fi
    if [ -n "$monitor" ]; then
        H17TEST="$build/h17test" PYTHONPATH=tests:../h19/tests:../h26/tests:../h34/tests:../h8 python3 -B ../h35/tests/monitor.py
    fi
    if [ -n "$survey" ]; then
        H17TEST="$build/h17test" PYTHONPATH=tests:../h19/tests:../h26/tests:../h8 python3 -B ../h34/tests/survey.py
    fi
    if [ -n "$guide" ]; then
        H17TEST="$build/h17test" PYTHONPATH=tests:../h19/tests:../h20/tests:../h21/tests:../h22/tests:../h23/tests:../h24/tests:../h26/tests:../h27/tests:../h29/tests:../h31/tests:../h8 python3 -B ../h33/tests/guide.py
    fi
    H17TEST="$build/h17test" PYTHONPATH=tests:../h19/tests:../h20/tests:../h21/tests:../h22/tests:../h23/tests:../h24/tests python3 -B "$tests"
    exit
fi
if [ -n "$replacement" ]; then
    H17TEST="$build/h17test" PYTHONPATH=tests:../h19/tests:../h20/tests:../h21/tests python3 -B ../h22/tests/replacement.py
    exit
fi
if [ -n "$recovery" ]; then
    H17TEST="$build/h17test" PYTHONPATH=tests:../h19/tests:../h20/tests python3 -B ../h21/tests/recovery.py
    exit
fi
if [ -n "$profiles" ]; then
    H17TEST="$build/h17test" PYTHONPATH=tests:../h19/tests python3 -B ../h20/tests/profiles.py
    exit
fi
if [ -n "$auto" ]; then
    H17TEST="$build/h17test" PYTHONPATH=tests python3 -B ../h19/tests/plan.py
    exit
fi
if [ -n "$extra" ]; then
    H17TEST="$build/h17test" PYTHONPATH=tests python3 -B ../h18/tests/groups.py
    exit
fi
H17TEST="$build/h17test" python3 -B tests/cli.py
"${CC:-cc}" "$@" route.c tests/stream.c -o "$build/stream"
printf 'H17[2] par+tial\nH17[2] next\n' >"$build/expected"
"$build/stream" >"$build/actual"
cmp "$build/expected" "$build/actual"
echo 'PASS H17 fragmented reports, acknowledgement framing and invalid messages'
