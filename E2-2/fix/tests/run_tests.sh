#!/usr/bin/env bash
# Tests for the PATCHED E2-2 challenges.
#
# For each challenge: >=3 tests covering (a) valid input still works,
# (b) error states are handled, and (c) the original exploit no longer works.
#
# Usage:  ./run_tests.sh
# Builds fixed binaries into fix/build/ if they are missing.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
FIX="$(cd "$HERE/.." && pwd)"
E2="$(cd "$FIX/.." && pwd)"
BIN="$FIX/build"
CFLAGS="-std=c11 -O0 -g -Wall -Wextra -Wpedantic -fno-stack-protector -fPIE"

mkdir -p "$BIN"
[ -x "$BIN/challenge1" ] || cc $CFLAGS "$FIX/src/challenge1.c" -pie -Wl,-z,norelro -o "$BIN/challenge1"
[ -x "$BIN/challenge2" ] || cc $CFLAGS "$FIX/src/challenge2.c" -pie -Wl,-z,norelro -o "$BIN/challenge2"

pass=0; fail=0
ok()   { echo "  PASS: $1"; pass=$((pass+1)); }
bad()  { echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ # check "name" "haystack" "needle"
    if printf '%s' "$2" | grep -qF -- "$3"; then ok "$1"; else bad "$1 (missing: $3)"; echo "    --- output ---"; printf '%s\n' "$2" | sed 's/^/    /'; fi
}
check_absent(){ # check_absent "name" "haystack" "needle"
    if printf '%s' "$2" | grep -qF -- "$3"; then bad "$1 (found forbidden: $3)"; echo "    --- output ---"; printf '%s\n' "$2" | sed 's/^/    /'; else ok "$1"; fi
}

echo "=================================================================="
echo "challenge1 (pkgview)"
echo "=================================================================="

# T1.1 valid input: normal listing + flatten of the supplied example package.
out=$(printf '\n' | FLAG1='FLAG{t}' "$BIN/challenge1" "$E2/examples/input.pkg" 2>&1)
check "T1.1 valid package lists entries" "$out" "Archive: 2 entries"
check "T1.1 valid package flattens (OUTPUT)" "$out" "OUTPUT"
check_absent "T1.1 valid package does not WIN" "$out" "WIN"

# T1.2 security: the integer-overflow package is now rejected, output_cb intact.
python3 - "$E2" <<'PY'
import struct, sys, os
E2=sys.argv[1]
def rec(n,o,s,c): return n.encode().ljust(32,b'\0')+struct.pack('<III',o,s,c)
data=bytearray(264); data[256:264]=b'\xef\xbe\xad\xde\xef\xbe\xad\xde'  # fake win ptr
body=b'PKG1'+struct.pack('<III',2,104,104)+rec('overflow',0,264,0)+rec('wrap',0,0xFFFFFEF8,1)+bytes(data)
open(os.path.join(E2,'fix','tests','overflow.pkg'),'wb').write(body)
PY
out=$(printf '%s\n' "$E2/fix/tests/overflow.pkg" | FLAG1='FLAG{t}' "$BIN/challenge1" "$E2/examples/input.pkg" 2>&1)
check "T1.2 integer-overflow package rejected" "$out" "exceeds buffer"
check_absent "T1.2 overflow does not reach win_output" "$out" "WIN"

# T1.3 error state: malformed magic is rejected cleanly.
printf 'NOPExxxxxxxxxxxx' > "$E2/fix/tests/bad.pkg"
out=$(printf '\n' | FLAG1='FLAG{t}' "$BIN/challenge1" "$E2/fix/tests/bad.pkg" 2>&1); rc=$?
check "T1.3 invalid package reported" "$out" "invalid package"
[ "$rc" -ne 0 ] && ok "T1.3 invalid package exits non-zero" || bad "T1.3 invalid package should exit non-zero"

# T1.4 leak closed: preview is now 256 bytes and never contains the callback.
out=$(printf '\n' | FLAG1='FLAG{t}' "$BIN/challenge1" "$E2/examples/input.pkg" 2>&1)
prev=$(printf '%s\n' "$out" | sed -n 's/^workbuf preview: //p')
if [ "${#prev}" -eq 512 ]; then ok "T1.4 preview is exactly 256 bytes (callback not dumped)"; else bad "T1.4 preview length ${#prev} hex chars (expected 512)"; fi

echo
echo "=================================================================="
echo "challenge2 (minish)"
echo "=================================================================="

# T2.1 valid input: echo + a normal alias at a valid index both work.
out=$(printf 'echo hello world\nalias 41414141 0 echo\nAAAA aliased text\nquit\n' | FLAG2='FLAG{t}' "$BIN/challenge2" 2>&1)
check "T2.1 echo prints its argument" "$out" "hello world"
check "T2.1 alias at valid index accepted" "$out" "OK alias 0 -> echo"
check "T2.1 aliased command runs" "$out" "aliased text"

# T2.2 valid input: a full 16-byte (32 hex) alias name still works.
# name = 16 printable bytes "ABCDEFGHIJKLMNOP"
hex=$(python3 -c 'import sys; sys.stdout.write(b"ABCDEFGHIJKLMNOP".hex())')
out=$(printf 'alias %s 1 echo\nABCDEFGHIJKLMNOP sixteen ok\nquit\n' "$hex" | FLAG2='FLAG{t}' "$BIN/challenge2" 2>&1)
check "T2.2 16-byte alias name accepted" "$out" "OK alias 1 -> echo"
check "T2.2 16-byte alias dispatches" "$out" "sixteen ok"

# T2.3 security: format string in echo is neutralised (no pointer leak).
out=$(printf 'echo %%p %%p %%p %%x %%s\nquit\n' | FLAG2='FLAG{t}' "$BIN/challenge2" 2>&1)
check "T2.3 echo prints format specifiers literally" "$out" "%p %p %p %x %s"
check_absent "T2.3 no pointer leaked from echo" "$out" "0x"

# T2.4 security: off-by-one index 8 is rejected, chain cannot reach win_handler.
win="deadbeefdeadbeef0000000000000000"   # 16 bytes hex
out=$(printf 'alias %s 8 echo\ntrigger_win\nquit\n' "$win" | FLAG2='FLAG{t}' "$BIN/challenge2" 2>&1)
check "T2.4 index 8 rejected as out of range" "$out" "index 8 out of range"
check "T2.4 unknown command stays unknown" "$out" "unknown command 'trigger_win'"
check_absent "T2.4 default_handler not hijacked" "$out" "WIN"

echo
echo "=================================================================="
echo "RESULT: $pass passed, $fail failed"
echo "=================================================================="
[ "$fail" -eq 0 ]
