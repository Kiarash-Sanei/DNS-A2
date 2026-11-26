#!/usr/bin/env bash
# End-to-end test suite for E2-2.
#
# Runs the whole story and asserts each stage:
#   1. build the vulnerable binaries
#   2. both exploits WIN against the vulnerable binaries
#   3. the patched binaries pass fix/tests/run_tests.sh (18 assertions)
#   4. both exploits FAIL CLEANLY (non-zero, no traceback) against the patched
#      binaries -- confirming the fixes hold
#
# Usage:  ./test.sh
# Needs:  gcc/cc, make, python3, binutils (nm/objdump), ASLR on (= 2).
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE" || exit 1

FLAG1_VAL='FLAG{local_challenge_1}'
FLAG2_VAL='FLAG{local_challenge_2}'

pass=0; fail=0
ok()  { echo "  PASS: $1"; pass=$((pass+1)); }
bad() { echo "  FAIL: $1"; fail=$((fail+1)); [ -n "${2:-}" ] && { echo "    --- output ---"; printf '%s\n' "$2" | sed 's/^/    /'; }; }

# assert_has  "name" "output" "needle"
assert_has()     { printf '%s' "$2" | grep -qF -- "$3" && ok "$1" || bad "$1 (missing: $3)" "$2"; }
# assert_absent "name" "output" "needle"
assert_absent()  { printf '%s' "$2" | grep -qF -- "$3" && bad "$1 (found forbidden: $3)" "$2" || ok "$1"; }
# assert_rc  "name" want_zero(0|1) got_rc
assert_rc()      { if [ "$2" -eq 0 ]; then [ "$3" -eq 0 ] && ok "$1" || bad "$1 (rc=$3, wanted 0)"
                   else [ "$3" -ne 0 ] && ok "$1" || bad "$1 (rc=$3, wanted non-zero)"; fi; }

echo "=================================================================="
echo "ASLR = $(cat /proc/sys/kernel/randomize_va_space 2>/dev/null || echo '?')  (expect 2)"
echo "=================================================================="

# ---------------------------------------------------------------- stage 1
echo
echo "=================================================================="
echo "1. build vulnerable binaries"
echo "=================================================================="
make clean all >/dev/null 2>&1
[ -x build/challenge1 ] && ok "build challenge1" || bad "build challenge1"
[ -x build/challenge2 ] && ok "build challenge2" || bad "build challenge2"

# ---------------------------------------------------------------- stage 2
echo
echo "=================================================================="
echo "2. exploits WIN against the vulnerable binaries"
echo "=================================================================="
out=$(FLAG1="$FLAG1_VAL" python3 exploit/exploit_challenge1.py 2>&1); rc=$?
assert_has "exploit1 prints the flag" "$out" "WIN $FLAG1_VAL"
assert_rc  "exploit1 exits 0" 0 "$rc"

out=$(FLAG2="$FLAG2_VAL" python3 exploit/exploit_challenge2.py 2>&1); rc=$?
assert_has "exploit2 prints the flag" "$out" "WIN $FLAG2_VAL"
assert_rc  "exploit2 exits 0" 0 "$rc"

# ---------------------------------------------------------------- stage 3
echo
echo "=================================================================="
echo "3. patched binaries pass the fix test suite"
echo "=================================================================="
out=$(./fix/tests/run_tests.sh 2>&1); rc=$?
printf '%s\n' "$out" | sed 's/^/    /'
assert_has "fix suite reports all passed" "$out" "0 failed"
assert_rc  "fix suite exits 0" 0 "$rc"

# ---------------------------------------------------------------- stage 4
echo
echo "=================================================================="
echo "4. exploits FAIL CLEANLY against the patched binaries"
echo "=================================================================="
out=$(TARGET=fix/build/challenge1 FLAG1="$FLAG1_VAL" python3 exploit/exploit_challenge1.py 2>&1); rc=$?
assert_rc     "exploit1 vs patched exits non-zero" 1 "$rc"
assert_absent "exploit1 vs patched does not WIN"    "$out" "WIN $FLAG1_VAL"
assert_has    "exploit1 vs patched reports leak closed" "$out" "leak closed"
assert_absent "exploit1 vs patched has no python traceback" "$out" "Traceback (most recent call last)"

out=$(TARGET=fix/build/challenge2 FLAG2="$FLAG2_VAL" python3 exploit/exploit_challenge2.py 2>&1); rc=$?
assert_rc     "exploit2 vs patched exits non-zero" 1 "$rc"
assert_absent "exploit2 vs patched does not WIN"    "$out" "WIN $FLAG2_VAL"
assert_has    "exploit2 vs patched reports no leak" "$out" "no pointers leaked"
assert_absent "exploit2 vs patched has no python traceback" "$out" "Traceback (most recent call last)"

# ---------------------------------------------------------------- result
echo
echo "=================================================================="
echo "RESULT: $pass passed, $fail failed"
echo "=================================================================="
[ "$fail" -eq 0 ]
