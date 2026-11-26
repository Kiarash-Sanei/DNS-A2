#!/usr/bin/env bash
# Tests for the E2-1 targets.
#
# For each target: (a) confirm the memory protections the attack relies on are
# in the expected state (executable vs. non-executable stack), and (b) fire the
# matching exploit end-to-end and confirm it spawns a working shell.
#
# The exploits finish with os.execvpe() into a shell that reads its commands
# from stdin, so each test pipes in `id; echo <marker>; exit` and greps the
# combined output for the marker. A target is "pwned" iff the marker appears
# (i.e. the hijacked control flow actually ran our shell commands).
#
# By default the tests run against the non-setuid binaries in build/, which
# proves the control-flow hijack as the invoking user. Run the script as root
# (e.g. `sudo ./test.sh`) and it will additionally `make install` the setuid
# copies into /tmp and verify the privilege escalation to uid=0(root).
#
# Usage:  ./test.sh            # build/ binaries; proves the hijack as you
#         sudo ./test.sh       # also installs setuid copies and proves root
# Builds build/target{1,2,3} via `make` if they are missing.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
BUILD="$HERE/build"
MARKER="__E2_1_PWNED__"

pass=0; fail=0
ok()   { echo "  PASS: $1"; pass=$((pass+1)); }
bad()  { echo "  FAIL: $1"; fail=$((fail+1)); }
check(){ # check "name" "haystack" "needle"
    if printf '%s' "$2" | grep -qF -- "$3"; then ok "$1"; else bad "$1 (missing: $3)"; echo "    --- output ---"; printf '%s\n' "$2" | sed 's/^/    /'; fi
}
check_absent(){ # check_absent "name" "haystack" "needle"
    if printf '%s' "$2" | grep -qF -- "$3"; then bad "$1 (found forbidden: $3)"; echo "    --- output ---"; printf '%s\n' "$2" | sed 's/^/    /'; else ok "$1"; fi
}

# stack_flag <binary>  ->  echoes the GNU_STACK permission field (e.g. RWE / RW)
stack_flag(){ readelf -lW "$1" 2>/dev/null | awk '/GNU_STACK/{print $(NF-1); exit}'; }

# run_exploit <script-name> <target-path>  ->  echoes the exploit's combined
# output after driving its spawned shell with `id; echo MARKER; exit`.
# Note: the ret2system chain in target3 segfaults *after* the shell exits, so we
# deliberately ignore the exit status and judge success only by the marker.
run_exploit(){
    printf 'id; echo %s; exit\n' "$MARKER" \
        | TARGET="$2" timeout 90 python3 "$HERE/exploit/$1" 2>&1
}

# -- build ------------------------------------------------------------------
make -C "$HERE" >/dev/null || { echo "build failed"; exit 2; }

echo "=================================================================="
echo "target1  (unbounded strcpy -> shellcode on an executable stack)"
echo "=================================================================="
# The attack injects shellcode onto the stack and jumps to it, so the stack
# MUST be executable (built with -z execstack).
check "T1.0 stack is executable (RWE, -z execstack)" "$(stack_flag "$BUILD/target1")" "RWE"
out=$(run_exploit exploit_target1.py "$BUILD/target1")
check "T1.1 exploit spawns a shell (marker seen)" "$out" "$MARKER"
check "T1.1 shell ran id (uid= line present)"     "$out" "uid="
check "T1.1 sweep located a landing address"      "$out" "landed return address"

echo
echo "=================================================================="
echo "target2  (off-by-one -> single-byte partial return-address overwrite)"
echo "=================================================================="
# One-byte overwrite redirects into main()'s hidden system(\"/bin/sh\"); this
# relies on fixed addresses, so the stack is still RWE here but NX is irrelevant.
out=$(run_exploit exploit_target2.py "$BUILD/target2")
check "T2.1 exploit spawns a shell (marker seen)"     "$out" "$MARKER"
check "T2.1 shell ran id (uid= line present)"         "$out" "uid="
check "T2.1 only the low byte is overwritten"         "$out" "overwriting return LSB"
check_absent "T2.1 addresses did not differ >1 byte"  "$out" "differ by more than one byte"

echo
echo "=================================================================="
echo "target3  (unbounded memcpy under NX -> ROP: ret2system)"
echo "=================================================================="
# NX is ON here (-z noexecstack): stack is RW, not RWE. Shellcode on the stack
# would fault, which is why this target needs a ROP chain instead.
check "T3.0 stack is non-executable (RW, NX on)" "$(stack_flag "$BUILD/target3")" "RW"
out=$(run_exploit exploit_target3.py "$BUILD/target3")
check "T3.1 exploit spawns a shell (marker seen)" "$out" "$MARKER"
check "T3.1 shell ran id (uid= line present)"     "$out" "uid="
check "T3.1 ROP chain was built"                  "$out" "ROP chain"

# -- optional: setuid-root escalation (only when we can install as root) ----
echo
echo "=================================================================="
echo "setuid-root escalation  (requires root; installs /tmp/target{1,2,3})"
echo "=================================================================="
if [ "$(id -u)" -eq 0 ]; then
    if make -C "$HERE" install >/dev/null; then
        for n in 1 2 3; do
            out=$(run_exploit "exploit_target${n}.py" "/tmp/target${n}")
            check "R${n} target${n} setuid shell is root (uid=0)" "$out" "uid=0(root)"
            check "R${n} target${n} marker seen"                  "$out" "$MARKER"
        done
        rm -f /tmp/target1 /tmp/target2 /tmp/target3
        echo "  (cleaned up /tmp/target{1,2,3})"
    else
        echo "  SKIP: 'make install' failed; cannot test setuid escalation"
    fi
else
    echo "  SKIP: not root. Re-run as 'sudo ./test.sh' to prove the uid=0 escalation."
fi

echo
echo "=================================================================="
echo "RESULT: $pass passed, $fail failed"
echo "=================================================================="
[ "$fail" -eq 0 ]
