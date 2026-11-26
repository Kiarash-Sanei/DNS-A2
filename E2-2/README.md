# E2-2 — vulnerability chaining and patching

Two PIE+ASLR challenges, each with **two** vulnerabilities that must be
**chained** to print a flag, plus a patched version of each that keeps valid
inputs working.

| Challenge | Program | Bug 1 (leak) | Bug 2 (control) | Flag env |
|---|---|---|---|---|
| 1 | `pkgview`  | function-pointer disclosure in the preview | integer overflow → buffer overflow of `output_cb` | `FLAG1` |
| 2 | `minish`   | `printf` format string in `echo`          | off-by-one index in `alias` → overwrite `default_handler` | `FLAG2` |

## Dependencies

- Linux x86-64, `gcc`/`cc`, `make`
- Python 3 (standard library only — no pwntools required)
- `binutils` (`nm`, `objdump`) — the exploits re-derive all addresses from the
  binaries at runtime, so they survive a rebuild
- ASLR enabled (`/proc/sys/kernel/randomize_va_space = 2`); both exploits defeat
  it with their leak, no `setarch` needed

## Build

```sh
cd E2-2
make clean all          # -> build/challenge1, build/challenge2
```

## Run the exploits

```sh
FLAG1='FLAG{local_challenge_1}' python3 exploit/exploit_challenge1.py
FLAG2='FLAG{local_challenge_2}' python3 exploit/exploit_challenge2.py
```

Each prints the derived addresses, then `WIN <flag>`. In the grading
environment the flags come from the real `FLAG1`/`FLAG2` values; nothing is
hard-coded. To point an exploit at a different binary (e.g. the patched one):

```sh
TARGET=fix/build/challenge1 FLAG1='FLAG{x}' python3 exploit/exploit_challenge1.py
```

Against a patched binary each exploit exits cleanly (non-zero) with a diagnostic
instead of `WIN` — e.g. challenge1 reports `leak closed: preview is only 256
bytes` and challenge2 reports `no pointers leaked (format string failed)` —
confirming the fix holds.

Per-exploit writeups (cause, offsets, payload layout, answers to the spec
questions) are in `exploit/exploit_challenge1.md` and
`exploit/exploit_challenge2.md`.

## Fixes

Patched sources: `fix/src/challenge1.c`, `fix/src/challenge2.c`.
Unified diffs: `fix/challenge1.patch`, `fix/challenge2.patch` (apply from
`E2-2/` with `patch -p0 < fix/challenge1.patch`, etc.).

What changed and **why each exploit then fails**:

- **challenge1**
  - *Leak:* the preview now dumps only `work_buf` (256 bytes), never the
    `output_cb` pointer → no base leak → the attacker cannot compute
    `&win_output` under ASLR.
  - *Overflow:* `flatten` accumulates in a `size_t` (no 32-bit wrap) and bounds
    each copy against the remaining buffer → the `2³²`-wrap trick no longer
    bypasses the `> 256` guard, so `output_cb` is never overwritten.
- **challenge2**
  - *Format string:* `cmd_echo` uses `printf("%s\n", args)` → `echo %p` prints
    the literal text, leaking nothing.
  - *Off-by-one:* the index check is `index < MAX_ALIASES` → index 8 is rejected,
    so `default_handler` can never be overwritten.

Valid inputs still behave exactly as before (normal listing/flatten; `echo`,
`alias` at indices 0..7 including full 16-byte names, `help`, `quit`).

## Tests

End-to-end (build → exploits WIN → fixes pass → exploits fail cleanly):

```sh
./test.sh
```

Asserts every stage: both exploits WIN against the vulnerable binaries, the fix
suite passes, and both exploits then fail cleanly (non-zero, no traceback)
against the patched binaries.

Patched binaries only:

```sh
./fix/tests/run_tests.sh
```

Builds the patched binaries and runs **4 tests per challenge** covering valid
input, error states, and confirmation that each half of the exploit is now
blocked (18 assertions total).
