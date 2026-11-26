# Homework 2 — Exploiting and Fixing Memory Vulnerabilities

Course: Data and Network Security · Sharif University of Technology.

This submission has two parts:

- **Part 1 (`E2-1/`)** — write exploits that obtain a **root shell** against three
  setuid-root binaries (`target1`, `target2`, `target3`).
- **Part 2 (`E2-2/`)** — chain **two** vulnerabilities per challenge to print a flag
  (`challenge1`, `challenge2`), then **patch** both bugs while keeping valid input
  working, with tests.

Every exploit **derives all addresses from the binary at runtime** (via
`nm`/`objdump`, a cyclic-pattern/sweep, or an info leak) and reads flags from the
environment — nothing is hard-coded, so the exploits survive a rebuild.

## Reference environment

The reference binaries and the expected stack layout were checked on:

- Linux x86-64, Debian 13, GCC 14.2.0, glibc 2.41
- ASLR enabled: `/proc/sys/kernel/randomize_va_space` is `2`

Use a Linux x86-64 VM. Compiler/optimization changes can shift stack addresses;
the exploits re-derive them, but Part 1 targets assume the reference build flags.

## Dependencies

- `gcc`/`cc`, `make`, `binutils` (`nm`, `objdump`, `readelf`), `gdb` (optional, for
  the cyclic-offset derivation)
- `setarch` (util-linux) — Part 1 `target1` only (`ADDR_NO_RANDOMIZE`)
- Python 3 (standard library only — **no pwntools required**)
- For the report only: `xelatex` + `xepersian`
  (Debian: `texlive-xetex texlive-lang-arabic texlive-latex-extra`)

## Repository layout

```
.
├── E2-1/                         # Part 1: root-shell exploits
│   ├── target1.c target2.c target3.c gadgets.S  Makefile
│   ├── exploit/
│   │   ├── exploit_target1.py / .md   # stack smash + shellcode (execstack)
│   │   ├── exploit_target2.py / .md   # off-by-one, 1-byte partial overwrite
│   │   └── exploit_target3.py / .md   # ROP under NX
│   └── test.sh                        # builds + fires all 3 exploits (12 assertions)
├── E2-2/                         # Part 2: chained bugs + fixes
│   ├── src/challenge1.c src/challenge2.c   Makefile  examples/
│   ├── exploit/
│   │   ├── exploit_challenge1.py / .md  # ptr-leak + integer-overflow (pkgview)
│   │   └── exploit_challenge2.py / .md  # format string + off-by-one (minish)
│   ├── fix/
│   │   ├── src/challenge1.c src/challenge2.c   # patched sources
│   │   ├── challenge1.patch challenge2.patch   # unified diffs (apply with -p0)
│   │   └── tests/run_tests.sh                  # 4 tests/challenge (18 assertions)
│   ├── test.sh                      # end-to-end: exploits WIN -> fix -> exploits fail
│   └── README.md                 # Part-2-specific notes
├── report/                       # single Persian report (XeLaTeX template)
│   ├── report.tex  run.sh  fonts/  images/
│   └── report.pdf                # compiled
└── README.md                     # this file
```

## Part 1 — build and run (`E2-1/`)

```sh
cd E2-1
make clean all            # -> build/target1, build/target2, build/target3
# (optional, in a throwaway VM) install setuid-root copies in /tmp:
# sudo make install

python3 exploit/exploit_target1.py   # sweeps under setarch -R, drops a shell
python3 exploit/exploit_target2.py   # single-byte partial overwrite -> hidden shell
python3 exploit/exploit_target3.py   # ROP system("/bin/sh")
```

Against the plain `build/` binaries you get a shell as your own user (proving the
control-flow hijack). Against the `make install`'d `/tmp/targetN` (mode 4755,
owned by root) the same shell is **root**, because each `main` calls `setuid(0)`
before the vulnerable function.

| Target | Technique | Key protection bypassed |
|---|---|---|
| `target1` | stack overflow + NOP sled + injected shellcode; ASLR off via `setarch -R` | executable stack, no canary |
| `target2` | off-by-one → 1-byte partial overwrite of the return LSB → hidden `system("/bin/sh")` | no canary, non-PIE (same-page target) |
| `target3` | ROP: `pop rdi` → `&"/bin/sh"` → alignment `ret` → `system@plt` | NX stack, no canary, non-PIE |

Per-target writeups (cause, offsets, payload layout, viva answers) are in
`E2-1/exploit/*.md`.

### Tests

```sh
cd E2-1
./test.sh            # builds, checks each target's stack flags, fires all 3 exploits (12 assertions)
sudo ./test.sh       # additionally installs the setuid copies and proves the uid=0(root) escalation
```

Each exploit ends in a shell; the script drives it with `id; echo <marker>; exit`
and passes a target iff the marker appears (target3's ret2system chain segfaults
*after* the shell exits, so success is judged by the marker, not the exit code).

## Part 2 — build and run (`E2-2/`)

```sh
cd E2-2
make clean all            # -> build/challenge1, build/challenge2

FLAG1='FLAG{local_challenge_1}' python3 exploit/exploit_challenge1.py
FLAG2='FLAG{local_challenge_2}' python3 exploit/exploit_challenge2.py
```

Each exploit prints the addresses it derived, then `WIN <flag>`. The grading
environment supplies its own `FLAG1`/`FLAG2`.

| Challenge | Bug 1 (leak) | Bug 2 (control) |
|---|---|---|
| `challenge1` (pkgview) | function-pointer disclosure in the preview | integer overflow → buffer overflow of `output_cb` → `win_output` |
| `challenge2` (minish) | `printf` format string in `echo` | off-by-one `alias` index → overwrite `default_handler` → `win_handler` |

Both bugs are required: the leak supplies the (ASLR-randomized) address the
overwrite must write. Point an exploit at another binary with
`TARGET=path/to/binary`.

### Fixes and tests

Patched sources live in `E2-2/fix/src/`; unified diffs apply from `E2-2/`:

```sh
cd E2-2
./test.sh                    # end-to-end: exploits WIN -> apply fixes -> exploits fail cleanly

# ...or apply the diffs and run just the patched-binary suite:
patch -p0 < fix/challenge1.patch
patch -p0 < fix/challenge2.patch
./fix/tests/run_tests.sh     # builds patched binaries, 18 assertions, all green
```

Why each exploit then fails:

- **challenge1** — the preview dumps only `work_buf` (256 bytes), never
  `output_cb`, so there is no leak; `flatten` accumulates in `size_t` and bounds
  every copy, so the `2³²` wrap can't bypass the `> 256` guard.
- **challenge2** — `echo` uses `printf("%s\n", args)`, so `%p` leaks nothing; the
  index check is `< MAX_ALIASES`, so index 8 is rejected and `default_handler`
  can't be overwritten.

Valid inputs still behave exactly as before (normal listing/flatten; `echo`,
`alias` at indices 0–7 including full 16-byte names, `help`, `quit`).

## Report

A single Persian report answering every question (cause, run assumptions,
offsets/computed addresses, payload layouts, and the per-part questions, plus the
fix rationale and test summary) is in `report/`:

```sh
cd report
./run.sh report.tex          # -> report.pdf  (needs xelatex + xepersian)
```

The compiled `report/report.pdf` is included.

## Safety note

Run and test only the programs in this assignment, inside a VM. The Part 1
binaries are intentionally vulnerable and are installed setuid-root only for the
exercise — do not run them on a production system.
