# GPU/Multi-Core Password Cracker — Build & Run Guide

Five implementations of the same MD5/SHA-1 password cracker (brute-force +
dictionary modes), each using a different parallelization strategy:

| File                | Strategy                           |
|----------------------|-------------------------------------|
| `src/main.c`         | Sequential baseline                 |
| `src/main_omp.c`     | OpenMP (shared-memory threading)    |
| `src/main_pthreads.c`| POSIX Threads (manual shared-memory threading) |
| `src/main_mpi.c`     | Open MPI (distributed-memory, multi-process) |
| `src/main_cuda.cu`   | CUDA (GPU)                          |

All five share the same guessing logic (`index_to_guess` / `ipow`), the same
`md5.c`/`sha1.c` hash implementations, and log results in the same
`results.csv` format, so their numbers are directly comparable.

Every target hash used below is **self-generated** with `make_target.c` —
no real/leaked password hashes are used anywhere in this project.

---

## 0. One-time setup

You need:
- **Visual Studio 2022** with the "Desktop development with C++" workload
  (gives you `cl.exe` and the "x64 Native Tools Command Prompt for VS 2022")
- **MSYS2** (for the pthreads build) — https://www.msys2.org/
- **Microsoft MPI** — runtime **and** SDK, both from
  https://www.microsoft.com/en-us/download/details.aspx?id=105289
- **CUDA Toolkit** matching your GPU (only needed for the CUDA build) —
  https://developer.nvidia.com/cuda-downloads

Run everything below from this project's root folder (the one containing
`include/`, `src/`, and this README).

---

## 1. Self-test (verify the hash functions before trusting anything else)

From the **x64 Native Tools Command Prompt for VS 2022**:

```
cl /Iinclude /O2 /Fe:self_test.exe src\self_test.c src\md5.c src\sha1.c
self_test.exe
```

You should see 8 `[PASS]` lines (4 MD5 + 4 SHA-1 known test vectors) and
"All hash implementations verified correct." If anything fails, stop — fix
that before building any cracker on top of it.

## 2. Generate your own target hashes

```
cl /Iinclude /O2 /Fe:make_target.exe src\make_target.c src\md5.c src\sha1.c
make_target.exe md5 hello
make_target.exe sha1 hello
```

This prints the hash of whatever word you give it. Use these as your
`<target_hash_hex>` arguments below — never a real/found password hash.

---

## 3. Sequential baseline

**Build:** `build_seq.bat` (from the x64 Native Tools Command Prompt)

**Run:**
```
crack_seq.exe md5 <target_hash_hex> brute 1 5 abcdefghijklmnopqrstuvwxyz
crack_seq.exe md5 <target_hash_hex> dict wordlist.txt
```

---

## 4. OpenMP

**Build:** `build_omp.bat`

**Run** (same args, optional trailing `[threads]`):
```
crack_omp.exe md5 <target_hash_hex> brute 1 5 abcdefghijklmnopqrstuvwxyz 8
crack_omp.exe md5 <target_hash_hex> dict wordlist.txt 8
```

---

## 5. POSIX Threads (pthreads)

MSVC's `cl.exe` doesn't ship `pthread.h` at all, so this one is built with
MinGW-w64's `gcc` inside MSYS2 instead (it bundles a real pthreads
implementation, `winpthreads` — no extra library download needed).

**One-time:** open the **"MSYS2 MINGW64"** shell (not the plain MSYS2 shell,
not cmd.exe) and run:
```
pacman -S mingw-w64-x86_64-gcc
```

**Build** (from this project folder, inside that same MINGW64 shell):
```
bash build_pthreads_msys2.sh
```

**Run** (same args/output format as OpenMP, trailing arg is thread count):
```
./crack_pthreads.exe md5 <target_hash_hex> brute 1 5 abcdefghijklmnopqrstuvwxyz 8
./crack_pthreads.exe md5 <target_hash_hex> dict wordlist.txt 8
```

---

## 6. Open MPI

**One-time:** install both Microsoft MPI pieces linked above (the
`.exe` runtime **and** the `.msi` SDK — the SDK is what gives you
`MSMPI_INC`/`MSMPI_LIB64` and the headers/lib to compile against).

**Build:** `build_mpi.bat` (from the x64 Native Tools Command Prompt)

**Run** (process count is set by `-n`, not a program argument):
```
mpiexec -n 4 crack_mpi.exe md5 <target_hash_hex> brute 1 5 abcdefghijklmnopqrstuvwxyz
mpiexec -n 4 crack_mpi.exe md5 <target_hash_hex> dict wordlist.txt
```

---

## 7. CUDA (GPU)

**One-time:** install the CUDA Toolkit.

**Build:** `build_cuda.bat` — **must** be run from the **"x64 Native Tools
Command Prompt for VS 2022"**, not the plain "Developer Command Prompt"
(the 32-bit toolchain there crashes `cudafe++`). If your GPU isn't an RTX
30-series (Ampere, `sm_86`), edit the `-arch=sm_86` flag in `build_cuda.bat`
to match your compute capability.

**Run:**
```
crack_cuda.exe <target_hash_hex> 1 5 abcdefghijklmnopqrstuvwxyz
```
(MD5-only brute-force; see the `--help`/usage text in the program for the
optional chunk-size argument.)

---

## Results

All five log to `results.csv` in the current directory (created
automatically, header written once). Columns:

```
mode,hashtype,param,guesses_tried,elapsed_sec,hashes_per_sec,found,plaintext
```

Run the same target/search-space on each version to get directly comparable
throughput numbers across sequential → OpenMP → pthreads → MPI → CUDA.
