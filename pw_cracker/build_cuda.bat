@echo off
REM Run from "x64 Native Tools Command Prompt for VS 2022" (NOT the plain
REM "Developer Command Prompt" -- that one uses the 32-bit toolchain and
REM cudafe++ will crash with an access violation).
REM
REM -arch=sm_86 targets the RTX 3070 Ti (Ampere, compute capability 8.6)
REM directly, which avoids a PTX-JIT "unsupported toolchain" error when the
REM installed driver is older than the CUDA Toolkit used to compile.
REM If you are on a different GPU, change sm_86 to match its compute
REM capability.
nvcc -arch=sm_86 -o crack_cuda.exe src\main_cuda.cu
