@echo off
REM Run from "x64 Native Tools Command Prompt for VS 2022"
cl /Iinclude /O2 /openmp /Fe:crack_omp.exe src\main_omp.c src\md5.c src\sha1.c
