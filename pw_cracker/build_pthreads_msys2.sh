#!/bin/bash
# Run this inside the "MSYS2 MINGW64" shell (NOT cmd.exe, NOT the MSYS2
# plain shell -- it must be the MINGW64 one so you get a native Windows
# 64-bit build). MSVC's cl.exe does not ship pthread.h/pthread lib at all,
# but MinGW-w64's gcc bundles winpthreads, a real pthreads implementation,
# so no extra library install is needed beyond MSYS2 + its gcc package:
#
#   pacman -S mingw-w64-x86_64-gcc
#
# Then from this project's folder, inside that MINGW64 shell:
#   bash build_pthreads_msys2.sh
gcc -Iinclude -O2 -Wall -o crack_pthreads.exe src/main_pthreads.c src/md5.c src/sha1.c -lpthread
