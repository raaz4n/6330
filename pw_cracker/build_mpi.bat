@echo off
REM Requires Microsoft MPI installed: the runtime (MSMpiSetup.exe) AND the
REM SDK (msmpisdk.msi), both from:
REM   https://www.microsoft.com/en-us/download/details.aspx?id=105289
REM Run from "x64 Native Tools Command Prompt for VS 2022".
REM MSMPI_INC and MSMPI_LIB64 are set automatically by the SDK installer.
REM Both end in a trailing backslash, and a backslash directly before a
REM closing quote escapes the quote instead of ending it, which corrupts
REM the rest of the command line -- the trailing "." below is a no-op
REM path segment that keeps the quote intact.
cl /I"%MSMPI_INC%." /Iinclude /O2 /Fe:crack_mpi.exe src\main_mpi.c src\md5.c src\sha1.c /link "%MSMPI_LIB64%\msmpi.lib"
