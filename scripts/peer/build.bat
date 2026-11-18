@echo off
rem Build the reference RSSP-2 peer with MSVC.
rem Usage: build.bat [x64|x86]   (default x64)
setlocal
set ROOT=%~dp0..\..
if "%~1"=="" (set OUT=%~dp0build) else (set OUT=%~1)
if not exist "%OUT%" mkdir "%OUT%"
cd /d "%OUT%"

call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1

set INC=/I"%ROOT%\ref_code" /I"%ROOT%\ref_code\common" /I"%ROOT%\ref_code\SFM" /I"%ROOT%\ref_code\CFM" /I"%ROOT%\ref_code\TCP" /I"%ROOT%\ref_code\APP" /I"%ROOT%\ref_code\LoadConfig"
set CFLAGS=/nologo /c /W0 /utf-8 /D_CRT_SECURE_NO_WARNINGS %INC%

if exist *.obj del /q *.obj

for %%f in ("%ROOT%\ref_code\common\*.c" "%ROOT%\ref_code\SFM\*.c" "%ROOT%\ref_code\CFM\*.c" "%ROOT%\ref_code\TCP\*.c" "%ROOT%\ref_code\APP\*.c" "%ROOT%\ref_code\LoadConfig\*.c") do (
    cl %CFLAGS% "%%~f" || exit /b 1
)

cl %CFLAGS% "%ROOT%\scripts\peer\peer.c" || exit /b 1
link /nologo /OUT:peer.exe *.obj ws2_32.lib || exit /b 1

echo Built %OUT%\peer.exe
endlocal
