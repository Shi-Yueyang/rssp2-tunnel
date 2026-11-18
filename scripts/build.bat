@echo off
rem Build every component into build\.
rem Usage: scripts\build.bat
setlocal
cd /d "%~dp0.."
if not exist "build" mkdir "build"
set OUTDIR=%CD%\build

echo [1/5] rssp2d (native)
go build -o "%OUTDIR%\rssp2d.exe" ".\cmd\rssp2d"
if errorlevel 1 exit /b 1

echo [2/5] rssp2d (windows linux x amd64 arm64)
set "CGO_ENABLED=0"
set "GOOS=windows"
set "GOARCH=amd64"
go build -o "%OUTDIR%\rssp2d-windows-amd64.exe" ".\cmd\rssp2d"
if errorlevel 1 exit /b 1
set "GOARCH=arm64"
go build -o "%OUTDIR%\rssp2d-windows-arm64.exe" ".\cmd\rssp2d"
if errorlevel 1 exit /b 1
set "GOOS=linux"
set "GOARCH=amd64"
go build -o "%OUTDIR%\rssp2d-linux-amd64" ".\cmd\rssp2d"
if errorlevel 1 exit /b 1
set "GOARCH=arm64"
go build -o "%OUTDIR%\rssp2d-linux-arm64" ".\cmd\rssp2d"
if errorlevel 1 exit /b 1
set "GOOS="
set "GOARCH="
set "CGO_ENABLED="

echo [3/5] peer harness
call "scripts\peer\build.bat" "%OUTDIR%\peer-obj"
if errorlevel 1 exit /b 1
copy /y "%OUTDIR%\peer-obj\peer.exe" "%OUTDIR%\peer.exe" >nul
if errorlevel 1 exit /b 1

echo [4/5] faultproxy
pushd "scripts\e2e\faultproxy"
go build -o "%OUTDIR%\faultproxy.exe" .
set RC=%ERRORLEVEL%
popd
if not "%RC%"=="0" exit /b %RC%

echo [5/5] stream
pushd "scripts\e2e\stream"
go build -o "%OUTDIR%\stream.exe" .
set RC=%ERRORLEVEL%
popd
if not "%RC%"=="0" exit /b %RC%

echo.
echo Built into build\:
dir /b "build"
endlocal
