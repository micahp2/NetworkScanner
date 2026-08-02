@echo off
setlocal

set WINUI_CSPROJ=NetworkScanner.WinUIPrototype\NetworkScanner.WinUIPrototype.csproj
set OUTROOT=publish
set REPO=micahp2/NetworkScanner

for /f "usebackq delims=" %%V in (`powershell -NoProfile -Command "(Select-Xml -Path '%WINUI_CSPROJ%' -XPath '//Project/PropertyGroup/Version/text()').Node.Value"`) do set VERSION=%%V

if not defined VERSION (
  echo [ERROR] Could not read Version from %WINUI_CSPROJ%
  exit /b 1
)

set WINUI_DIR=%OUTROOT%\winui-v%VERSION%
set WINUI_ZIP=%OUTROOT%\NetworkScanner.WinUIPrototype-v%VERSION%-win-x64-standalone.zip

echo === Version: v%VERSION% ===

powershell -NoProfile -Command "Get-Process NetworkScanner.WinUIPrototype -ErrorAction SilentlyContinue | Stop-Process -Force"

rem PublishSingleFile is sensitive to stale obj/bin state left behind by a
rem prior plain "dotnet build" or a differently-configured publish - the
rem bundler can silently fall back to dumping loose/unbundled files instead
rem of a real single-file exe, and the app still "builds" but crashes on
rem launch (COMException/ClassFactory). Wipe bin/obj before publishing so
rem it starts from a truly clean intermediate state.

echo === Building WinUI self-contained single-file ===
if exist "%WINUI_DIR%" rmdir /s /q "%WINUI_DIR%"
if exist "NetworkScanner.WinUIPrototype\bin" rmdir /s /q "NetworkScanner.WinUIPrototype\bin"
if exist "NetworkScanner.WinUIPrototype\obj" rmdir /s /q "NetworkScanner.WinUIPrototype\obj"

dotnet publish %WINUI_CSPROJ% -c Release -r win-x64 ^
  /p:SelfContained=true ^
  /p:WindowsAppSDKSelfContained=true ^
  /p:WindowsPackageType=None ^
  /p:PublishSingleFile=true ^
  /p:IncludeAllContentForSelfExtract=true ^
  /p:IncludeNativeLibrariesForSelfExtract=true ^
  /p:EnableCompressionInSingleFile=true ^
  /p:DebugType=none ^
  -o "%WINUI_DIR%"
if errorlevel 1 exit /b 1

rem A correct single-file publish produces exactly one file. If it doesn't,
rem the bundle step lost the race above.
for /f %%N in ('powershell -NoProfile -Command "(Get-ChildItem '%WINUI_DIR%' -File).Count"') do set WINUI_FILE_COUNT=%%N
if not "%WINUI_FILE_COUNT%"=="1" (
  echo [ERROR] WinUI single-file publish produced %WINUI_FILE_COUNT% files instead of 1.
  exit /b 1
)
powershell -NoProfile -Command "$p = Start-Process -FilePath '%WINUI_DIR%\NetworkScanner.WinUIPrototype.exe' -PassThru; Start-Sleep -Seconds 3; if ($p.HasExited) { Write-Host \"[ERROR] WinUI build exited immediately (code $($p.ExitCode))\"; exit 1 } else { Stop-Process -Id $p.Id -Force; exit 0 }"
if errorlevel 1 exit /b 1

echo === Zipping output folder ===
if exist "%WINUI_ZIP%" del "%WINUI_ZIP%"

powershell -NoProfile -Command "Compress-Archive -Path '%WINUI_DIR%\*' -DestinationPath '%WINUI_ZIP%'"
if errorlevel 1 exit /b 1

echo === Artifacts ===
echo   %CD%\%WINUI_ZIP%

echo === Creating GitHub release via gh (if available) ===
where gh >nul 2>nul
if errorlevel 1 (
  echo [WARN] gh not found in PATH. Create release manually:
  echo        https://github.com/%REPO%/releases/new?tag=v%VERSION%^&title=v%VERSION%
  exit /b 0
)

gh release create v%VERSION% ^
  "%WINUI_ZIP%" ^
  --title "v%VERSION%" ^
  --notes "See README and changelog for release notes." ^
  --repo %REPO%

if errorlevel 1 (
  echo [ERROR] gh release create failed.
  exit /b 1
)

echo === Done ===
exit /b 0
