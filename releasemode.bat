@echo off
setlocal

set CSPROJ=NetworkScanner.csproj
set WINUI_CSPROJ=NetworkScanner.WinUIPrototype\NetworkScanner.WinUIPrototype.csproj
set OUTROOT=publish
set REPO=micahp2/NetworkScanner

for /f "usebackq delims=" %%V in (`powershell -NoProfile -Command "(Select-Xml -Path '%CSPROJ%' -XPath '//Project/PropertyGroup/Version/text()').Node.Value"`) do set VERSION=%%V

if not defined VERSION (
  echo [ERROR] Could not read Version from %CSPROJ%
  exit /b 1
)

for /f "usebackq delims=" %%V in (`powershell -NoProfile -Command "(Select-Xml -Path '%WINUI_CSPROJ%' -XPath '//Project/PropertyGroup/Version/text()').Node.Value"`) do set WINUI_VERSION=%%V

if not defined WINUI_VERSION (
  echo [ERROR] Could not read Version from %WINUI_CSPROJ%
  exit /b 1
)

if /I not "%VERSION%"=="%WINUI_VERSION%" (
  echo [ERROR] Version mismatch: WPF=%VERSION% WinUI=%WINUI_VERSION%
  echo         Bump both csproj Version values to the same release number.
  exit /b 1
)

set FD_DIR=%OUTROOT%\framework-dependent-v%VERSION%
set SC_DIR=%OUTROOT%\self-contained-v%VERSION%
set WINUI_DIR=%OUTROOT%\winui-v%VERSION%
set FD_ZIP=%OUTROOT%\NetworkScanner-v%VERSION%-win-x64-requires-dotnet8.zip
set SC_ZIP=%OUTROOT%\NetworkScanner-v%VERSION%-win-x64-standalone.zip
set WINUI_ZIP=%OUTROOT%\NetworkScanner.WinUIPrototype-v%VERSION%-win-x64-standalone.zip

echo === Version: v%VERSION% ===

echo === Building WPF framework-dependent ===
dotnet publish %CSPROJ% -c Release -r win-x64 --self-contained false ^
  -p:PublishSingleFile=true ^
  -p:DebugType=none ^
  -o "%FD_DIR%"
if errorlevel 1 exit /b 1

echo === Building WPF self-contained ===
dotnet publish %CSPROJ% -c Release -r win-x64 --self-contained true ^
  -p:PublishSingleFile=true ^
  -p:EnableCompressionInSingleFile=true ^
  -p:DebugType=none ^
  -o "%SC_DIR%"
if errorlevel 1 exit /b 1

echo === Building WinUI self-contained single-file ===
powershell -NoProfile -Command "Get-Process NetworkScanner.WinUIPrototype -ErrorAction SilentlyContinue | Stop-Process -Force"
if exist "%WINUI_DIR%" rmdir /s /q "%WINUI_DIR%"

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

echo === Zipping output folders ===
if exist "%FD_ZIP%" del "%FD_ZIP%"
if exist "%SC_ZIP%" del "%SC_ZIP%"
if exist "%WINUI_ZIP%" del "%WINUI_ZIP%"

powershell -NoProfile -Command "Compress-Archive -Path '%FD_DIR%\*' -DestinationPath '%FD_ZIP%'"
if errorlevel 1 exit /b 1

powershell -NoProfile -Command "Compress-Archive -Path '%SC_DIR%\*' -DestinationPath '%SC_ZIP%'"
if errorlevel 1 exit /b 1

powershell -NoProfile -Command "Compress-Archive -Path '%WINUI_DIR%\*' -DestinationPath '%WINUI_ZIP%'"
if errorlevel 1 exit /b 1

echo === Artifacts ===
echo   %CD%\%FD_ZIP%
echo   %CD%\%SC_ZIP%
echo   %CD%\%WINUI_ZIP%

echo === Creating GitHub release via gh (if available) ===
where gh >nul 2>nul
if errorlevel 1 (
  echo [WARN] gh not found in PATH. Create release manually:
  echo        https://github.com/%REPO%/releases/new?tag=v%VERSION%^&title=v%VERSION%
  exit /b 0
)

gh release create v%VERSION% ^
  "%SC_ZIP%" ^
  "%FD_ZIP%" ^
  "%WINUI_ZIP%" ^
  --title "v%VERSION%" ^
  --notes "See README and changelog for release notes." ^
  --repo %REPO%

if errorlevel 1 (
  echo [ERROR] gh release create failed.
  exit /b 1
)

echo === Done ===
