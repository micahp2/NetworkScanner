# Build & Safety Runbook (PM-Friendly)

This repo ships a single app:

- **WinUI 3:** `NetworkScanner.WinUIPrototype/NetworkScanner.WinUIPrototype.csproj`

(The legacy WPF app was retired — WinUI has feature parity or better and the same OS-compatibility floor, so there's no reason to maintain two UI stacks.)

## Quick usage

From repo root:

- Build: `./scripts/build-safe.ps1`
- Or directly: `dotnet build networkscanner.sln`

## If the build fails

1. Verify SDK:
   - `dotnet --version` (expected .NET 8.x)
2. Re-run:
   - `./scripts/build-safe.ps1`
3. If you see Appx/Pri task errors, verify Visual Studio Build Tools WinUI/MSIX components are installed.

## Release policy

- Single channel: **WinUI**, self-contained single-file.

## Release-safe script

- `./scripts/release-safe.ps1` — builds WinUI, fails the script if it fails. Nothing else to configure.

## Cutting a release

`releasemode.bat` publishes the self-contained single-file WinUI build, verifies it (file-count sanity check + a launch smoke-test), zips it, and creates a GitHub release via `gh` if available.

## WinUI quality-of-life

- Window placement persistence: WinUI restores last size/position between launches.
