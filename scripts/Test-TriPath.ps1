$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
. (Join-Path $PSScriptRoot 'Use-Toolchain.ps1')
& npm.cmd run format:check
if ($LASTEXITCODE -ne 0) { throw 'Formatting failed' }
& npm.cmd run build
if ($LASTEXITCODE -ne 0) { throw 'Frontend build failed' }
& npm.cmd test
if ($LASTEXITCODE -ne 0) { throw 'UI tests failed' }
& cargo fmt --all -- --check
if ($LASTEXITCODE -ne 0) { throw 'Rust formatting failed' }
& cargo clippy --workspace --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) { throw 'Rust static analysis failed' }
& cargo test --workspace
if ($LASTEXITCODE -ne 0) { throw 'Rust tests failed' }
& cargo build -p tripath-desktop --features custom-protocol
if ($LASTEXITCODE -ne 0) { throw 'Native build failed' }
& npm.cmd run test:native
if ($LASTEXITCODE -ne 0) { throw 'Native UI test failed' }
& npm.cmd audit
if ($LASTEXITCODE -ne 0) { throw 'npm audit failed' }
& cargo audit
if ($LASTEXITCODE -ne 0) { throw 'cargo audit failed (install cargo-audit if missing)' }
