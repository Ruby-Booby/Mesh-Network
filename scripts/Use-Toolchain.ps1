# Dot-source this from repository scripts; no system settings are changed.
# The MLS AWS-LC backend uses upstream crate-provided NASM objects on Windows
# when NASM is absent. This is a development build setting, not FIPS validation.
if ($env:OS -eq 'Windows_NT' -and -not $env:AWS_LC_SYS_PREBUILT_NASM -and -not (Get-Command nasm -ErrorAction SilentlyContinue)) {
    $env:AWS_LC_SYS_PREBUILT_NASM = '1'
}
if (Test-Path -LiteralPath '.tools\cargo\bin\cargo.exe') {
    $env:CARGO_HOME = Join-Path $PWD '.tools\cargo'
    $env:RUSTUP_HOME = Join-Path $PWD '.tools\rustup'
    $env:PATH = "$env:CARGO_HOME\bin;$env:PATH"
}
if (-not (Get-Command rc.exe -ErrorAction SilentlyContinue)) {
    $sdkRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    $sdkRc = Get-ChildItem -LiteralPath $sdkRoot -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        ForEach-Object { Join-Path $_.FullName 'x64\rc.exe' } |
        Where-Object { Test-Path -LiteralPath $_ } |
        Select-Object -First 1
    if ($sdkRc) {
        $env:RC = $sdkRc
        $env:PATH = "$(Split-Path $sdkRc -Parent);$env:PATH"
    }
}
