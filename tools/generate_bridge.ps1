# Regenerates the flutter_rust_bridge v2 glue for WardYou on Windows.
#
# FRB 2.13.0 has a Windows path-normalization quirk: it canonicalizes the
# crate directory to a \\?\-prefixed path but leaves --rust-output unprefixed,
# so `compute_mod_from_rust_path` fails. Passing an explicitly prefixed output
# path keeps the checked-in flutter_rust_bridge.yaml portable.

$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$rustOut = '\\?\' + (Join-Path $root 'rust\src\frb_generated.rs')

Push-Location $root
try {
    flutter_rust_bridge_codegen generate --rust-output $rustOut
}
finally {
    Pop-Location
}
