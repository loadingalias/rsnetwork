# Runs the trust tests of `tests/trust.rs` on Windows (N515, N528), as an administrator, in PowerShell
# 7. Each step prints one `CASE <name> <expected> <result>` line:
#
#   1. Each test, in a process of its own, while the firewall blocks each outbound connection of the
#      test binary. The first case proves the block.
#   2. The distrust test, after the recorded root joins the `Disallowed` store of the user. It must
#      fail in a scratch copy whose reader skips that store.
#   3. The public chain again, after the root left `Disallowed`.
#
# It changes the firewall and the certificate stores of the host, so run it only on an ephemeral
# host.
$ErrorActionPreference = 'Stop'
$root = (Get-Item "$PSScriptRoot/../..").FullName
$scratch = Join-Path ([IO.Path]::GetTempPath()) 'trust'
$public = 'the_system_anchors_verify_a_recorded_public_chain'
$explicit = 'explicit_roots_replace_the_anchors_of_the_system'
$distrust = 'a_distrusted_system_root_verifies_no_chain'
$missed = 0

# Builds the tests of the tree $Tree in the target directory $Target, blocks the outbound connections
# of the test binary, and gives its path. The default features hold the reader and each test.
function Get-Binary([string]$Tree, [string]$Target) {
    $messages = cargo test --locked --test trust --no-run --target-dir $Target `
        --manifest-path "$Tree/Cargo.toml" --message-format json-render-diagnostics
    if ($LASTEXITCODE) { throw "the build of $Tree failed" }
    $built = $messages | ConvertFrom-Json | Where-Object { $_.executable -and $_.target.name -eq 'trust' }
    $binary = (Get-Item $built.executable).FullName
    $null = New-NetFirewallRule -DisplayName $binary -Program $binary -Direction Outbound -Action Block
    $binary
}

# Runs the test $Test of $Binary. With a text in $Failure, the test must fail with that text.
function Test-Case([string]$Binary, [string]$Test, [string]$Failure) {
    $output = & $Binary --exact $Test --include-ignored 2>&1 | Out-String
    $expected = if ($Failure) { 'fail' } else { 'pass' }
    $result = switch -Regex ($output) {
        '1 passed; 0 failed' { 'pass' }
        '0 passed; 1 failed' { 'fail' }
    }
    "CASE $Test $expected $result"
    if ($result -ne 'pass') { $output }
    if ($result -ne $expected -or -not $output.Contains($Failure)) { $script:missed++ }
}

# Opens a certificate store for changes.
function Open-Store([string]$Name, [string]$Location) {
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($Name, $Location)
    $store.Open('ReadWrite')
    $store
}

Set-Location $root
Get-CimInstance Win32_OperatingSystem | Format-List Caption, Version, OSArchitecture
rustc -vV

# Windows downloads some roots on demand, so the recorded root can be absent from the local store.
$certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new("$root/tests/trust/root.pem")
$machine = Open-Store Root LocalMachine
$present = $machine.Certificates.Contains($certificate)
"ROOT: $($machine.Certificates.Count) certificates, the recorded root among them: $present"
if (-not $present) { $machine.Add($certificate) }

Set-NetFirewallProfile -All -Enabled True
$binary = Get-Binary $root "$scratch/target"
# This test opens a connection to the public server. WSAEACCES is the refusal of the firewall.
Test-Case $binary record_a_public_handshake 'code: 10013'
Test-Case $binary $public
Test-Case $binary $explicit
Test-Case $binary ssl_cert_file_replaces_the_anchors_of_the_system_with_no_fallback
Test-Case $binary ssl_cert_dir_gives_the_files_with_hashed_names

Copy-Item $root "$scratch/wrong" -Recurse
$reader = "$scratch/wrong/src/tls/anchors/windows.rs"
(Get-Content $reader -Raw).Replace('["Disallowed", "ROOT"]', '["ROOT"]') | Set-Content $reader
$wrong = Get-Binary "$scratch/wrong" "$scratch/wrong-target"

$denied = Open-Store Disallowed CurrentUser
$denied.Add($certificate)
Test-Case $binary $distrust
Test-Case $binary $explicit
Test-Case $wrong $distrust 'Ok(Some(Windows))'
$denied.Remove($certificate)
Test-Case $binary $public
exit $missed
