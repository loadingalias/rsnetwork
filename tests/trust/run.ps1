# Runs the trust tests on Windows (N510, N515, N528), as an administrator. Each test runs in a process
# of its own, and prints one `CASE <name> <expected> <result>` line:
#
#   1. The tests of `tests/trust.rs`, while the firewall blocks each outbound connection of the test
#      binary. The first case proves the block.
#   2. The distrust test, after the recorded root joins the `Disallowed` store of the user. It must
#      fail in a scratch copy whose reader skips that store.
#   3. The public chain again, after the root left `Disallowed`.
#   4. The tests of the host trust service, after their root joins the `ROOT` store. The refusal of a
#      wrong name must fail in the scratch copy, where Windows alone decides on the name.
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

# Builds the test targets $Names of the tree $Tree in the target directory $Target, blocks the
# outbound connections of each test binary, and gives its path. The default features hold each test.
function Get-Binary([string]$Tree, [string]$Target, [string[]]$Names) {
    $tests = $Names | ForEach-Object { '--test', $_ }
    $messages = cargo test --locked @tests --no-run --target-dir $Target `
        --manifest-path "$Tree/Cargo.toml" --message-format json-render-diagnostics
    if ($LASTEXITCODE) { throw "the build of $Tree failed" }
    $built = $messages | ConvertFrom-Json | Where-Object { $_.executable }
    foreach ($name in $Names) {
        $binary = (Get-Item ($built | Where-Object { $_.target.name -eq $name }).executable).FullName
        $null = New-NetFirewallRule -DisplayName $binary -Program $binary -Direction Outbound -Action Block
        $binary
    }
}

# Runs the test $Test of $Binary. With a text in $Failure, the test must fail with that text.
function Test-Case([string]$Binary, [string]$Test, [string]$Failure) {
    $output = & $Binary --exact $Test --include-ignored | Out-String
    $expected = if ($Failure) { 'fail' } else { 'pass' }
    $result = switch -Regex ($output) {
        '1 passed; 0 failed' { 'pass' }
        '0 passed; 1 failed' { 'fail' }
    }
    "CASE $Test $expected $result"
    if ($result -ne 'pass') { $output }
    if ($result -ne $expected -or -not $output.Contains($Failure)) { $script:missed++ }
}

# Reads a certificate of the tests.
function Get-Certificate([string]$File) {
    [Security.Cryptography.X509Certificates.X509Certificate2]::new("$root/tests/$File")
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
$certificate = Get-Certificate trust/root.pem
$machine = Open-Store Root LocalMachine
$present = $machine.Certificates.Contains($certificate)
"ROOT: $($machine.Certificates.Count) certificates, the recorded root among them: $present"
if (-not $present) { $machine.Add($certificate) }

Set-NetFirewallProfile -All -Enabled True
$binary, $tls, $quic = Get-Binary $root "$scratch/target" trust, tls, quic_handshake
# This test opens a connection to the public server. WSAEACCES is the refusal of the firewall.
Test-Case $binary record_a_public_handshake 'code: 10013'
Test-Case $binary $public
Test-Case $binary $explicit
Test-Case $binary ssl_cert_file_replaces_the_anchors_of_the_system_with_no_fallback
Test-Case $binary ssl_cert_dir_gives_the_files_with_hashed_names

Copy-Item $root "$scratch/wrong" -Recurse
$reader = "$scratch/wrong/src/tls/anchors/windows.rs"
(Get-Content $reader -Raw).Replace('["Disallowed", "ROOT"]', '["ROOT"]') | Set-Content $reader
$name = "$scratch/wrong/src/tls/host_trust.rs"
(Get-Content $name -Raw) -replace '(verify_server_name\(.+\))\?;', 'let _ = $1;' | Set-Content $name
$wrong, $wrongTls = Get-Binary "$scratch/wrong" "$scratch/wrong-target" trust, tls

$denied = Open-Store Disallowed CurrentUser
$denied.Add($certificate)
Test-Case $binary $distrust
Test-Case $binary $explicit
Test-Case $wrong $distrust 'Ok(Some(Windows))'
$denied.Remove($certificate)
Test-Case $binary $public

$machine.Add((Get-Certificate tls/host-ca.der))
$refusals = 'host_trust::the_service_of_the_host_refuses_a_missing_issuer_a_wrong_name_and_an_expired_chain'
Test-Case $tls $refusals
Test-Case $wrongTls $refusals 'left: None'
Test-Case $tls host_trust::a_handshake_waits_for_the_verdict_of_the_host_and_names_its_service
Test-Case $quic host_trust::a_quic_handshake_waits_for_the_verdict_of_the_host_and_names_its_service
# Windows keeps an issuer that it fetched for each later chain, so this case is the last one.
Test-Case $tls host_trust::the_service_fetches_a_missing_issuer_only_with_retrieval_and_under_its_deadline
exit $missed
