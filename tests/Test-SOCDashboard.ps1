# Investigation 016 - Dashboard regression test (synthetic data only)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $root 'dashboard\New-SOCDashboard.ps1'
$csv = Join-Path $root 'sample-results\Synthetic-SOC-Findings.csv'
$dest = Join-Path $env:TEMP 'CybersecurityLabTests\Investigation016-Dashboard.html'

$testRows = @(Import-Csv -LiteralPath $csv)
if ($testRows.Count -ne 8) { throw "FAIL: Expected 8 synthetic records, got $($testRows.Count)" }

& $scriptPath -InputFile $csv -OutputFile $dest
if (-not (Test-Path -LiteralPath $dest)) { throw 'FAIL: HTML dashboard not created' }

$html = Get-Content -LiteralPath $dest -Raw
$checks = @(
    @{ Name = 'Synthetic data notice'; Pass = $html.Contains('SYNTHETIC TRAINING DATA') }
    @{ Name = 'Total count'; Pass = $html.Contains('8 synthetic records') }
    @{ Name = 'All case rows'; Pass = (($testRows | Where-Object { -not $html.Contains($_.CaseId) }).Count -eq 0) }
    @{ Name = 'High severity count'; Pass = $html.Contains('High</span><span>2 / 8') }
    @{ Name = 'ATT&CK technique'; Pass = $html.Contains('T1027.010') }
    @{ Name = 'Table rendered'; Pass = $html.Contains('<table>') }
)
foreach ($check in $checks) {
    if (-not $check.Pass) { throw "FAIL: $($check.Name)" }
    Write-Host "PASS: $($check.Name)"
}
Write-Host "Dashboard checks passed: $($checks.Count)"
