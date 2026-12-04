# Investigation 019 - Automated reporting tests (Windows PowerShell 5.1)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$repo=Split-Path -Parent $PSScriptRoot
$tool=Join-Path $repo 'reporting\New-SOCMetricsReport.ps1'
$temp=Join-Path $env:TEMP ('SOC019-Test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp -Force | Out-Null
$checks=0
function Assert-Check { param([bool]$Condition,[string]$Description)
    if (-not $Condition) { throw "FAIL: $Description" }
    $script:checks++
    Write-Host "PASS: $Description"
}
try {
    $queue=Join-Path $temp 'queue.csv'; $life=Join-Path $temp 'lifecycle.csv';$out=Join-Path $temp 'out'
    @(
        [pscustomobject]@{CaseID='SOC-018-001';Severity='High';Priority='P2';RequiresReview='True'},
        [pscustomobject]@{CaseID='SOC-018-002';Severity='Medium';Priority='P3';RequiresReview='False'},
        [pscustomobject]@{CaseID='SOC-018-003';Severity='Low';Priority='P4';RequiresReview='True'}
    ) | Export-Csv -LiteralPath $queue -NoTypeInformation
    @(
        [pscustomobject]@{CaseID='SOC-018-001';Status='Closed';CreatedAt='2026-01-01T00:00:00Z';AcknowledgedAt='2026-01-01T00:05:00Z';ResolvedAt='2026-01-01T01:00:00Z';Disposition='Authorized simulation'},
        [pscustomobject]@{CaseID='SOC-018-002';Status='Closed';CreatedAt='2026-01-01T01:00:00+00:00';AcknowledgedAt='2026-01-01T01:15:00+00:00';ResolvedAt='2026-01-01T03:00:00+00:00';Disposition='Benign false positive'},
        [pscustomobject]@{CaseID='SOC-018-003';Status='Open';CreatedAt='2026-01-01T04:00:00Z';AcknowledgedAt='';ResolvedAt='';Disposition='Pending analyst review'}
    ) | Export-Csv -LiteralPath $life -NoTypeInformation
    & $tool -CaseQueue $queue -LifecycleFile $life -OutputDirectory $out
    Assert-Check (Test-Path -LiteralPath (Join-Path $out 'SOC-Metrics-Report.md')) 'Markdown report generated'
    Assert-Check (Test-Path -LiteralPath (Join-Path $out 'SOC-Metrics-Cases.csv')) 'Case metrics CSV generated'
    $summary=Import-Csv (Join-Path $out 'SOC-Metrics-Summary.csv')
    Assert-Check ($summary.TotalCases -eq '3' -and $summary.OpenCases -eq '1' -and $summary.ClosedCases -eq '2') 'Open and closed counts correct'
    Assert-Check ($summary.RequiresReview -eq '2') 'Analyst-review workload preserved'
    Assert-Check ([double]$summary.MTTA_Minutes -eq 10 -and $summary.MTTA_SampleSize -eq '2') 'MTTA average and denominator correct'
    Assert-Check ([double]$summary.MTTR_Minutes -eq 90 -and $summary.MTTR_SampleSize -eq '2') 'MTTR average and denominator correct'
    $report=Get-Content -LiteralPath (Join-Path $out 'SOC-Metrics-Report.md') -Raw
    Assert-Check ($report.Contains('SYNTHETIC TRAINING DATA') -and $report.Contains('Severity distribution')) 'Synthetic notice and severity table present'
    $detail=@(Import-Csv (Join-Path $out 'SOC-Metrics-Cases.csv'))
    Assert-Check ($detail.Count -eq 3 -and $detail[2].MTTR_Minutes -eq '') 'Open case has no MTTR'
    & $tool -CaseQueue $queue -LifecycleFile $life -OutputDirectory $out
    $again=Import-Csv (Join-Path $out 'SOC-Metrics-Summary.csv')
    Assert-Check ($again.MTTA_Minutes -eq $summary.MTTA_Minutes -and $again.MTTR_Minutes -eq $summary.MTTR_Minutes) 'Repeat run produces same metrics'
    $bad=Join-Path $temp 'bad.csv'
    @([pscustomobject]@{CaseID='SOC-018-001';Status='Closed';CreatedAt='2026-01-01T00:00:00Z';AcknowledgedAt='';ResolvedAt='2025-12-31T23:00:00Z';Disposition='Test'}) | Export-Csv -LiteralPath $bad -NoTypeInformation
    $threw=$false
    try { & $tool -CaseQueue $queue -LifecycleFile $bad -OutputDirectory $out 2>$null | Out-Null } catch { $threw=$true }
    Assert-Check $threw 'Mismatched or invalid lifecycle data rejected'
    Write-Host "SOC metrics checks passed: $checks"
}
finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
