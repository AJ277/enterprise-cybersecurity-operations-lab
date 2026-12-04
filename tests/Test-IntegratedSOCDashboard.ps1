# Investigation 020 - Offline integration tests using synthetic repository fixtures
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$triage = Join-Path $repo 'triage\New-SOCCases.ps1'
$metrics = Join-Path $repo 'reporting\New-SOCMetricsReport.ps1'
$dashboard = Join-Path $repo 'dashboard\New-IntegratedSOCDashboard.ps1'
$findings = Join-Path $repo 'sample-results\Synthetic-SOC-Findings.csv'
$lifecycle = Join-Path $repo 'sample-results\Synthetic-SOC-Case-Lifecycle.csv'
$testRoot = Join-Path $env:TEMP ('SOC020-Test-' + [guid]::NewGuid().ToString('N'))
$caseDir = Join-Path $testRoot 'cases'
$metricDir = Join-Path $testRoot 'metrics'
$html = Join-Path $testRoot 'Integrated-SOC-Dashboard.html'
$script:passed = 0
function Assert-True {
    param([bool]$Condition, [string]$Label)
    if (-not $Condition) { throw "FAIL: $Label" }
    $script:passed++
    Write-Host "PASS: $Label"
}
try {
    New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
    & $triage -InputFile $findings -OutputDirectory $caseDir
    & $metrics -CaseQueue (Join-Path $caseDir 'SOC-Case-Queue.csv') -LifecycleFile $lifecycle -OutputDirectory $metricDir
    $argsForDashboard = @{
        CaseQueue = (Join-Path $caseDir 'SOC-Case-Queue.csv')
        MetricsSummary = (Join-Path $metricDir 'SOC-Metrics-Summary.csv')
        MetricsCases = (Join-Path $metricDir 'SOC-Metrics-Cases.csv')
        FindingsFile = $findings
        OutputFile = $html
    }
    & $dashboard @argsForDashboard
    Assert-True (Test-Path -LiteralPath $html -PathType Leaf) 'Offline dashboard generated'
    $body = [System.IO.File]::ReadAllText($html)
    Assert-True ($body.Contains('SYNTHETIC TRAINING DATA')) 'Synthetic training notice present'
    Assert-True ($body.Contains('8 cases; Open: 5; Closed: 3') -eq $false -and $body.Contains('Total cases')) 'KPI cards rendered'
    Assert-True ($body.Contains('10 min') -and $body.Contains('40 min')) 'MTTA and MTTR displayed'
    Assert-True ($body.Contains('MTTA sample size: 6') -and $body.Contains('MTTR sample size: 3')) 'Metric denominators displayed'
    $caseRowCount = ([regex]::Matches($body, '<tr data-status=')).Count
    Assert-True ($caseRowCount -eq 8) 'Exactly eight case-queue rows rendered'
    Assert-True ($body.Contains('SOC-018-003') -and $body.Contains('SOC-018-008')) 'Individual case identifiers displayed'
    Assert-True ($body.Contains('data-review=&#39;Yes&#39;') -eq $false -and ([regex]::Matches($body, "data-review='Yes'")).Count -eq 3) 'Exactly three analyst-review flags rendered'
    Assert-True (([regex]::Matches($body, 'data-status=')).Count -eq 8 -and ([regex]::Matches($body, "data-status='Closed'")).Count -eq 3) 'Closed-case status displayed correctly'
    Assert-True ($body.Contains('caseSearch') -and $body.Contains('severityFilter') -and $body.Contains('statusFilter') -and $body.Contains('reviewFilter')) 'Local search and filtering controls included'
    Assert-True ($body.Contains('ATT&amp;CK candidates') -and $body.Contains('Encoded PowerShell command')) 'Finding indicators and ATT&CK references included'
    Assert-True (-not $body.Contains('<script src=') -and -not $body.Contains('http://') -and -not $body.Contains('https://')) 'No external scripts or network links'
    $firstHash = (Get-FileHash -LiteralPath $html -Algorithm SHA256).Hash
    & $dashboard @argsForDashboard
    $secondHash = (Get-FileHash -LiteralPath $html -Algorithm SHA256).Hash
    Assert-True ($firstHash -eq $secondHash) 'Repeated generation produces identical HTML'
    $brokenSummary = Join-Path $testRoot 'Bad-Summary.csv'
    $summaryRecord = Import-Csv -LiteralPath $argsForDashboard.MetricsSummary
    $summaryRecord.TotalCases = '99'
    $summaryRecord | Export-Csv -LiteralPath $brokenSummary -NoTypeInformation -Encoding UTF8
    $rejected = $false
    try { & $dashboard -CaseQueue $argsForDashboard.CaseQueue -MetricsSummary $brokenSummary -MetricsCases $argsForDashboard.MetricsCases -FindingsFile $findings -OutputFile (Join-Path $testRoot 'invalid.html') | Out-Null } catch { $rejected = $true }
    Assert-True $rejected 'Mismatched metrics summary rejected'
    $injectionFile = Join-Path $testRoot 'Injected-Findings.csv'
    $findingRows = @(Import-Csv -LiteralPath $findings)
    $findingRows[0].Indicators = '<img src=x onerror=alert(1)>'
    $findingRows | Export-Csv -LiteralPath $injectionFile -NoTypeInformation -Encoding UTF8
    $safeHtml = Join-Path $testRoot 'escaped.html'
    & $dashboard -CaseQueue $argsForDashboard.CaseQueue -MetricsSummary $argsForDashboard.MetricsSummary -MetricsCases $argsForDashboard.MetricsCases -FindingsFile $injectionFile -OutputFile $safeHtml | Out-Null
    $escapedBody = [System.IO.File]::ReadAllText($safeHtml)
    Assert-True ($escapedBody.Contains('&lt;img src=x onerror=alert(1)&gt;') -and -not $escapedBody.Contains('<img src=x onerror=alert(1)>')) 'Untrusted CSV text HTML-encoded'
    Write-Host "Integrated SOC dashboard checks passed: $script:passed"
}
finally {
    if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
}
