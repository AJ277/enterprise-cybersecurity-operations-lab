# Investigation 018 regression tests. Uses temporary synthetic data only.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $projectRoot 'triage\New-SOCCases.ps1'
if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) { throw "Missing case generator: $scriptPath" }

$testRoot = Join-Path $env:TEMP ('SOC018-Test-' + [guid]::NewGuid().ToString('N'))
$input = Join-Path $testRoot 'findings.csv'
$output = Join-Path $testRoot 'cases'
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null

function Assert-True {
    param([bool]$Condition,[string]$Description)
    if (-not $Condition) { throw "FAIL: $Description" }
    Write-Host "PASS: $Description"
}

try {
    @(
        [pscustomobject]@{ FindingID='F-01'; Title='Encoded PowerShell'; Severity='High'; RequiresReview='True'; Host='DC01'; EventID='1'; TechniqueID='T1059.001' },
        [pscustomobject]@{ FindingID='F-02'; Title='Benign training event'; Severity='Low'; RequiresReview='False'; Host='DC01'; EventID='4104'; TechniqueID='T1059.001' },
        [pscustomobject]@{ FindingID='F-03'; Title='Group membership'; Severity='Medium'; RequiresReview='Yes'; Host='DC01'; EventID='4728'; TechniqueID='' }
    ) | Export-Csv -LiteralPath $input -NoTypeInformation -Encoding UTF8

    & $scriptPath -InputFile $input -OutputDirectory $output
    $queueFile = Join-Path $output 'SOC-Case-Queue.csv'
    Assert-True (Test-Path -LiteralPath $queueFile) 'Case queue generated'
    $cases = @(Import-Csv -LiteralPath $queueFile)
    Assert-True ($cases.Count -eq 3) 'All three cases created'
    Assert-True (@($cases | Where-Object { $_.Severity -eq 'High' }).Count -eq 1) 'High severity counted'
    Assert-True (@($cases | Where-Object { $_.RequiresReview -eq 'True' }).Count -eq 2) 'Analyst review queue identified'
    Assert-True ($cases[0].CaseID -eq 'SOC-018-001' -and $cases[2].CaseID -eq 'SOC-018-003') 'Deterministic case IDs'
    Assert-True (@(Get-ChildItem -LiteralPath $output -Filter 'SOC-018-*.md').Count -eq 3) 'Individual Markdown cases generated'
    $first = [System.IO.File]::ReadAllText((Join-Path $output 'SOC-018-001.md'))
    Assert-True ($first.Contains('SYNTHETIC TRAINING DATA') -and $first.Contains('Not determined')) 'Synthetic notice and open disposition present'

    & $scriptPath -InputFile $input -OutputDirectory $output
    Assert-True (@(Import-Csv -LiteralPath $queueFile).Count -eq 3) 'Rerun preserves case count'
    

# Regression test: preserve the AnalystDisposition review status
$sourceCsv = Join-Path (Split-Path -Parent $PSScriptRoot) 'sample-results\Synthetic-SOC-Findings.csv'
$caseQueue = Join-Path $env:TEMP 'Investigation018-SOC-Cases\SOC-Case-Queue.csv'

if (-not (Test-Path $sourceCsv) -or -not (Test-Path $caseQueue)) {
    throw 'Regression test failed: Source CSV or generated case queue is missing.'
}

$sourceRows = @(Import-Csv $sourceCsv)
$caseRows = @(Import-Csv $caseQueue)

$expectedReviewCount = @(
    $sourceRows | Where-Object {
        $_.AnalystDisposition -match '(?i)requires?\s+analyst\s+review'
    }
).Count

$actualReviewCount = @(
    $caseRows | Where-Object { $_.RequiresReview -eq 'True' }
).Count

if ($expectedReviewCount -ne 3 -or $actualReviewCount -ne $expectedReviewCount) {
    throw "Regression test failed: Expected $expectedReviewCount review cases, found $actualReviewCount."
}

Write-Host 'PASS: AnalystDisposition review status preserved'
Write-Host 'SOC case-generation checks passed: 9'
}
finally {
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force
    }
}