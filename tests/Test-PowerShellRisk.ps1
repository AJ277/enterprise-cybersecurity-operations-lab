
# Investigation 014 - Automated Risk Scoring Tests

$ErrorActionPreference = "Stop"

$TestCases = @(
    @{ Indicators = "Execution policy bypass"; Expected = 20; Severity = "Low"; ExpectedAttack = "T1059.001" }
    @{ Indicators = "Encoded PowerShell command"; Expected = 30; Severity = "Low"; ExpectedAttack = "T1059.001; T1027.010" }
    @{ Indicators = "Dynamic command execution"; Expected = 40; Severity = "Medium"; ExpectedAttack = "T1059.001" }
    @{ Indicators = "Encoded PowerShell command; Execution policy bypass"; Expected = 50; Severity = "Medium"; ExpectedAttack = "T1059.001; T1027.010" }
    @{ Indicators = "Encoded PowerShell command; Hidden PowerShell window; Dynamic command execution"; Expected = 100; Severity = "High"; ExpectedAttack = "T1059.001; T1027.010" }
)

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$OutputDirectory = Join-Path $env:TEMP "CybersecurityLabTests"

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

$InputFile = Join-Path $OutputDirectory "Investigation014-TestInput.csv"
$OutputFile = Join-Path $OutputDirectory "Investigation014-TestOutput.csv"
$ScoringScript = Join-Path $ProjectRoot "detections\Score-PowerShellRisk.ps1"

$Records = foreach ($Case in $TestCases) {
    [PSCustomObject]@{
        TimeCreated = Get-Date
        Computer = "DC01.corp.example.test"
        User = "CORP\TestUser"
        Indicators = $Case.Indicators
        CommandLine = "SYNTHETIC TEST - NOT EXECUTED"
        ParentImage = "TestHarness"
        ProcessGuid = "SYNTHETIC"
    }
}

$Records | Export-Csv $InputFile -NoTypeInformation

& $ScoringScript -InputFile $InputFile -OutputFile $OutputFile

$Results = @(Import-Csv $OutputFile)

$Passed = 0
$Failed = 0

for ($i = 0; $i -lt $TestCases.Count; $i++) {

    $Actual = $Results[$i]
    $Expected = $TestCases[$i]

    if (
        [int]$Actual.RiskScore -eq $Expected.Expected -and
        $Actual.Severity -eq $Expected.Severity -and
        $Actual.ATTACKTechniqueIDs -eq $Expected.ExpectedAttack -and
        $Actual.ATTACKMappingStatus -eq "Candidate - requires analyst validation"
    ) {
        Write-Host "PASS: Test $($i + 1)"
        $Passed++
    }
    else {
        Write-Host "FAIL: Test $($i + 1)"
        $Failed++
    }
}

Write-Host ""
Write-Host "Tests passed: $Passed"
Write-Host "Tests failed: $Failed"

if ($Failed -gt 0) {
    exit 1
}
