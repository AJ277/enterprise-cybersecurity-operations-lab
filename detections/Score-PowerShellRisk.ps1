
# Investigation 013 - Risk-Based PowerShell Detection
# Enterprise Cybersecurity Operations Lab

param(
    [string]$InputFile = (Join-Path $env:TEMP "Investigation012-PowerShellFindings.csv"),
    [string]$OutputFile = (Join-Path $env:TEMP "Investigation013-RiskScores.csv")
)
$ErrorActionPreference = "Stop"

$Findings = Import-Csv -Path $InputFile

$Results = foreach ($Finding in $Findings) {

    $Score = 0
    $Indicators = [string]$Finding.Indicators

    if ($Indicators -match 'Encoded PowerShell command') {
        $Score += 30
    }

    if ($Indicators -match 'Execution policy bypass') {
        $Score += 20
    }

    if ($Indicators -match 'Hidden PowerShell window') {
        $Score += 30
    }

    if ($Indicators -match 'Dynamic command execution') {
        $Score += 40
    }

    $Severity = if ($Score -ge 70) {
        "High"
    }
    elseif ($Score -ge 40) {
        "Medium"
    }
    elseif ($Score -ge 20) {
        "Low"
    }
    else {
        "Informational"
    }

    # ATT&CK mappings describe potential behavior, not confirmed malicious activity.
    $TechniqueIds = @("T1059.001")
    if ($Indicators -match 'Encoded PowerShell command') {
        $TechniqueIds += "T1027.010"
    }

    [PSCustomObject]@{
        ATTACKTechniqueIDs = $TechniqueIds -join "; "
        ATTACKMappingStatus = "Candidate - requires analyst validation"
        TimeCreated = $Finding.TimeCreated
        Computer = $Finding.Computer
        User = $Finding.User
        Indicators = $Indicators
        RiskScore = $Score
        Severity = $Severity
        CommandLine = $Finding.CommandLine
        ParentImage = $Finding.ParentImage
        ProcessGuid = $Finding.ProcessGuid
        AnalystDisposition = "Pending review"
    }
}

$Results | Export-Csv -Path $OutputFile -NoTypeInformation

Write-Host "Risk scoring completed."
Write-Host "Findings scored: $(@($Results).Count)"
Write-Host "Report saved to: $OutputFile"
