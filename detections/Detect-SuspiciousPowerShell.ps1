
# Investigation 012 - Suspicious PowerShell Detection
# Enterprise Cybersecurity Operations Lab

$ErrorActionPreference = "Stop"

$LogName = "Microsoft-Windows-Sysmon/Operational"
$OutputFile = Join-Path $env:TEMP "Investigation012-PowerShellFindings.csv"
$StartTime = (Get-Date).AddDays(-30)

$Events = Get-WinEvent -FilterHashtable @{
    LogName = $LogName
    Id = 1
    StartTime = $StartTime
}

$Findings = @(
    foreach ($Event in $Events) {

        [xml]$EventXml = $Event.ToXml()
        $Fields = @{}

        foreach ($Data in $EventXml.Event.EventData.Data) {
            $Fields[$Data.Name] = $Data.'#text'
        }

        $Image = [string]$Fields["Image"]
        $CommandLine = [string]$Fields["CommandLine"]
        $ParentImage = [string]$Fields["ParentImage"]

        if ($Image -notmatch '(?i)\\(?:powershell|pwsh)\.exe$') {
            continue
        }

        $Indicators = @()

        if ($CommandLine -match '(?i)(?:^|\s)-(?:EncodedCommand|enc)(?=\s|$)') {
            $Indicators += "Encoded PowerShell command"
        }

        if ($CommandLine -match '(?i)(?:^|\s)-(?:ExecutionPolicy\s+Bypass|ep\s+Bypass)\b') {
            $Indicators += "Execution policy bypass"
        }

        if ($CommandLine -match '(?i)(?:^|\s)-(?:WindowStyle\s+Hidden|w\s+Hidden)\b') {
            $Indicators += "Hidden PowerShell window"
        }

        if ($CommandLine -match '(?i)\b(?:Invoke-Expression|IEX)\b') {
            $Indicators += "Dynamic command execution"
        }

        if ($Indicators.Count -gt 0) {
            # Candidate ATT&CK mappings; an indicator alone is not proof of an attack.
            $TechniqueIds = @("T1059.001")
            if ($Indicators -contains "Encoded PowerShell command") {
                $TechniqueIds += "T1027.010"
            }

            [PSCustomObject]@{
                ATTACKTechniqueIDs = $TechniqueIds -join "; "
                ATTACKMappingStatus = "Candidate - requires analyst validation"
                TimeCreated = $Event.TimeCreated
                Computer = $Event.MachineName
                User = $Fields["User"]
                Image = $Image
                CommandLine = $CommandLine
                ParentImage = $ParentImage
                ProcessGuid = $Fields["ProcessGuid"]
                EventId = $Event.Id
                Indicators = $Indicators -join "; "
                Classification = "Requires analyst review"
            }
        }
    }
)

if ($Findings.Count -gt 0) {
    $Findings | Export-Csv -Path $OutputFile -NoTypeInformation
    Write-Host "Detection completed."
    Write-Host "Findings: $($Findings.Count)"
    Write-Host "Report saved to: $OutputFile"
} else {
    Write-Host "Detection completed. No matching indicators found."
}
