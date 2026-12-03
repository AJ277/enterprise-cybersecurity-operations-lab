
# Investigation 011 - Sysmon and PowerShell Event Correlation

$ErrorActionPreference = "Stop"
$Output = Join-Path $env:TEMP "Investigation011-Correlation.csv"
$StartTime = (Get-Date).AddDays(-30)

$SysmonEvents = Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    Id = 1
    StartTime = $StartTime
}

$PowerShellEvents = Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-PowerShell/Operational"
    Id = 4104
    StartTime = $StartTime
}

$Results = @(
    foreach ($PS in $PowerShellEvents) {
        [xml]$PSXml = $PS.ToXml()

        $ScriptText = [string](
            $PSXml.Event.EventData.Data |
            Where-Object { $_.Name -eq "ScriptBlockText" }
        ).'#text'

        if ($ScriptText -notmatch "Get-Service WinDefend") {
            continue
        }

        $PSProcessId = [int]$PSXml.Event.System.Execution.ProcessID

        foreach ($Sys in $SysmonEvents) {
            [xml]$SysXml = $Sys.ToXml()
            $Fields = @{}

            foreach ($Field in $SysXml.Event.EventData.Data) {
                $Fields[$Field.Name] = $Field.'#text'
            }

            $TimeDifference = ($PS.TimeCreated - $Sys.TimeCreated).TotalSeconds

            if (
                [int]$Fields["ProcessId"] -eq $PSProcessId -and
                $Sys.MachineName -eq $PS.MachineName -and
                $TimeDifference -ge -5 -and
                $TimeDifference -le 120
            ) {
                [PSCustomObject]@{
                    TimeCreated = $PS.TimeCreated
                    Computer = $PS.MachineName
                    ProcessId = $PSProcessId
                    User = $Fields["User"]
                    Image = $Fields["Image"]
                    CommandLine = $Fields["CommandLine"]
                    ScriptBlockText = $ScriptText
                    ProcessGuid = $Fields["ProcessGuid"]
                    SysmonEventId = $Sys.Id
                    PowerShellEventId = $PS.Id
                    Classification = "Authorized lab test"
                }
            }
        }
    }
)

if ($Results.Count -gt 0) {
    $Results | Export-Csv $Output -NoTypeInformation
    Write-Host "Correlated events found: $($Results.Count)"
    Write-Host "Report saved to: $Output"
} else {
    Write-Host "No matching correlated events found."
}
