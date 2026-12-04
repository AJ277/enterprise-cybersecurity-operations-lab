# Investigation 019 - Synthetic SOC metrics reporting
# Windows PowerShell 5.1 and PowerShell 7 compatible.
[CmdletBinding()]
param(
    [string]$CaseQueue,
    [string]$LifecycleFile,
    [string]$OutputDirectory = (Join-Path $env:TEMP 'Investigation019-SOC-Metrics')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($CaseQueue)) {
    $CaseQueue = Join-Path $env:TEMP 'Investigation018-SOC-Cases\SOC-Case-Queue.csv'
}
if ([string]::IsNullOrWhiteSpace($LifecycleFile)) {
    $LifecycleFile = Join-Path $repo 'sample-results\Synthetic-SOC-Case-Lifecycle.csv'
}
foreach ($pair in @(@('Case queue',$CaseQueue),@('Synthetic lifecycle',$LifecycleFile))) {
    if (-not (Test-Path -LiteralPath $pair[1] -PathType Leaf)) { throw "$($pair[0]) file not found: $($pair[1])" }
}
function Field {
    param([psobject]$Record,[string]$Name)
    $p = $Record.PSObject.Properties[$Name]
    if ($null -eq $p -or $null -eq $p.Value) { return '' }
    return ([string]$p.Value).Trim()
}
function DateOrNull {
    param([string]$Value,[string]$FieldName,[string]$CaseId)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $date=[datetimeoffset]::MinValue
    $style=[System.Globalization.DateTimeStyles]::None
    $culture=[System.Globalization.CultureInfo]::InvariantCulture
    # Require explicit timezone to prevent timezone-dependent results.
    if ($Value -notmatch '(Z|[+-]\d{2}:\d{2})$') { throw "Case ${CaseId}: $FieldName requires ISO 8601 timezone (Z or +/-HH:MM)." }
    if (-not [datetimeoffset]::TryParse($Value,$culture,$style,[ref]$date)) { throw "Case ${CaseId}: invalid $FieldName timestamp: $Value" }
    return $date
}
function MinutesBetween {
    param($Start,$End,[string]$Label,[string]$CaseId)
    if ($null -eq $Start -or $null -eq $End) { return $null }
    $minutes=($End.ToUniversalTime() - $Start.ToUniversalTime()).TotalMinutes
    if ($minutes -lt 0) { throw "Case ${CaseId}: $Label timestamp order is invalid." }
    return [math]::Round($minutes,2)
}
function AverageOrNull {
    param([object[]]$Values)
    $valid=@($Values | Where-Object { $null -ne $_ -and $_ -ne '' })
    if ($valid.Count -eq 0) { return $null }
    $sum=0.0
    foreach ($v in $valid) { $sum += [double]$v }
    return [math]::Round($sum/$valid.Count,2)
}
function DisplayMetric {
    param($value)
    if ($null -eq $value) { return 'N/A' }
    return [string]$value
}
$queue=@(Import-Csv -LiteralPath $CaseQueue)
$lifecycle=@(Import-Csv -LiteralPath $LifecycleFile)
if ($queue.Count -eq 0) { throw 'Case queue has no rows.' }
if (@($queue[0].PSObject.Properties.Name | Where-Object { $_ -eq 'CaseID' }).Count -eq 0) { throw 'Case queue requires CaseID column.' }
$required=@('CaseID','Status','CreatedAt','AcknowledgedAt','ResolvedAt','Disposition')
foreach ($name in $required) {
    if (@($lifecycle[0].PSObject.Properties.Name | Where-Object { $_ -eq $name }).Count -eq 0) { throw "Lifecycle CSV requires $name column." }
}
$byId=@{}
foreach ($r in $lifecycle) {
    $id=Field $r 'CaseID'
    if ([string]::IsNullOrWhiteSpace($id)) { throw 'Lifecycle contains blank CaseID.' }
    if ($byId.ContainsKey($id)) { throw "Duplicate lifecycle CaseID: $id" }
    $byId[$id]=$r
}
$seen=@{}
$report=@()
foreach ($q in $queue) {
    $id=Field $q 'CaseID'
    if ([string]::IsNullOrWhiteSpace($id) -or $seen.ContainsKey($id)) { throw "Missing or duplicate queue CaseID: $id" }
    $seen[$id]=$true
    if (-not $byId.ContainsKey($id)) { throw "No lifecycle row for case $id" }
    $l=$byId[$id]
    $status=Field $l 'Status'
    if ($status -notin @('Open','Closed')) { throw "Case ${id}: Status must be Open or Closed." }
    $created=DateOrNull (Field $l 'CreatedAt') 'CreatedAt' $id
    $ack=DateOrNull (Field $l 'AcknowledgedAt') 'AcknowledgedAt' $id
    $resolved=DateOrNull (Field $l 'ResolvedAt') 'ResolvedAt' $id
    if ($null -eq $created) { throw "Case ${id}: CreatedAt is required." }
    if ($status -eq 'Closed' -and $null -eq $resolved) { throw "Case ${id}: closed case requires ResolvedAt." }
    if ($status -eq 'Open' -and $null -ne $resolved) { throw "Case ${id}: open case must not have ResolvedAt." }
    if ($null -ne $ack -and $null -ne $resolved -and $ack.ToUniversalTime() -gt $resolved.ToUniversalTime()) { throw "Case ${id}: acknowledgement occurs after resolution." }
    $mtta=MinutesBetween $created $ack 'AcknowledgedAt' $id
    $mttr=MinutesBetween $created $resolved 'ResolvedAt' $id
    $reviewValue=Field $q 'RequiresReview'
    $review=($reviewValue -match '^(?i:true|yes|1)$')
    $disposition=Field $l 'Disposition'
    if ([string]::IsNullOrWhiteSpace($disposition)) { $disposition='Not determined' }
    $report += [pscustomobject][ordered]@{
        CaseID=$id; Severity=(Field $q 'Severity'); Priority=(Field $q 'Priority'); RequiresReview=$review;
        Status=$status; Disposition=$disposition;
        CreatedAt=(Field $l 'CreatedAt'); AcknowledgedAt=(Field $l 'AcknowledgedAt'); ResolvedAt=(Field $l 'ResolvedAt');
        MTTA_Minutes=$mtta; MTTR_Minutes=$mttr
    }
}
foreach ($id in $byId.Keys) { if (-not $seen.ContainsKey($id)) { throw "Lifecycle case is absent from queue: $id" } }
$open=@($report | Where-Object { $_.Status -eq 'Open' }).Count
$closed=@($report | Where-Object { $_.Status -eq 'Closed' }).Count
$review=@($report | Where-Object { $_.RequiresReview }).Count
$ackValues=@($report | Where-Object { $null -ne $_.MTTA_Minutes } | ForEach-Object { $_.MTTA_Minutes })
$resValues=@($report | Where-Object { $null -ne $_.MTTR_Minutes } | ForEach-Object { $_.MTTR_Minutes })
$mtta=AverageOrNull $ackValues
$mttr=AverageOrNull $resValues
$metrics=[pscustomobject][ordered]@{
    DataClassification='SYNTHETIC TRAINING DATA'; TotalCases=$report.Count; OpenCases=$open; ClosedCases=$closed;
    RequiresReview=$review; MTTA_Minutes=$mtta; MTTA_SampleSize=$ackValues.Count;
    MTTR_Minutes=$mttr; MTTR_SampleSize=$resValues.Count
}
if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) { New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null }
$detailPath=Join-Path $OutputDirectory 'SOC-Metrics-Cases.csv'
$summaryPath=Join-Path $OutputDirectory 'SOC-Metrics-Summary.csv'
$mdPath=Join-Path $OutputDirectory 'SOC-Metrics-Report.md'
$report | Export-Csv -LiteralPath $detailPath -Encoding UTF8 -NoTypeInformation
$metrics | Export-Csv -LiteralPath $summaryPath -Encoding UTF8 -NoTypeInformation
$lines=@(
    '# Investigation 019 - Synthetic SOC Operations Metrics',
    '',
    '> SYNTHETIC TRAINING DATA - These results are simulated; they are not live SOC performance measures.',
    '',
    '| Measure | Value |', '|---|---:|',
    "| Total cases | $($metrics.TotalCases) |",
    "| Open cases | $open |",
    "| Closed cases | $closed |",
    "| Cases flagged for review | $review |",
    "| MTTA (minutes) | $(DisplayMetric $mtta) |",
    "| MTTA sample size | $($ackValues.Count) |",
    "| MTTR (minutes) | $(DisplayMetric $mttr) |",
    "| MTTR sample size | $($resValues.Count) |",
    '',
    'MTTA = mean(acknowledged time - created time) across cases with an acknowledgement timestamp.',
    'MTTR = mean(resolved time - created time) across closed cases with a resolution timestamp.',
    'Missing acknowledgement timestamps are excluded from MTTA; open cases are excluded from MTTR.',
    'All timestamps require ISO 8601 with explicit timezone, and are compared as UTC instants.',
    '',
    '## Severity distribution',
    '| Severity | Count |', '|---|---:|'
)
foreach ($severity in @('Critical','High','Medium','Low','Informational','Unclassified')) {
    $count=@($report | Where-Object { $_.Severity -eq $severity }).Count
    if ($count -gt 0) { $lines += "| $severity | $count |" }
}
$lines += @('', '## Priority distribution', '| Priority | Count |','|---|---:|')
foreach ($priority in @('P1','P2','P3','P4','P5','Unassigned')) {
    $count=@($report | Where-Object { $_.Priority -eq $priority }).Count
    if ($count -gt 0) { $lines += "| $priority | $count |" }
}
$lines += @('', '## Disposition distribution', '| Disposition | Count |','|---|---:|')
foreach ($group in @($report | Group-Object Disposition | Sort-Object Name)) {
    $safe=$group.Name -replace '\|','\|' -replace '[\r\n]+',' '
    $lines += "| $safe | $($group.Count) |"
}
$lines += @('','## Data limitations','Lifecycle events are separate, explicitly synthetic training inputs.','The Investigation 018 generator does not record real acknowledgement or resolution times.','Generated values must not be interpreted as historical SOC SLA performance.')
[System.IO.File]::WriteAllText($mdPath,($lines -join [Environment]::NewLine)+[Environment]::NewLine,(New-Object System.Text.UTF8Encoding($false)))
Write-Host ('SOC metrics generated: {0} cases; Open: {1}; Closed: {2}; Review: {3}; MTTA: {4} minutes (n={5}); MTTR: {6} minutes (n={7})' -f $report.Count,$open,$closed,$review,(DisplayMetric $mtta),$ackValues.Count,(DisplayMetric $mttr),$resValues.Count)
Write-Host "Report: $mdPath"
Write-Host "Summary: $summaryPath"
Write-Host "Details: $detailPath"
