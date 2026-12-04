# Investigation 018 - Synthetic SOC case generation (Windows PowerShell 5.1 compatible)
[CmdletBinding()]
param(
    [string]$InputFile,
    [string]$OutputDirectory = (Join-Path $env:TEMP 'Investigation018-SOC-Cases')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($InputFile)) {
    $projectRoot = Split-Path -Parent $PSScriptRoot
    $InputFile = Join-Path $projectRoot 'sample-results\Synthetic-SOC-Findings.csv'
}
if (-not (Test-Path -LiteralPath $InputFile -PathType Leaf)) {
    throw "Synthetic findings CSV not found: $InputFile"
}

function Read-Field {
    param([psobject]$Record, [string[]]$Names, [string]$Default = '')
    foreach ($name in $Names) {
        $property = $Record.PSObject.Properties | Where-Object { $_.Name -ieq $name } | Select-Object -First 1
        if ($null -ne $property -and $null -ne $property.Value -and -not [string]::IsNullOrWhiteSpace([string]$property.Value)) {
            return ([string]$property.Value).Trim()
        }
    }
    return $Default
}

function Convert-ToBoolean {
    param([string]$Value)
    return ($Value -match '^(?i:true|yes|y|1|review|required|pending)$')
}

function Escape-MarkdownCell {
    param([string]$Value)
    return (($Value -replace '\|', '\|') -replace '[\r\n]+', ' ').Trim()
}

$rows = @(Import-Csv -LiteralPath $InputFile)
if ($rows.Count -eq 0) { throw 'The CSV contains no findings.' }

$severityNames = @('Severity','RiskLevel','Risk_Level','RiskSeverity','Risk_Severity','Priority','AlertSeverity')
$available = @($rows[0].PSObject.Properties.Name)
if (-not (@($available | Where-Object { $severityNames -contains $_ }).Count -gt 0)) {
    throw "No severity column detected. Available columns: $($available -join ', '). Expected one of: $($severityNames -join ', ')."
}

if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) {
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
}

$cases = @()
$index = 0
foreach ($row in $rows) {
    $index++
    $severityRaw = Read-Field $row $severityNames 'Unclassified'
    $severity = switch -Regex ($severityRaw) {
        '^critical$' { 'Critical'; break }
        '^high$' { 'High'; break }
        '^medium$' { 'Medium'; break }
        '^moderate$' { 'Medium'; break }
        '^low$' { 'Low'; break }
        '^(info|informational)$' { 'Informational'; break }
        default { 'Unclassified' }
    }

$reviewRaw = Read-Field $row @('RequiresReview','Requires_Review','NeedsReview','ReviewRequired','AnalystReview','ReviewStatus','AnalystDisposition') ''
$requiresReview = (Convert-ToBoolean $reviewRaw) -or ($reviewRaw -match '(?i)requires?\s+analyst\s+review')
    $caseId = 'SOC-018-{0:D3}' -f $index
    $findingId = Read-Field $row @('FindingID','FindingId','AlertID','AlertId','ID','CaseID') ('Row-{0}' -f $index)
    $title = Read-Field $row @('Title','Finding','Description','AlertName','Detection','RuleName','Indicator') ('Synthetic finding {0}' -f $index)
    $hostName = Read-Field $row @('Host','HostName','Computer','ComputerName','Device','DeviceName') 'Not supplied'
    $userName = Read-Field $row @('User','UserName','Account','AccountName','SubjectUser') 'Not supplied'
    $eventId = Read-Field $row @('EventID','EventId','Event_ID') 'Not supplied'
    $technique = Read-Field $row @('MITRETechnique','MITRE_Technique','ATTACKTechnique','Technique','TechniqueID','MitreAttack','ATTACK') 'Not supplied'
    $observed = Read-Field $row @('Timestamp','TimeCreated','EventTime','DateTime','Date','ObservedAt') 'Not supplied'

    $priority = switch ($severity) {
        'Critical' { 'P1' }
        'High' { 'P2' }
        'Medium' { 'P3' }
        'Low' { 'P4' }
        'Informational' { 'P5' }
        default { 'Unassigned' }
    }
    $queue = if ($requiresReview) { 'Analyst review required' } else { 'Routine validation' }
    $case = [pscustomobject][ordered]@{
        CaseID = $caseId
        FindingID = $findingId
        Title = $title
        Severity = $severity
        Priority = $priority
        RequiresReview = $requiresReview
        Queue = $queue
        Disposition = 'Not determined'
        Host = $hostName
        User = $userName
        EventID = $eventId
        CandidateTechnique = $technique
        ObservedAt = $observed
    }
    $cases += $case

    $reportPath = Join-Path $OutputDirectory ($caseId + '.md')
    $lines = @(
        '# SOC Case - ' + $caseId,
        '',
        '> SYNTHETIC TRAINING DATA - This record is not evidence of a confirmed security incident.',
        '',
        '| Field | Value |',
        '|---|---|',
        ('| Case ID | {0} |' -f (Escape-MarkdownCell $case.CaseID)),
        ('| Source finding | {0} |' -f (Escape-MarkdownCell $case.FindingID)),
        ('| Alert | {0} |' -f (Escape-MarkdownCell $case.Title)),
        ('| Severity | {0} |' -f (Escape-MarkdownCell $case.Severity)),
        ('| Queue priority | {0} |' -f (Escape-MarkdownCell $case.Priority)),
        ('| Triage queue | {0} |' -f (Escape-MarkdownCell $case.Queue)),
        ('| Host | {0} |' -f (Escape-MarkdownCell $case.Host)),
        ('| Account | {0} |' -f (Escape-MarkdownCell $case.User)),
        ('| Event ID | {0} |' -f (Escape-MarkdownCell $case.EventID)),
        ('| Candidate ATT&CK technique | {0} |' -f (Escape-MarkdownCell $case.CandidateTechnique)),
        ('| Observed timestamp (as supplied) | {0} |' -f (Escape-MarkdownCell $case.ObservedAt)),
        ('| Analyst disposition | {0} |' -f (Escape-MarkdownCell $case.Disposition)),
        '',
        '## Analyst checklist',
        '- [ ] Validate alert source and original event',
        '- [ ] Confirm account, asset, and authorization context',
        '- [ ] Correlate supporting telemetry and record evidence',
        '- [ ] Determine whether escalation is appropriate',
        '- [ ] Record final analyst disposition and rationale',
        '',
        '## Findings and disposition rationale',
        'Not yet reviewed. Do not infer compromise from synthetic indicators.',
        '',
        '## Evidence references',
        'Synthetic sample input only. No live SOC feed or domain-controller event logs were imported.'
    )
    [System.IO.File]::WriteAllText($reportPath, ($lines -join [Environment]::NewLine) + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
}

$summaryPath = Join-Path $OutputDirectory 'SOC-Case-Queue.csv'
$cases | Export-Csv -LiteralPath $summaryPath -NoTypeInformation -Encoding UTF8
$reviewCount = @($cases | Where-Object { $_.RequiresReview }).Count
$highCount = @($cases | Where-Object { $_.Severity -eq 'High' }).Count
Write-Host ('Generated cases: {0}; High: {1}; Requires review: {2}' -f $cases.Count,$highCount,$reviewCount)
Write-Host "Case directory: $OutputDirectory"
Write-Host "Case queue: $summaryPath"
