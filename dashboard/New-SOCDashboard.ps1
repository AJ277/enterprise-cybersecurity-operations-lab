# Investigation 016 - Offline SOC Monitoring Dashboard
# Reads only the CSV passed with -InputFile; no network or event-log collection.
[CmdletBinding()]
param(
    [string]$InputFile,
    [string]$OutputFile = (Join-Path $env:TEMP 'Investigation016-SOC-Dashboard.html')
)

if ([string]::IsNullOrWhiteSpace($InputFile)) {
    $ProjectRoot = Split-Path -Parent $PSScriptRoot
    $InputFile = Join-Path $ProjectRoot 'sample-results\Synthetic-SOC-Findings.csv'
}
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $InputFile -PathType Leaf)) {
    throw "Input CSV not found: $InputFile"
}
$rows = @(Import-Csv -LiteralPath $InputFile)
if ($rows.Count -eq 0) { throw 'Input CSV contains no findings.' }

$required = @('CaseId','TimeCreated','Computer','User','Indicators','RiskScore','Severity','ATTACKTechniqueIDs','AnalystDisposition')
foreach ($field in $required) {
    if ($rows[0].PSObject.Properties.Name -notcontains $field) {
        throw "Missing required column: $field"
    }
}

function Escape-Html([object]$value) {
    return [System.Net.WebUtility]::HtmlEncode([string]$value)
}

$validSeverities = @('High','Medium','Low','Informational')
foreach ($r in $rows) {
    if ($validSeverities -notcontains $r.Severity) {
        throw "Unexpected severity for $($r.CaseId): $($r.Severity)"
    }
    $n = 0
    if (-not [int]::TryParse([string]$r.RiskScore,[ref]$n)) {
        throw "Invalid risk score for $($r.CaseId)"
    }
}
$counts = @{}
foreach ($sev in $validSeverities) {
    $counts[$sev] = @($rows | Where-Object { $_.Severity -eq $sev }).Count
}
$reviewCount = @($rows | Where-Object { $_.AnalystDisposition -eq 'Requires analyst review' }).Count
$techniques = @{}
foreach ($r in $rows) {
    foreach ($id in ([string]$r.ATTACKTechniqueIDs -split ';')) {
        $id = $id.Trim()
        if ($id -match '^T\d{4}(?:\.\d{3})?$') {
            if (-not $techniques.ContainsKey($id)) { $techniques[$id] = 0 }
            $techniques[$id]++
        }
    }
}
# Sort by ISO-formatted sample timestamps; invalid dates remain visible as text.
$recent = @($rows | Sort-Object TimeCreated -Descending | Select-Object -First 12)
$total = $rows.Count
$generated = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
$sb = New-Object System.Text.StringBuilder

[void]$sb.AppendLine(@'
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Investigation 016 | SOC Security Monitoring Dashboard</title>
<style>
:root{font-family:Segoe UI,Arial,sans-serif;color:#e7eefc;background:#0c1424}
*{box-sizing:border-box}body{margin:0;padding:28px;max-width:1240px;margin-inline:auto}
h1{font-size:30px;margin:8px 0}h2{font-size:19px;margin:0 0 18px}p{color:#b8c6df}
.tag{color:#90b9ff;font-size:12px;font-weight:700;letter-spacing:.14em;text-transform:uppercase}
.notice{background:#2e2531;border:1px solid #805677;border-radius:12px;padding:14px;margin:22px 0;color:#ffe5f3}
.cards{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px}
.card,.panel{background:#152238;border:1px solid #2a3c5a;border-radius:15px;padding:20px}
.card .num{font-size:34px;font-weight:750;margin-top:8px}
.card .small{color:#b8c6df;font-size:13px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:18px}
.track{height:12px;background:#2b3950;border-radius:7px;overflow:hidden;margin:8px 0 16px}
.fill{height:100%;background:#6aa4ff;border-radius:7px}
.metric{display:flex;justify-content:space-between;gap:12px;font-size:14px}
table{width:100%;border-collapse:collapse;font-size:13px;min-width:820px}
th,td{padding:12px;text-align:left;border-bottom:1px solid #2a3c5a;vertical-align:top}
th{color:#acc5e9;font-weight:650}td{color:#e1e9f8} .scroll{overflow-x:auto}
.pill{display:inline-block;border-radius:9px;padding:4px 9px;font-weight:700}
.pill.High{background:#663246;color:#ffd1db}.pill.Medium{background:#5d4423;color:#ffe0a7}
.pill.Low{background:#233f5d;color:#add5ff}.pill.Informational{background:#294a42;color:#bef4e1}
.footer{font-size:12px;color:#a4b4cb;margin:22px 0}
@media(max-width:800px){.cards{grid-template-columns:repeat(2,minmax(0,1fr))}.grid{grid-template-columns:1fr}body{padding:16px}}
</style></head><body>
<div class="tag">Enterprise Cybersecurity Operations Lab / Investigation 016</div>
<h1>SOC Security Monitoring Dashboard</h1>
<p>Offline HTML summary of a provided CSV dataset. Risk scores are illustrative, and ATT&amp;CK IDs represent candidate techniques.</p>
<div class="notice"><strong>SYNTHETIC TRAINING DATA</strong> - This published example is not a live SOC feed, does not contain genuine alerts or domain-controller evidence, and must not be interpreted as confirmed incidents.</div>
'@
)
[void]$sb.AppendLine('<section class="cards">')
$cards = @(
    @('Total findings',"$total"),
    @('High severity',"$($counts['High'])"),
    @('Needs analyst review',"$reviewCount"),
    @('Candidate ATT&CK IDs',"$($techniques.Count)")
)
foreach ($c in $cards) {
    [void]$sb.AppendLine("<div class='card'><div class='small'>$(Escape-Html $c[0])</div><div class='num'>$(Escape-Html $c[1])</div></div>")
}
[void]$sb.AppendLine('</section><section class="grid">')
[void]$sb.AppendLine('<div class="panel"><h2>Severity distribution</h2>')
foreach ($sev in $validSeverities) {
    $count = [int]$counts[$sev]
    $width = [math]::Round(100.0 * $count / $total,1)
    [void]$sb.AppendLine("<div class='metric'><span>$(Escape-Html $sev)</span><span>$count / $total</span></div><div class='track'><div class='fill' style='width:$width%'></div></div>")
}
[void]$sb.AppendLine('</div><div class="panel"><h2>ATT&amp;CK candidates</h2>')
if ($techniques.Count -eq 0) {
    [void]$sb.AppendLine('<p>No candidate technique IDs present.</p>')
} else {
    foreach ($entry in ($techniques.GetEnumerator() | Sort-Object Name)) {
        $width = [math]::Round(100.0 * $entry.Value / $total,1)
        [void]$sb.AppendLine("<div class='metric'><span>$(Escape-Html $entry.Key)</span><span>$($entry.Value) findings</span></div><div class='track'><div class='fill' style='width:$width%'></div></div>")
    }
}
[void]$sb.AppendLine('</div></section>')
[void]$sb.AppendLine('<section class="panel" style="margin-top:18px"><h2>Recent findings</h2><div class="scroll"><table><thead><tr><th>Case</th><th>Timestamp</th><th>Host</th><th>Indicators</th><th>Score</th><th>Severity</th><th>ATT&amp;CK</th><th>Disposition</th></tr></thead><tbody>')
foreach ($r in $recent) {
    $severity = [string]$r.Severity  # validated against fixed CSS class names
    $cells = @($r.CaseId,$r.TimeCreated,$r.Computer,$r.Indicators,$r.RiskScore)
    $rowHtml = '<tr>'
    foreach ($cell in $cells) { $rowHtml += "<td>$(Escape-Html $cell)</td>" }
    $rowHtml += "<td><span class='pill $severity'>$(Escape-Html $severity)</span></td>"
    $rowHtml += "<td>$(Escape-Html $r.ATTACKTechniqueIDs)</td><td>$(Escape-Html $r.AnalystDisposition)</td></tr>"
    [void]$sb.AppendLine($rowHtml)
}
[void]$sb.AppendLine('</tbody></table></div></section>')
[void]$sb.AppendLine("<div class='footer'>Generated: $(Escape-Html $generated) | Source: $(Escape-Html (Split-Path -Leaf $InputFile)) | $total synthetic records | No external scripts or dependencies</div></body></html>")

$parent = Split-Path -Parent $OutputFile
if ($parent -and -not (Test-Path -LiteralPath $parent)) {
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
}
[System.IO.File]::WriteAllText($OutputFile,$sb.ToString(),(New-Object System.Text.UTF8Encoding($false)))
Write-Host "Dashboard generated: $OutputFile"
Write-Host "Total findings: $total; High: $($counts['High']); Requires review: $reviewCount"
