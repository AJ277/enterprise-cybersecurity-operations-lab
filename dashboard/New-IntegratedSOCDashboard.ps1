# Investigation 020 - Integrated offline SOC Operations Dashboard
# Windows PowerShell 5.1 and PowerShell 7 compatible; reads local synthetic CSVs only.
[CmdletBinding()]
param(
    [string]$CaseQueue,
    [string]$MetricsSummary,
    [string]$MetricsCases,
    [string]$FindingsFile,
    [string]$OutputFile = (Join-Path $env:TEMP 'Investigation020-Integrated-SOC-Dashboard.html')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($CaseQueue)) { $CaseQueue = Join-Path $env:TEMP 'Investigation018-SOC-Cases\SOC-Case-Queue.csv' }
if ([string]::IsNullOrWhiteSpace($MetricsSummary)) { $MetricsSummary = Join-Path $env:TEMP 'Investigation019-SOC-Metrics\SOC-Metrics-Summary.csv' }
if ([string]::IsNullOrWhiteSpace($MetricsCases)) { $MetricsCases = Join-Path $env:TEMP 'Investigation019-SOC-Metrics\SOC-Metrics-Cases.csv' }
if ([string]::IsNullOrWhiteSpace($FindingsFile)) { $FindingsFile = Join-Path $repo 'sample-results\Synthetic-SOC-Findings.csv' }

foreach ($pair in @(@('Case queue', $CaseQueue), @('Metrics summary', $MetricsSummary), @('Metrics details', $MetricsCases), @('Synthetic findings', $FindingsFile))) {
    if (-not (Test-Path -LiteralPath $pair[1] -PathType Leaf)) { throw "$($pair[0]) file not found: $($pair[1])" }
}
function Escape-Html {
    param([object]$Value)
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}
function Assert-Columns {
    param([object[]]$Rows, [string[]]$Columns, [string]$Label)
    if ($Rows.Count -eq 0) { throw "$Label CSV contains no records." }
    $names = @($Rows[0].PSObject.Properties.Name)
    foreach ($column in $Columns) { if ($names -notcontains $column) { throw "$Label CSV missing required column: $column" } }
}
function To-Int {
    param([string]$Value, [string]$Name)
    $n = 0
    if (-not [int]::TryParse($Value, [ref]$n) -or $n -lt 0) { throw "Invalid nonnegative integer for ${Name}: $Value" }
    return $n
}
function Safe-Metric {
    param([string]$Value, [string]$Name)
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value -eq 'N/A') { return 'N/A' }
    $number = 0.0
    if (-not [double]::TryParse($Value, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$number)) { throw "Invalid numeric metric ${Name}: $Value" }
    if ([double]::IsNaN($number) -or [double]::IsInfinity($number) -or $number -lt 0) { throw "Invalid numeric metric ${Name}: $Value" }
    return $number.ToString('0.##', [System.Globalization.CultureInfo]::InvariantCulture)
}

$queue = @(Import-Csv -LiteralPath $CaseQueue)
$summaryRows = @(Import-Csv -LiteralPath $MetricsSummary)
$details = @(Import-Csv -LiteralPath $MetricsCases)
$findings = @(Import-Csv -LiteralPath $FindingsFile)
Assert-Columns $queue @('CaseID','FindingID','Severity','Priority','RequiresReview','Host','User','ObservedAt') 'Case queue'
Assert-Columns $summaryRows @('DataClassification','TotalCases','OpenCases','ClosedCases','RequiresReview','MTTA_Minutes','MTTA_SampleSize','MTTR_Minutes','MTTR_SampleSize') 'Metrics summary'
Assert-Columns $details @('CaseID','Severity','Priority','RequiresReview','Status','Disposition','CreatedAt','AcknowledgedAt','ResolvedAt','MTTA_Minutes','MTTR_Minutes') 'Metrics details'
Assert-Columns $findings @('CaseId','Indicators','ATTACKTechniqueIDs','RiskScore') 'Findings'
if ($summaryRows.Count -ne 1) { throw 'Metrics summary must contain exactly one row.' }
$summary = $summaryRows[0]
if ($summary.DataClassification -ne 'SYNTHETIC TRAINING DATA') { throw 'Refusing to render data not explicitly classified SYNTHETIC TRAINING DATA.' }

$detailById = @{}
foreach ($d in $details) {
    if ([string]::IsNullOrWhiteSpace($d.CaseID) -or $detailById.ContainsKey($d.CaseID)) { throw 'Metrics details contain a missing or duplicate CaseID.' }
    if ($d.Status -notin @('Open','Closed')) { throw "Unexpected case status: $($d.Status)" }
    $detailById[$d.CaseID] = $d
}
$findingById = @{}
foreach ($f in $findings) {
    if ([string]::IsNullOrWhiteSpace($f.CaseId) -or $findingById.ContainsKey($f.CaseId)) { throw 'Findings contain a missing or duplicate CaseId.' }
    $findingById[$f.CaseId] = $f
}
$cases = @()
$seen = @{}
foreach ($q in $queue) {
    $id = [string]$q.CaseID
    if ([string]::IsNullOrWhiteSpace($id) -or $seen.ContainsKey($id)) { throw 'Queue contains a missing or duplicate CaseID.' }
    $seen[$id] = $true
    if (-not $detailById.ContainsKey($id)) { throw "Metrics record missing for case: $id" }
    if (-not $findingById.ContainsKey([string]$q.FindingID)) { throw "Synthetic finding missing for case: $id" }
    $d = $detailById[$id]
    $f = $findingById[[string]$q.FindingID]
    if ($q.Severity -notin @('Critical','High','Medium','Low','Informational','Unclassified')) { throw "Unexpected severity: $($q.Severity)" }
    if ($q.Priority -notin @('P1','P2','P3','P4','P5','Unassigned')) { throw "Unexpected priority: $($q.Priority)" }
    if ($q.RequiresReview -notin @('True','False')) { throw "Unexpected review flag for case: $id" }
    if ($d.Severity -ne $q.Severity -or $d.Priority -ne $q.Priority -or $d.RequiresReview -ne $q.RequiresReview) { throw "Queue and metrics detail disagree for case: $id" }
    $cases += [pscustomobject]@{
        CaseID = $id; FindingID = [string]$q.FindingID; Severity = [string]$q.Severity;
        Priority = [string]$q.Priority; RequiresReview = ($q.RequiresReview -eq 'True');
        Status = [string]$d.Status; Disposition = [string]$d.Disposition;
        Host = [string]$q.Host; User = [string]$q.User; ObservedAt = [string]$q.ObservedAt;
        Indicators = [string]$f.Indicators; Techniques = [string]$f.ATTACKTechniqueIDs;
        RiskScore = [string]$f.RiskScore; CreatedAt = [string]$d.CreatedAt;
        AcknowledgedAt = [string]$d.AcknowledgedAt; ResolvedAt = [string]$d.ResolvedAt;
        MTTA = [string]$d.MTTA_Minutes; MTTR = [string]$d.MTTR_Minutes
    }
}
if ($seen.Count -ne $detailById.Count) { throw 'Metrics details contain cases absent from the queue.' }
$total = $cases.Count
$open = @($cases | Where-Object { $_.Status -eq 'Open' }).Count
$closed = $total - $open
$review = @($cases | Where-Object { $_.RequiresReview }).Count
$high = @($cases | Where-Object { $_.Severity -eq 'High' }).Count
foreach ($check in @(@('TotalCases',$total),@('OpenCases',$open),@('ClosedCases',$closed),@('RequiresReview',$review))) {
    $value = To-Int ([string]$summary.($check[0])) $check[0]
    if ($value -ne $check[1]) { throw "Summary $($check[0]) disagrees with case records." }
}
$mttaN = To-Int ([string]$summary.MTTA_SampleSize) 'MTTA_SampleSize'
$mttrN = To-Int ([string]$summary.MTTR_SampleSize) 'MTTR_SampleSize'
$mtta = Safe-Metric ([string]$summary.MTTA_Minutes) 'MTTA_Minutes'
$mttr = Safe-Metric ([string]$summary.MTTR_Minutes) 'MTTR_Minutes'
if ($mttaN -ne @($cases | Where-Object { -not [string]::IsNullOrWhiteSpace($_.AcknowledgedAt) }).Count) { throw 'MTTA sample size disagrees with detailed records.' }
if ($mttrN -ne $closed) { throw 'MTTR sample size disagrees with closed case count.' }

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine(@'
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Investigation 020 | Integrated SOC Operations Dashboard</title>
<style>
:root{color-scheme:dark;font-family:Segoe UI,Arial,sans-serif;background:#091426;color:#eef4ff}
*{box-sizing:border-box}body{max-width:1380px;margin:auto;padding:30px 26px}h1{font-size:31px;margin:8px 0}h2{font-size:19px;margin:0 0 18px}
p{color:#b4c6df;line-height:1.5}.overline{font-size:12px;letter-spacing:.16em;text-transform:uppercase;color:#8fb8fb;font-weight:800}
.notice{margin:20px 0;background:#332735;border:1px solid #8f5b83;color:#ffe9ef;border-radius:12px;padding:15px 18px}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}.stat,.panel{background:#15253b;border:1px solid #2a4261;border-radius:15px;padding:19px}
.stat .label{color:#b9cbe2;font-size:13px}.stat .value{font-weight:760;font-size:31px;margin-top:9px}.stat .detail{color:#9eb1ce;font-size:12px;margin-top:5px}
.panels{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:16px}.panel{margin-top:16px}.panels .panel{margin-top:0}
.track{height:10px;background:#273d57;border-radius:7px;overflow:hidden;margin:8px 0 16px}.bar{height:100%;background:#76a9f2}
.metric{display:flex;justify-content:space-between;font-size:13px;color:#cad9f2}.controls{display:flex;flex-wrap:wrap;align-items:center;gap:12px;margin-bottom:14px}
input,select{background:#0d1b2c;color:#fff;border:1px solid #435d7d;border-radius:8px;padding:10px;min-height:38px}
input{flex:2;min-width:200px}select{flex:1;min-width:150px}table{border-collapse:collapse;width:100%;min-width:1050px;font-size:13px}
th,td{text-align:left;vertical-align:top;border-bottom:1px solid #2c4058;padding:13px 11px}th{color:#a9c2e9}td{color:#dbe7fc}
.scroll{overflow-x:auto}.pill{display:inline-block;border-radius:7px;padding:4px 9px;font-size:12px;font-weight:750}
.High,.Critical{background:#65374d;color:#ffcedd}.Medium{background:#634b2b;color:#ffe3b2}.Low{background:#234362;color:#b8ddff}
.Informational,.Closed{background:#245348;color:#c2f5d8}.Open{background:#59472e;color:#ffdfaa}
.case-details{border-top:1px solid #314760;padding:12px 0}summary{cursor:pointer;font-weight:650;color:#b6d3ff}
.detail-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px 18px;margin-top:12px;font-size:13px;overflow-wrap:anywhere}
.detail-grid b{color:#a9bbd2} .footer{font-size:12px;color:#91a6c5;margin:24px 0}.hidden{display:none}
@media(max-width:850px){body{padding:18px 12px}.stats{grid-template-columns:repeat(2,1fr)}.panels{grid-template-columns:1fr}.detail-grid{grid-template-columns:1fr}}
</style></head><body>
<div class="overline">Enterprise Cybersecurity Operations Lab / Investigation 020</div>
<h1>Integrated SOC Operations Dashboard</h1>
<p>Offline case management, analyst workload and lifecycle performance overview. Filters operate locally in your browser.</p>
<div class="notice"><strong>SYNTHETIC TRAINING DATA</strong> - Not a live SOC feed, not confirmed incidents, and not real MTTA/MTTR performance. Lifecycle timestamps are simulated.</div>
<section class="stats">
'@)
$stats = @(
    @('Total cases', [string]$total, 'Case queue'),
    @('Open / closed', "$open / $closed", 'Current synthetic lifecycle'),
    @('High severity', [string]$high, 'High-priority findings'),
    @('Analyst review', [string]$review, 'Requires review')
)
foreach ($s in $stats) {
    [void]$sb.AppendLine("<div class='stat'><div class='label'>$(Escape-Html $s[0])</div><div class='value'>$(Escape-Html $s[1])</div><div class='detail'>$(Escape-Html $s[2])</div></div>")
}
[void]$sb.AppendLine('</section><div class="panels"><section class="panel"><h2>Lifecycle performance</h2>')
[void]$sb.AppendLine("<div class='metric'><span>Mean time to acknowledge</span><strong>$(Escape-Html $mtta) min</strong></div><p>MTTA sample size: $mttaN acknowledged cases</p>")
[void]$sb.AppendLine("<div class='metric'><span>Mean time to resolve</span><strong>$(Escape-Html $mttr) min</strong></div><p>MTTR sample size: $mttrN resolved cases</p>")
[void]$sb.AppendLine('<p>Missing acknowledgements are excluded from MTTA. Open cases are excluded from MTTR.</p></section><section class="panel"><h2>Severity distribution</h2>')
foreach ($sev in @('Critical','High','Medium','Low','Informational','Unclassified')) {
    $count = @($cases | Where-Object { $_.Severity -eq $sev }).Count
    if ($count -eq 0) { continue }
    $pct = [math]::Round((100.0 * $count / $total), 1).ToString('0.0', [System.Globalization.CultureInfo]::InvariantCulture)
    [void]$sb.AppendLine("<div class='metric'><span>$(Escape-Html $sev)</span><span>$count / $total</span></div><div class='track'><div class='bar' style='width:$pct%'></div></div>")
}
[void]$sb.AppendLine('</section></div><section class="panel"><h2>SOC case queue</h2>')
[void]$sb.AppendLine(@'
<div class="controls"><input id="caseSearch" type="search" aria-label="Search case queue" placeholder="Search case, host, indicator, or technique">
<select id="statusFilter" aria-label="Filter by status"><option value="">All statuses</option><option value="Open">Open</option><option value="Closed">Closed</option></select>
<select id="severityFilter" aria-label="Filter by severity"><option value="">All severities</option><option value="Critical">Critical</option><option value="High">High</option><option value="Medium">Medium</option><option value="Low">Low</option><option value="Informational">Informational</option><option value="Unclassified">Unclassified</option></select>
<select id="reviewFilter" aria-label="Filter by review status"><option value="">All review statuses</option><option value="Yes">Review needed</option><option value="No">Routine</option></select></div>
<p id="visibleCount" role="status" aria-live="polite"></p><div class="scroll"><table><thead><tr><th>Case</th><th>Finding</th><th>Severity</th><th>Priority</th><th>Status</th><th>Review</th><th>Host</th><th>Disposition</th></tr></thead><tbody id="caseRows">
'@)
foreach ($c in $cases) {
    $reviewLabel = if ($c.RequiresReview) { 'Yes' } else { 'No' }
    $searchText = @($c.CaseID,$c.FindingID,$c.Host,$c.User,$c.Indicators,$c.Techniques,$c.Disposition) -join ' '
    [void]$sb.AppendLine("<tr data-status='$(Escape-Html $c.Status)' data-severity='$(Escape-Html $c.Severity)' data-review='$reviewLabel' data-search='$(Escape-Html $searchText)'><td>$(Escape-Html $c.CaseID)</td><td>$(Escape-Html $c.FindingID)</td><td><span class='pill $(Escape-Html $c.Severity)'>$(Escape-Html $c.Severity)</span></td><td>$(Escape-Html $c.Priority)</td><td><span class='pill $(Escape-Html $c.Status)'>$(Escape-Html $c.Status)</span></td><td>$reviewLabel</td><td>$(Escape-Html $c.Host)</td><td>$(Escape-Html $c.Disposition)</td></tr>")
}
[void]$sb.AppendLine('</tbody></table></div></section><section class="panel"><h2>Case details</h2><p>Expand a case to review supporting synthetic metadata and lifecycle timestamps.</p>')
foreach ($c in $cases) {
    [void]$sb.AppendLine("<details class='case-details'><summary>$(Escape-Html $c.CaseID) - $(Escape-Html $c.Severity) - $(Escape-Html $c.Status)</summary><div class='detail-grid'>")
    foreach ($entry in @(
        @('Source finding',$c.FindingID),@('Account',$c.User),@('Observed at',$c.ObservedAt),
        @('Indicators',$c.Indicators),@('ATT&CK candidates',$c.Techniques),@('Illustrative risk score',$c.RiskScore),
        @('Created at',$c.CreatedAt),@('Acknowledged at',$c.AcknowledgedAt),@('Resolved at',$c.ResolvedAt),
        @('MTTA (minutes)',$c.MTTA),@('MTTR (minutes)',$c.MTTR),@('Disposition',$c.Disposition)
    )) {
        $val = if ([string]::IsNullOrWhiteSpace([string]$entry[1])) { 'Not supplied' } else { [string]$entry[1] }
        [void]$sb.AppendLine("<div><b>$(Escape-Html $entry[0]):</b> $(Escape-Html $val)</div>")
    }
    [void]$sb.AppendLine('</div></details>')
}
[void]$sb.AppendLine(@'
</section><div class="footer">Generated locally | Source: Investigation 018 queue + Investigation 019 metrics + synthetic findings | No external network requests</div>
<script>
(function(){
  'use strict';
  const rows = Array.from(document.querySelectorAll('#caseRows tr'));
  const search = document.getElementById('caseSearch');
  const status = document.getElementById('statusFilter');
  const severity = document.getElementById('severityFilter');
  const review = document.getElementById('reviewFilter');
  const counter = document.getElementById('visibleCount');
  function applyFilters(){
    const text = search.value.toLowerCase().trim();
    let shown = 0;
    for(const r of rows){
      const visible = (!text || r.dataset.search.toLowerCase().includes(text)) &&
        (!status.value || r.dataset.status === status.value) &&
        (!severity.value || r.dataset.severity === severity.value) &&
        (!review.value || r.dataset.review === review.value);
      r.hidden = !visible;
      if(visible) shown++;
    }
    counter.textContent = shown + ' of ' + rows.length + ' cases shown';
  }
  for(const el of [search,status,severity,review]) el.addEventListener('input',applyFilters);
  applyFilters();
})();
</script></body></html>
'@)
$outputParent = Split-Path -Parent $OutputFile
if ($outputParent -and -not (Test-Path -LiteralPath $outputParent -PathType Container)) {
    New-Item -ItemType Directory -Path $outputParent -Force | Out-Null
}
[System.IO.File]::WriteAllText($OutputFile, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Dashboard generated: $OutputFile"
Write-Host "SOC overview: $total cases; Open: $open; Closed: $closed; High: $high; Review: $review; MTTA: $mtta minutes (n=$mttaN); MTTR: $mttr minutes (n=$mttrN)"
