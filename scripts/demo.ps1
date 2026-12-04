param([string]$BaseUrl = 'http://127.0.0.1:8080', [string]$PrincipalsFile = './principals.json')
$ErrorActionPreference = 'Stop'
$principals = Get-Content -LiteralPath $PrincipalsFile -Raw | ConvertFrom-Json
$run = [guid]::NewGuid().ToString('N')

function Send-Request($Path, $PrincipalId, $Body, $Key) {
    $principal = $principals | Where-Object id -eq $PrincipalId
    if (-not $principal) { throw "Missing demo principal $PrincipalId" }
    $headers = @{ Authorization = "Bearer $($principal.token)" }
    if ($Key) { $headers['Idempotency-Key'] = $Key }
    $request = @{ Uri = "$BaseUrl$Path"; Headers = $headers }
    if ($null -ne $Body) {
        $request.Method = 'POST'
        $request.ContentType = 'application/json'
        $request.Body = ConvertTo-Json -InputObject $Body -Depth 12 -Compress
    }
    Invoke-RestMethod @request
}

$fixture = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../testdata/assessment.json') -Raw
$expected = @{ safe = 'ALLOW'; privileged = 'DENY'; vpn = 'REVIEW'; port = 'ALLOW' }
foreach ($variant in 'safe','privileged','vpn','port') {
    $body = ConvertFrom-Json -InputObject $fixture
    if ($variant -eq 'privileged') { $body.workload.privileged = $true }
    if ($variant -eq 'vpn') { $body.workload.declared_purpose = 'vpn' }
    if ($variant -in 'vpn','port') { $body.workload.ports[0].port = 1194 }
    $assessment = Send-Request '/v1/assessments' 'demo_assessor' $body "$run-$variant"
    if ($assessment.decision -ne $expected[$variant]) { throw "Unexpected decision for $variant" }
    $assessment | Select-Object assessment_id, decision, policy_version, findings | Format-List
}

$event = @{
    tenant_id = 'tenant_demo'; service_id = 'service_api'; deployment_id = 'dep_demo'
    source_id = 'fixture_demo'; event_id = "$run-1"; occurred_at = [DateTime]::UtcNow.ToString('o')
    event_type = 'unauthorized_network_access'
    attributes = @{ target_class = 'protected-platform-service'; result = 'denied' }
}
$first = Send-Request '/v1/runtime-events' 'demo_sensor' $event
$duplicate = Send-Request '/v1/runtime-events' 'demo_sensor' $event
if (-not $duplicate.duplicate -or $first.alert_id -ne $duplicate.alert_id) { throw 'Event replay was not deduplicated' }
$event.event_id = "$run-2"
$second = Send-Request '/v1/runtime-events' 'demo_sensor' $event
if ($first.alert_id -ne $second.alert_id) { throw 'Matching events did not correlate' }
$alert = Send-Request "/v1/alerts/$($first.alert_id)" 'demo_operator'
$alert | Format-List id, rule_id, status, occurrence_count, coverage
$simulation = Send-Request "/v1/alerts/$($first.alert_id)/simulate" 'demo_operator' @{
    action = 'QUARANTINE'; reason = 'Local demo walkthrough'
}
if ($simulation.status -ne 'SIMULATED') { throw 'Unexpected response simulation status' }
$simulation | Format-List alert_id, action, status
$audit = Send-Request '/v1/audit' 'demo_operator'
$audit | Select-Object -First 6 |
    Format-Table action, resource_id, reason
