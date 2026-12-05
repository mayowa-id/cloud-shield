param([string]$OutputFile = './principals.json')
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $OutputFile) { throw 'Demo principals file already exists' }
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $people = @(
        @{ id = 'demo_assessor'; tenant_id = 'tenant_demo'; source_id = 'demo_assessor'; scopes = @('assess') }
        @{ id = 'demo_sensor'; tenant_id = 'tenant_demo'; source_id = 'fixture_demo'; scopes = @('ingest') }
        @{ id = 'demo_operator'; tenant_id = 'tenant_demo'; scopes = @('read','operate') }
        @{ id = 'demo_policy_auditor'; tenant_id = 'tenant_demo'; scopes = @('policy_audit') }
        @{ id = 'other_reader'; tenant_id = 'tenant_other'; scopes = @('read') }
    )
    foreach ($person in $people) {
        $bytes = New-Object byte[] 32
        $rng.GetBytes($bytes)
        $person['token'] = [Convert]::ToBase64String($bytes)
    }
    $json = ConvertTo-Json -InputObject $people -Depth 4
    [IO.File]::WriteAllText($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFile), $json)
} finally {
    $rng.Dispose()
}
