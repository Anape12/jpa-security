param([int]$Port = 13316)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$variables = @{
    JPA_MYSQL_TEST_PORT = "$Port"
    JPA_MYSQL_HOST_URL = "jdbc:mysql://127.0.0.1:$Port/"
    JPA_MYSQL_ADMIN_PASSWORD = 'integration-root-only'
    JPA_MYSQL_DATA_PASSWORD = 'integration-data-only'
    JPA_MYSQL_VAULT_PASSWORD = 'integration-vault-only'
}
$previous = @{}
foreach ($name in $variables.Keys) {
    $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    [Environment]::SetEnvironmentVariable($name, $variables[$name], 'Process')
}
$composeFile = Join-Path $PSScriptRoot 'compose.yml'
$projectName = 'jpa-security-it-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
try {
    & docker compose -p $projectName -f $composeFile up -d --wait --wait-timeout 240
    if ($LASTEXITCODE -ne 0) { throw 'MySQL test environment failed to start.' }
    & (Join-Path $projectRoot 'build.ps1') -MySql
} finally {
    & docker compose -p $projectName -f $composeFile down
    foreach ($name in $variables.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process')
    }
}
