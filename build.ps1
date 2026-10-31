param([switch]$Demo, [switch]$MySql, [ValidateRange(1, 100000)][int]$Records = 3)
$ErrorActionPreference = 'Stop'
$previousConsoleOutputEncoding = [Console]::OutputEncoding
$previousPipelineOutputEncoding = $OutputEncoding
Push-Location $PSScriptRoot
try {
    # Java's demo writes UTF-8. Match native output decoding and the console code page.
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $OutputEncoding = [Console]::OutputEncoding
    $mavenCommand = Get-Command mvn -ErrorAction SilentlyContinue
    $localMaven = Join-Path $PSScriptRoot '.tools\apache-maven-3.9.9\bin\mvn.cmd'
    if ($mavenCommand) { $mavenPath = $mavenCommand.Source }
    elseif (Test-Path -LiteralPath $localMaven) { $mavenPath = $localMaven }
    else { throw 'Maven 3.9+ is required. Install Maven and run this script again.' }
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
        throw 'Node.js 22+ and npm are required for formatting checks.'
    }
    if (-not (Test-Path -LiteralPath 'node_modules/prettier/bin/prettier.cjs')) {
        throw 'Formatting tools are missing. Run npm ci before building.'
    }
    & npm run format:check
    if ($LASTEXITCODE -ne 0) { throw 'Formatting check failed. Run npm run format and retry.' }
    $buildArguments = @('-Dmaven.repo.local=.m2/repository', '--batch-mode', 'verify')
    if ($MySql) { $buildArguments += '-Pmysql-it' }
    & $mavenPath @buildArguments
    if ($LASTEXITCODE -ne 0) { throw "Build failed (exit $LASTEXITCODE)" }
    if ($Demo) {
        & java '-Dfile.encoding=UTF-8' -jar security-demo/target/jpa-security-demo-0.1.0-SNAPSHOT.jar $Records
        if ($LASTEXITCODE -ne 0) { throw "Demo failed (exit $LASTEXITCODE)" }
    }
} finally {
    [Console]::OutputEncoding = $previousConsoleOutputEncoding
    $OutputEncoding = $previousPipelineOutputEncoding
    Pop-Location
}
