param([string]$Python = ".\.venv\Scripts\python.exe")

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$temporaryName = '.test-tmp-phase5-' + [guid]::NewGuid().ToString('N')
$temporaryPath = Join-Path $projectRoot $temporaryName
if (Test-Path -LiteralPath $temporaryPath) { throw 'Temporary directory already exists.' }
$exitCode = 1
try {
    Push-Location -LiteralPath $projectRoot
    & $Python -m pytest -p no:cacheprovider --basetemp $temporaryPath
    $exitCode = $LASTEXITCODE
}
finally {
    if (Test-Path -LiteralPath $temporaryPath) {
        $resolvedPath = (Resolve-Path -LiteralPath $temporaryPath).Path
        if ([System.IO.Path]::GetDirectoryName($resolvedPath) -ne $projectRoot -or
            [System.IO.Path]::GetFileName($resolvedPath) -ne $temporaryName) {
            throw 'Temporary path is outside the expected project directory.'
        }
        Remove-Item -LiteralPath $resolvedPath -Recurse -Force
    }
    Pop-Location
}
exit $exitCode
