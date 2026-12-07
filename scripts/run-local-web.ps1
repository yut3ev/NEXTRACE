$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Port = if ($env:NEXTRACE_LOCAL_WEB_PORT) { $env:NEXTRACE_LOCAL_WEB_PORT } else { "1420" }

if ($env:NEXTRACE_SKIP_BUILD -ne "1") {
    Push-Location (Join-Path $Root "apps/desktop")
    try {
        npm run build
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    finally {
        Pop-Location
    }
}

$VenvPython = Join-Path $Root "engine\.venv\Scripts\python.exe"
$PythonExe = if (Test-Path $VenvPython) { $VenvPython } else { "python" }

$env:PYTHONPATH = Join-Path $Root "engine"
& $PythonExe -m nextrace.cli --web --web-root (Join-Path $Root "apps/desktop/dist") --port $Port
