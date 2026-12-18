$ErrorActionPreference = "Stop"
$PytestArgs = @($args | ForEach-Object { [string]$_ })
$repo = Split-Path -Parent $PSScriptRoot

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker is required for the Linux test runner. Install Docker Desktop and start it first."
}
try {
    docker info *> $null
} catch {
    throw "The Linux test runner needs Docker Desktop running. Start Docker Desktop, then retry this command."
}
if ($LASTEXITCODE -ne 0) {
    throw "The Linux test runner needs Docker Desktop running. Start Docker Desktop, then retry this command."
}

$image = "cybershadow-tests:py313"
$maskFiles = @()
$isolationArgs = @()
$exitCode = 0
try {
    # The checkout is mounted read-only, but the host's secrets and live database must not be visible at all.
    foreach ($relative in @(".env", ".env.local", ".env.company", "deploy/company/.env.company")) {
        $candidate = Join-Path $repo $relative
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $mask = [System.IO.Path]::GetTempFileName()
            $maskFiles += $mask
            $source = $mask.Replace('\', '/')
            $isolationArgs += @("--mount", "type=bind,source=$source,target=/workspace/$relative,readonly")
        }
    }
    foreach ($relative in @("data", "backend/data")) {
        if (Test-Path -LiteralPath (Join-Path $repo $relative) -PathType Container) {
            $isolationArgs += @("--tmpfs", "/workspace/${relative}:rw,size=64m")
        }
    }

    docker build -f (Join-Path $repo "Dockerfile.test") -t $image $repo
    if ($LASTEXITCODE -ne 0) { throw "Docker image build failed." }

    $dockerArgs = @(
        "run", "--rm",
        "--read-only",
        "--network", "none",
        "--tmpfs", "/tmp:rw,exec,size=1g",
        "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-e", "HOME=/tmp",
        "-u", "10001:10001",
        "-v", "${repo}:/workspace:ro",
        "-w", "/workspace"
    ) + $isolationArgs + @(
        $image,
        "python", "-m", "pytest", "-q", "--basetemp=/tmp/pytest"
    )
    if ($PytestArgs) { $dockerArgs += $PytestArgs }
    & docker @dockerArgs
    $exitCode = $LASTEXITCODE
} finally {
    foreach ($mask in $maskFiles) {
        Remove-Item -LiteralPath $mask -Force -ErrorAction SilentlyContinue
    }
}
exit $exitCode
