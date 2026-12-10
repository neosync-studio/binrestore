$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

Write-Host "== binrestore setup ==" -ForegroundColor Cyan
Write-Host "project root: $root"

$python = $null
$candidates = @()
if ($env:BINRESTORE_PYTHON) { $candidates += $env:BINRESTORE_PYTHON }
$candidates += @('python', 'python3', 'py -3')
foreach ($c in $candidates) {
    try {
        $exe, $extra = $c.Split(' ', 2)
        $ver = & $exe $extra -c "import sys;print('%d.%d' % sys.version_info[:2])" 2>$null
        if ($LASTEXITCODE -eq 0 -and $ver -match '^(3\.(9|1\d|2\d))$') {
            $python = $c
            break
        }
    } catch { }
}
if (-not $python) {
    Write-Host "Python 3.9+ not found. Install it first: https://www.python.org/downloads/" -ForegroundColor Red
    exit 1
}
Write-Host "using interpreter: $python"

$venvPy = "$root\.venv\Scripts\python.exe"
if (-not (Test-Path $venvPy)) {
    Write-Host "creating .venv ..."
    $exe, $extra = $python.Split(' ', 2)
    & $exe $extra -m venv "$root\.venv"
} else {
    Write-Host ".venv already exists, skipping"
}

Write-Host "installing dependencies ..."
& $venvPy -m pip install --upgrade pip --quiet --disable-pip-version-check
if ($env:PIP_INDEX_URL) {
    Write-Host "using index: $env:PIP_INDEX_URL"
    & $venvPy -m pip install -r "$root\requirements.txt" -i $env:PIP_INDEX_URL --disable-pip-version-check
} else {
    & $venvPy -m pip install -r "$root\requirements.txt" --disable-pip-version-check
}
if ($LASTEXITCODE -ne 0) {
    Write-Host "dependency install failed, check your network." -ForegroundColor Red
    exit 1
}

Write-Host "registering binrestore command ..."
& $venvPy -m pip install -e "$root" --quiet --disable-pip-version-check

$env:PYTHONPATH = "$root\src"
$env:PYTHONIOENCODING = 'utf-8'
Write-Host ""
Write-Host "running selftest ..." -ForegroundColor Cyan
& $venvPy -m binrestore selftest

Write-Host ""
Write-Host "done." -ForegroundColor Green
Write-Host "try:"
Write-Host "  .\binrestore.bat info samples\loop.bin --mode raw --base 0x1000 --bits 64"
Write-Host "  .\binrestore.bat dec  samples\loop.bin --mode raw --base 0x1000 --bits 64"
Write-Host "  .\binrestore.bat selftest"
Write-Host ""
Write-Host "the differ case needs a corpus shared library. Build it first:"
Write-Host "  .\.venv\Scripts\python.exe scripts\build_corpus.py"
Write-Host "  .\binrestore.bat differ out\diff_corpus.dll -n 0 --rounds 64"
Write-Host ""
Write-Host "differ and scripts/compile_gate.py need a C compiler (gcc/clang/cc/MSVC)."
Write-Host "If you have none:  .\.venv\Scripts\python.exe -m pip install ziglang"
