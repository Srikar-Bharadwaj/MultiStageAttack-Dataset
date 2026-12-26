<#
.SYNOPSIS
  One-command automated pipeline using ALL existing local datasets + CSIC 2010.

.DESCRIPTION
  Runs end-to-end with zero manual captures required:
    1. collector.build_combined_existing  (SQLrequests [external telemetry stripped]
       + Project-Dataset/Stage_2..4 + live augmented_corpus.json + separate MongoDB export audit)
    2. modeling.run_experiment            (4-tier ladder, ablations, 5-fold CV, leave-one-source-out)
    3. modeling.eval_noncircular          (strict non-circular features vs rubric vs file-labels vs MongoDB)
    4. modeling.eval_csic2010             (public CSIC 2010 cross-application Tier-1 benchmark)

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\run_all_existing.ps1
#>

param(
    [int]$Epochs = 25,
    [string]$Seeds = "42,43",
    [switch]$Fast
)

$ErrorActionPreference = "Stop"
$PipelineRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$PY = "D:\Context-Aware AI Detection of Multi-Stage Injection Attacks\venv\Scripts\python.exe"

Push-Location $PipelineRoot
try {
    Write-Host "=== [1/4] Building clean combined corpus from existing local data + MongoDB audit ==="
    & $PY -m collector.build_combined_existing --out-dir data_combined
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "`n=== [2/4] Running 4-tier ladder, ablations, 5-fold CV & leave-one-source-out ==="
    $seedList = $Seeds -split "[,;\s]+" | Where-Object { $_ -ne "" }
    $expArgs = @("-m", "modeling.run_experiment", "--input", "data_combined/all_sessions.jsonl", "--splits", "data_combined/splits_v3.json", "--out-dir", "results_combined", "--epochs", "$Epochs", "--seeds")
    foreach ($s in $seedList) { $expArgs += "$s" }
    if ($Fast) { $expArgs += "--fast" }
    & $PY @expArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "`n=== [3/4] Running anti-circularity, label comparison & MongoDB legacy benchmark ==="
    & $PY -m modeling.eval_noncircular --input data_combined/all_sessions.jsonl --splits data_combined/splits_v3.json --mongodb-jsonl data_combined/mongodb_legacy_sessions.jsonl --out-dir results_combined
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "`n=== [4/4] Running public CSIC 2010 cross-application Tier-1 benchmark ==="
    & $PY -m modeling.eval_csic2010 --data-dir data_external/csic2010 --out-dir results_combined
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "`n=== DONE! All reports saved under data_combined\ and results_combined\ ==="
} finally {
    Pop-Location
}
