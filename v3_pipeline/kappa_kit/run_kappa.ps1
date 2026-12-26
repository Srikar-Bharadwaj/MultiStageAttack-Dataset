<#
.SYNOPSIS
  Validate, merge, and score independent Annotator 1 & 2 CSVs (Option A).
#>
$ErrorActionPreference = "Stop"
$KitRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$PY = "D:\Context-Aware AI Detection of Multi-Stage Injection Attacks\venv\Scripts\python.exe"

Push-Location $KitRoot
try {
    & $PY ".\merge_and_score_kappa.py" --a1 "annotator_1_sheet.csv" --a2 "annotator_2_sheet.csv" --base "..\data_combined\human_audit_sheet_blind.csv" --key "..\data_combined\human_audit_key_SECRET.csv" --out-dir "."
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
