<#
.SYNOPSIS
  Automated local data-engineering runner for v3_pipeline (Windows PowerShell 5.1).

.DESCRIPTION
  Runs reproducible, validated stages without silently succeeding on empty inputs:
    -Mode ingest-and-audit : Ingest raw_captures -> validate non-empty JSONL ->
                             audit_and_split -> export blinded human audit CSV.
    -Mode kappa            : Validate filled human annotations -> compute Cohen's kappa.
    -Mode train            : Validate dataset + splits -> run modeling.run_experiment.

.EXAMPLE
  .\run_pipeline.ps1 -Mode ingest-and-audit
  .\run_pipeline.ps1 -Mode ingest-and-audit -Clean
  .\run_pipeline.ps1 -Mode kappa
  .\run_pipeline.ps1 -Mode train -Epochs 35 -Seeds 42,43,44
#>

param(
    [ValidateSet("ingest-and-audit", "kappa", "train")]
    [string]$Mode = "ingest-and-audit",
    [string]$RawRoot = "raw_captures",
    [string]$OutDir = "data_v3",
    [string]$ResultsDir = "results_v3",
    [int]$AuditSize = 600,
    [string]$AnnotationsCsv = "",
    [string]$AnnotatedCsv = "",
    [string]$KeyCsv = "",
    [int]$Epochs = 35,
    [string]$Seeds = "42,43,44",
    [switch]$Fast,
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
$PipelineRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$PY = "D:\Context-Aware AI Detection of Multi-Stage Injection Attacks\venv\Scripts\python.exe"

if (-not (Test-Path $PY)) {
    Write-Error "Python venv not found at: $PY"
    exit 1
}

Push-Location $PipelineRoot
try {
    switch ($Mode) {
        "ingest-and-audit" {
            if ($Clean -and (Test-Path $OutDir)) {
                Write-Host "[run_pipeline] Cleaning $OutDir ..."
                Remove-Item -Recurse -Force $OutDir
            }

            Write-Host "[run_pipeline] Step 1/3: Ingesting captures from '$RawRoot' -> '$OutDir' ..."
            $ingestArgs = @("-m", "collector.ingest_captures", "--raw-root", $RawRoot, "--out-dir", $OutDir)
            if ($AnnotationsCsv -ne "") {
                $ingestArgs += @("--annotations-csv", $AnnotationsCsv)
            }
            & $PY @ingestArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

            $repPath = Join-Path $OutDir "ingest_report.json"
            $rep = Get-Content -Path $repPath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($rep.total_sessions -le 0) {
                Write-Warning "0 sessions found under '$RawRoot'. Stopping before audit/split so empty outputs are not treated as valid data."
                exit 2
            }

            Write-Host "`n[run_pipeline] Step 2/3: Verifying JSONL schema & UTF-8 integrity ..."
            $allJsonl = Join-Path $OutDir "all_sessions.jsonl"
            & $PY -c "import json, sys; req={'session_id','app','tool_profile','archetype','auth_state','requests'}; lines=0; bad=0; f=open(sys.argv[1], encoding='utf-8-sig'); [((lines:=lines+1), (obj:=json.loads(line)), (bad:=bad+(0 if req<=obj.keys() else 1))) for line in f if line.strip()]; f.close(); print(f'  Schema check OK: {lines} session lines, {bad} errors'); sys.exit(1 if bad else 0)" $allJsonl
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

            Write-Host "`n[run_pipeline] Step 3/3: Auditing quality, generating splits_v3.json, and exporting blinded audit CSV ..."
            & $PY -m collector.audit_and_split --input $allJsonl --out-dir $OutDir --export-audit --audit-size $AuditSize
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

            Write-Host "`n[run_pipeline] Files in '$OutDir':"
            Get-ChildItem -Path $OutDir -File | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
            Write-Host "NEXT STEP: Have Annotator 1 and Annotator 2 independently fill human_label_annotator1 and human_label_annotator2 (0-4) in '$OutDir\human_audit_sheet_blind.csv' without opening 'human_audit_key_SECRET.csv', then run: .\run_pipeline.ps1 -Mode kappa"
        }

        "kappa" {
            if ($AnnotatedCsv -eq "") { $AnnotatedCsv = Join-Path $OutDir "human_audit_sheet_blind.csv" }
            if ($KeyCsv -eq "")       { $KeyCsv       = Join-Path $OutDir "human_audit_key_SECRET.csv" }
            if (-not (Test-Path $AnnotatedCsv)) { Write-Error "Missing annotated CSV: $AnnotatedCsv"; exit 1 }
            if (-not (Test-Path $KeyCsv))       { Write-Error "Missing key CSV: $KeyCsv"; exit 1 }

            Write-Host "[run_pipeline] Computing Cohen's kappa from '$AnnotatedCsv' ..."
            & $PY -m collector.audit_and_split --compute-kappa --annotated-csv $AnnotatedCsv --key-csv $KeyCsv --out-dir $OutDir
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

            $kPath = Join-Path $OutDir "kappa_report.json"
            $kRep = Get-Content -Path $kPath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($kRep.annotator1_vs_annotator2.n -le 0 -and $kRep.auto_rubric_vs_annotator1.n -le 0 -and $kRep.auto_rubric_vs_annotator2.n -le 0) {
                Write-Warning "kappa_report.json has n=0. Please populate annotator columns first."
                exit 2
            }
        }

        "train" {
            $allJsonl = Join-Path $OutDir "all_sessions.jsonl"
            $splitsPath = Join-Path $OutDir "splits_v3.json"
            if (-not (Test-Path $allJsonl))    { Write-Error "Missing dataset: $allJsonl"; exit 1 }
            if (-not (Test-Path $splitsPath))  { Write-Error "Missing splits: $splitsPath"; exit 1 }
            if ((Get-Item $allJsonl).Length -eq 0) { Write-Error "Dataset file is empty: $allJsonl"; exit 1 }

            $seedList = $Seeds -split "[,;\s]+" | Where-Object { $_ -ne "" }
            $expArgs = @("-m", "modeling.run_experiment", "--input", $allJsonl, "--splits", $splitsPath, "--out-dir", $ResultsDir, "--epochs", "$Epochs", "--seeds")
            foreach ($s in $seedList) { $expArgs += "$s" }
            if ($Fast) { $expArgs += "--fast" }

            Write-Host "[run_pipeline] Running modeling.run_experiment -> '$ResultsDir' ..."
            & $PY @expArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
    }
} finally {
    Pop-Location
}
