#!/usr/bin/env python3
"""Run Python/Rust natively on Windows and Dive/umoci inside WSL2."""

from __future__ import annotations

import argparse
import csv
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PLATFORM = "linux/amd64"
FINDING_KEYS = (
    "version_id", "original_path", "layer_index", "tar_entry_index", "content_sha256",
    "size", "retirement_reason", "cause_layer", "cause_path", "final_path_status",
    "same_content_visible",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", prefix=".hybrid-", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8-sig", newline="", suffix=".csv", prefix=".hybrid-", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        writer = csv.DictWriter(stream, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def run_process(command: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, timeout: int = 1800) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        completed = subprocess.run(command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", check=False, timeout=timeout)
        returncode, stdout, stderr = completed.returncode, completed.stdout, completed.stderr
    except subprocess.TimeoutExpired as exc:
        returncode, stdout, stderr = -124, exc.stdout or "", f"timeout after {timeout}s\n{exc.stderr or ''}"
    except OSError as exc:
        returncode, stdout, stderr = -1, "", f"{type(exc).__name__}: {exc}"
    return {"command": command, "returncode": returncode, "elapsed_seconds": time.perf_counter() - started, "stdout": stdout[-65536:], "stderr": stderr[-65536:]}


def summary(document: dict[str, Any] | None) -> dict[str, Any]:
    if not document:
        return {}
    return {key: document.get(key) for key in ("manifest_digest", "platform", "layers", "tar_entries", "regular_versions", "residual_count")}


def finding_set(document: dict[str, Any] | None) -> set[tuple[Any, ...]]:
    if not document:
        return set()
    return {tuple(item.get(key) for key in FINDING_KEYS) for item in document.get("findings", [])}


def windows_to_wsl(path: Path) -> str:
    resolved = path.resolve()
    drive = resolved.drive.rstrip(":").lower()
    relative = resolved.relative_to(resolved.anchor).as_posix()
    return f"/mnt/{drive}/{relative}"


def pending_ids(real_root: Path, explicit: list[str] | None, all_samples: bool) -> list[str]:
    available = {path.name for path in (real_root / "samples").iterdir() if path.is_dir() and path.name.startswith("R")}
    if explicit:
        selected = set(explicit)
    elif all_samples:
        selected = available
    else:
        with (real_root / "reports" / "Bang_kiem_thu.csv").open("r", encoding="utf-8-sig", newline="") as stream:
            selected = {row.get("Bộ test", "") for row in csv.DictReader(stream) if row.get("Kết quả (Đúng / Sai / Chưa đánh giá)") == "Chưa đánh giá"}
    missing = sorted(selected - available)
    if missing:
        raise ValueError(f"sample directories not found: {missing}")
    return sorted(selected, key=lambda value: int(value[1:]))


def run_sample(sample_id: str, repo_root: Path, real_root: Path, run_root: Path, rust_binary: Path, helper: Path, dive: Path, umoci: Path) -> dict[str, Any]:
    layout = real_root / "samples" / sample_id / "layout"
    output = run_root / sample_id
    output.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(repo_root / "src")
    python_json = output / "analysis.json"
    python_csv = output / "findings.csv"
    python_run = run_process([sys.executable, "-m", "oci_analyzer", "analyze", str(layout), "--platform", PLATFORM, "--json", str(python_json), "--csv", str(python_csv)], cwd=repo_root, env=environment)
    try:
        python_document = load_json(python_json) if python_json.exists() else None
    except (OSError, json.JSONDecodeError):
        python_document = None
    python_status = "PASS" if python_run["returncode"] == 0 and python_document is not None else "FAIL"

    rust_json = output / "rust_analysis.json"
    rust_csv = output / "rust_findings.csv"
    rust_run = run_process([str(rust_binary), "analyze", str(layout), "--platform", PLATFORM, "--quiet", "--json", str(rust_json), "--csv", str(rust_csv)], cwd=repo_root)
    try:
        rust_document = load_json(rust_json) if rust_json.exists() else None
    except (OSError, json.JSONDecodeError):
        rust_document = None
    rust_status = "PASS" if rust_run["returncode"] == 0 and rust_document is not None else "FAIL"

    wsl_command = ["wsl.exe", "-d", "Ubuntu", "--", "python3", windows_to_wsl(helper), "--sample-id", sample_id, "--layout", windows_to_wsl(layout), "--output", windows_to_wsl(output), "--dive", windows_to_wsl(dive), "--umoci", windows_to_wsl(umoci)]
    wsl_run = run_process(wsl_command, cwd=repo_root, timeout=3600)
    try:
        wsl_document = load_json(output / "wsl_execution.json") if (output / "wsl_execution.json").exists() else None
    except (OSError, json.JSONDecodeError):
        wsl_document = None

    previous_path = real_root / "evidence" / "benchmark_150" / sample_id / "analysis.json"
    try:
        previous_document = load_json(previous_path) if previous_path.exists() else None
    except (OSError, json.JSONDecodeError):
        previous_document = None
    current_summary = summary(python_document)
    previous_summary = summary(previous_document)
    changed_fields = {key: {"previous": previous_summary.get(key), "rerun": current_summary.get(key)} for key in set(previous_summary) | set(current_summary) if previous_summary.get(key) != current_summary.get(key)}
    python_rust_equal = bool(python_document and rust_document and summary(python_document) == summary(rust_document) and finding_set(python_document) == finding_set(rust_document))
    try:
        ground_truth = load_json(real_root / "samples" / sample_id / "ground_truth.json")
    except (OSError, json.JSONDecodeError):
        ground_truth = None
    ground_truth_match = bool(python_document and ground_truth and finding_set(python_document) == finding_set(ground_truth))
    record = {
        "sample_id": sample_id,
        "environment": "Windows Python + Windows Rust; WSL2 Skopeo/Dive/umoci",
        "python_status": python_status,
        "python": python_run,
        "rust_status": rust_status,
        "rust": rust_run,
        "python_summary": summary(python_document),
        "rust_summary": summary(rust_document),
        "python_rust_equal": python_rust_equal,
        "ground_truth_status": ground_truth.get("ground_truth_status") if ground_truth else None,
        "ground_truth_match": ground_truth_match,
        "changed_fields": changed_fields,
        "wsl_status": "PASS" if wsl_run["returncode"] == 0 and wsl_document else "FAIL",
        "wsl_launcher": wsl_run,
        "skopeo_status": wsl_document.get("skopeo_status") if wsl_document else "FAIL",
        "skopeo_seconds": wsl_document.get("skopeo", {}).get("elapsed_seconds") if wsl_document else None,
        "dive_status": wsl_document.get("dive_status") if wsl_document else "FAIL",
        "dive_seconds": wsl_document.get("dive", {}).get("elapsed_seconds") if wsl_document else None,
        "dive_layer_count": wsl_document.get("dive_layer_count") if wsl_document else None,
        "umoci_status": wsl_document.get("umoci_status") if wsl_document else "FAIL",
        "umoci_seconds": wsl_document.get("umoci", {}).get("elapsed_seconds") if wsl_document else None,
        "umoci_comparison": wsl_document.get("umoci_comparison") if wsl_document else None,
        "evidence_dir": str(output),
    }
    write_json(output / "execution.json", record)
    return record


def stats(records: list[dict[str, Any]], seconds_key: str, status_key: str) -> dict[str, Any]:
    values = [record[seconds_key] for record in records if record.get(status_key) == "PASS" and record.get(seconds_key) is not None]
    if not values:
        return {"n": 0, "mean": None, "median": None, "p95": None}
    ordered = sorted(values)
    return {"n": len(values), "mean": statistics.mean(values), "median": statistics.median(values), "p95": ordered[max(0, min(len(ordered) - 1, int(len(ordered) * .95 + .999999) - 1))]}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--sample-id", action="append", dest="sample_ids")
    args = parser.parse_args()
    repo_root = Path(__file__).resolve().parents[1]
    project_root = repo_root.parent
    real_root = repo_root / "dataset" / "dataset" / "real"
    sample_ids = pending_ids(real_root, args.sample_ids, args.all)
    rust_binary = repo_root / "src" / "rust_analyzer" / "target" / "release" / "oci-forensics-rust.exe"
    if not rust_binary.is_file():
        raise SystemExit(f"native Rust binary not found: {rust_binary}")
    run_id = "hybrid_windows_wsl_rerun_" + datetime.now().strftime("%Y%m%d_%H%M%S")
    run_root = real_root / "evidence" / run_id
    run_root.mkdir(parents=True, exist_ok=False)
    helper = repo_root / "scripts" / "run_wsl_tools_for_sample.py"
    dive = project_root / "tools" / "installers" / "dive-v0.13.1" / "dive"
    umoci = project_root / "tools" / "installers" / "umoci-v0.6.0" / "umoci"
    records = []
    started = time.perf_counter()
    for index, sample_id in enumerate(sample_ids, start=1):
        record = run_sample(sample_id, repo_root, real_root, run_root, rust_binary, helper, dive, umoci)
        records.append(record)
        print(f"[{index:03d}/{len(sample_ids):03d}] {sample_id} python={record['python_status']} {record['python']['elapsed_seconds']:.3f}s rust={record['rust_status']} {record['rust']['elapsed_seconds']:.3f}s dive={record['dive_status']} {record['dive_seconds'] or 0:.3f}s umoci={record['umoci_status']} {record['umoci_seconds'] or 0:.3f}s", flush=True)
    payload = {
        "run_id": run_id,
        "generated_at": utc_now(),
        "sample_count": len(records),
        "sample_ids": sample_ids,
        "platform": PLATFORM,
        "measurement_method": {"windows_analyzer_and_rust": "time.perf_counter around native Windows subprocess", "wsl_tools": "time.perf_counter inside WSL helper; WSL launcher overhead recorded separately", "dataset_preparation_excluded": True},
        "status_counts": {key: {status: sum(1 for record in records if record.get(key) == status) for status in ("PASS", "FAIL", "MISMATCH", "NOT_EVALUATED")} for key in ("python_status", "rust_status", "skopeo_status", "dive_status", "umoci_status")},
        "runtime_stats_seconds": {"python": {"n": 0, "mean": None, "median": None, "p95": None}, "rust": {"n": 0, "mean": None, "median": None, "p95": None}, "skopeo": stats(records, "skopeo_seconds", "skopeo_status"), "dive": stats(records, "dive_seconds", "dive_status"), "umoci": stats(records, "umoci_seconds", "umoci_status")},
        "elapsed_seconds_total": time.perf_counter() - started,
        "records": records,
    }
    # Convert nested process records to concise timing fields for stats.
    payload["runtime_stats_seconds"]["python"] = stats([{"python": r["python"]["elapsed_seconds"], "python_status": r["python_status"]} for r in records], "python", "python_status")
    payload["runtime_stats_seconds"]["rust"] = stats([{"rust": r["rust"]["elapsed_seconds"], "rust_status": r["rust_status"]} for r in records], "rust", "rust_status")
    write_json(run_root / "summary.json", payload)
    fields = ["sample_id", "changed_fields", "python_status", "python_seconds", "rust_status", "rust_seconds", "python_rust_equal", "ground_truth_status", "ground_truth_match", "skopeo_status", "skopeo_seconds", "dive_status", "dive_seconds", "umoci_status", "umoci_seconds", "umoci_comparison_status", "evidence_dir"]
    rows = [{"sample_id": r["sample_id"], "changed_fields": json.dumps(r["changed_fields"], ensure_ascii=False, separators=(",", ":")), "python_status": r["python_status"], "python_seconds": r["python"]["elapsed_seconds"], "rust_status": r["rust_status"], "rust_seconds": r["rust"]["elapsed_seconds"], "python_rust_equal": r["python_rust_equal"], "ground_truth_status": r["ground_truth_status"], "ground_truth_match": r["ground_truth_match"], "skopeo_status": r["skopeo_status"], "skopeo_seconds": r["skopeo_seconds"], "dive_status": r["dive_status"], "dive_seconds": r["dive_seconds"], "umoci_status": r["umoci_status"], "umoci_seconds": r["umoci_seconds"], "umoci_comparison_status": (r["umoci_comparison"] or {}).get("status"), "evidence_dir": r["evidence_dir"]} for r in records]
    report_json = real_root / "reports" / f"{run_id}.json"
    report_csv = real_root / "reports" / f"{run_id}.csv"
    write_json(report_json, payload)
    write_csv(report_csv, fields, rows)
    print(f"RUN_ID={run_id}")
    print(f"SUMMARY={run_root / 'summary.json'}")
    print(f"REPORT_JSON={report_json}")
    print(f"REPORT_CSV={report_csv}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
