#!/usr/bin/env python3
"""Run the native Rust analyzer over the 150-image benchmark.

This runner deliberately writes Rust evidence beside the existing Python,
Dive, and umoci evidence.  It also appends one per-image Rust timing column to
the two existing benchmark CSV reports without changing their prior columns.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SAMPLE_RE = re.compile(r"R\d{3}\Z")
PLATFORM = "linux/amd64"
FINDING_KEYS = (
    "version_id",
    "original_path",
    "layer_index",
    "tar_entry_index",
    "content_sha256",
    "size",
    "retirement_reason",
    "cause_layer",
    "cause_path",
    "final_path_status",
    "same_content_visible",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", suffix=".json", prefix=".rust-", dir=path.parent,
        delete=False,
    ) as stream:
        temporary = Path(stream.name)
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def finding_key(item: dict[str, Any]) -> tuple[Any, ...]:
    return tuple(item.get(key) for key in FINDING_KEYS)


def finding_set(document: dict[str, Any]) -> set[tuple[Any, ...]]:
    return {finding_key(item) for item in document.get("findings", [])}


def summary(document: dict[str, Any]) -> dict[str, Any]:
    return {
        key: document.get(key)
        for key in (
            "manifest_digest",
            "platform",
            "layers",
            "tar_entries",
            "regular_versions",
            "residual_count",
        )
    }


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int((len(ordered) * fraction) + 0.999999) - 1))
    return ordered[index]


def runtime_stats(values: list[float]) -> dict[str, float | int | None]:
    return {
        "n": len(values),
        "mean": statistics.mean(values) if values else None,
        "median": statistics.median(values) if values else None,
        "p95": percentile(values, 0.95),
    }


def truncate(text: str, limit: int = 65536) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "\n[truncated]"


def run_sample(binary: Path, sample_dir: Path, evidence_dir: Path) -> dict[str, Any]:
    sample_id = sample_dir.name
    rust_json = evidence_dir / "rust_analysis.json"
    rust_csv = evidence_dir / "rust_findings.csv"
    execution_json = evidence_dir / "rust_execution.json"
    command = [
        str(binary),
        "analyze",
        str(sample_dir / "layout"),
        "--platform",
        PLATFORM,
        "--quiet",
        "--json",
        str(rust_json),
        "--csv",
        str(rust_csv),
    ]
    started_at = utc_now()
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        returncode = completed.returncode
        stdout = truncate(completed.stdout)
        stderr = truncate(completed.stderr)
    except OSError as exc:
        completed = None
        returncode = -1
        stdout = ""
        stderr = f"{type(exc).__name__}: {exc}"
    elapsed = time.perf_counter() - started
    completed_at = utc_now()

    rust_document: dict[str, Any] | None = None
    python_document: dict[str, Any] | None = None
    ground_truth: dict[str, Any] | None = None
    parse_error: str | None = None
    try:
        if rust_json.exists():
            rust_document = load_json(rust_json)
        else:
            parse_error = "Rust JSON output was not created"
        python_path = evidence_dir / "analysis.json"
        if python_path.exists():
            python_document = load_json(python_path)
        else:
            parse_error = parse_error or "Python analysis.json was not found"
        ground_truth_path = sample_dir / "ground_truth.json"
        if ground_truth_path.exists():
            ground_truth = load_json(ground_truth_path)
        else:
            parse_error = parse_error or "ground_truth.json was not found"
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        parse_error = f"output validation failed: {type(exc).__name__}: {exc}"

    rust_summary = summary(rust_document) if rust_document else {}
    python_summary = summary(python_document) if python_document else {}
    summary_mismatches = {
        key: {"rust": rust_summary.get(key), "python": python_summary.get(key)}
        for key in rust_summary.keys()
        if rust_summary.get(key) != python_summary.get(key)
    }
    rust_findings = finding_set(rust_document) if rust_document else set()
    python_findings = finding_set(python_document) if python_document else set()
    ground_truth_findings = finding_set(ground_truth) if ground_truth else set()
    python_equal = bool(rust_document and python_document and not summary_mismatches and rust_findings == python_findings)
    ground_truth_match = bool(ground_truth and rust_findings == ground_truth_findings)
    status = "PASS" if returncode == 0 and python_equal and ground_truth_match else "FAIL"
    reason = "process completed and Rust output matches Python and ground truth"
    if status != "PASS":
        reasons = []
        if returncode != 0:
            reasons.append(f"returncode={returncode}")
        if parse_error:
            reasons.append(parse_error)
        if summary_mismatches:
            reasons.append("summary mismatch")
        if rust_document and python_document and rust_findings != python_findings:
            reasons.append(
                f"Python finding mismatch (+{len(rust_findings - python_findings)}/-"
                f"{len(python_findings - rust_findings)})"
            )
        if ground_truth and rust_findings != ground_truth_findings:
            reasons.append(
                f"ground-truth mismatch (+{len(rust_findings - ground_truth_findings)}/-"
                f"{len(ground_truth_findings - rust_findings)})"
            )
        reason = "; ".join(reasons) or "Rust output validation failed"

    execution = {
        "sample_id": sample_id,
        "started_at": started_at,
        "completed_at": completed_at,
        "command": command,
        "returncode": returncode,
        "elapsed_seconds": elapsed,
        "measurement_environment": "WSL2 Ubuntu; Rust release binary; sequential benchmark",
        "stdout": stdout,
        "stderr": stderr,
        "analysis_exists": rust_json.exists(),
        "findings_csv_exists": rust_csv.exists(),
        "status": status,
        "reason": reason,
        "manifest_digest": rust_summary.get("manifest_digest"),
        "platform": rust_summary.get("platform"),
        "layers": rust_summary.get("layers"),
        "tar_entries": rust_summary.get("tar_entries"),
        "regular_versions": rust_summary.get("regular_versions"),
        "residual_count": rust_summary.get("residual_count"),
        "python_equal": python_equal,
        "ground_truth_match": ground_truth_match,
        "summary_mismatches": summary_mismatches,
        "rust_only_findings": len(rust_findings - python_findings),
        "python_only_findings": len(python_findings - rust_findings),
        "ground_truth_only_findings": len(ground_truth_findings - rust_findings),
    }
    write_json(execution_json, execution)
    return execution


def update_per_image_csv(path: Path, executions: dict[str, dict[str, Any]]) -> None:
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
        fieldnames = list(rows[0].keys()) if rows else []
    if "rust_seconds" not in fieldnames:
        fieldnames.append("rust_seconds")
    for row in rows:
        sample_id = row.get("sample_id", "")
        elapsed = executions.get(sample_id, {}).get("elapsed_seconds")
        row["rust_seconds"] = "" if elapsed is None else f"{elapsed:.9f}"
    write_csv(path, fieldnames, rows)


def update_vietnamese_report(path: Path, executions: dict[str, dict[str, Any]]) -> None:
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        rows = list(reader)
        fieldnames = list(reader.fieldnames or [])
    column = "Thời gian tool Rust (s)"
    if column not in fieldnames:
        fieldnames.append(column)
    for row in rows:
        sample_id = row.get("Bộ test", "")
        elapsed = executions.get(sample_id, {}).get("elapsed_seconds")
        row[column] = "" if elapsed is None else f"{elapsed:.9f}"
    write_csv(path, fieldnames, rows)


def write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        # UTF-8 with BOM keeps Vietnamese headers readable in Excel on Windows.
        "w", encoding="utf-8-sig", newline="", suffix=".csv", prefix=".rust-", dir=path.parent,
        delete=False,
    ) as stream:
        temporary = Path(stream.name)
        writer = csv.DictWriter(stream, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def update_json_report(path: Path, executions: dict[str, dict[str, Any]], run_id: str, binary: Path) -> None:
    report = load_json(path)
    results = report.get("results", {})
    for sample_id, execution in executions.items():
        record = results.get(sample_id)
        if not isinstance(record, dict):
            continue
        record["rust"] = {
            "status": execution["status"],
            "reason": execution["reason"],
            "returncode": execution["returncode"],
            "seconds": execution["elapsed_seconds"],
            "residual_count": execution["residual_count"],
            "python_equal": execution["python_equal"],
            "ground_truth_match": execution["ground_truth_match"],
            "evidence": f"evidence/benchmark_150/{sample_id}/rust_execution.json",
            "runtime_kind": "SUCCESS_RUNTIME" if execution["status"] == "PASS" else "FAILURE_RUNTIME",
        }
    successful = [
        execution["elapsed_seconds"]
        for execution in executions.values()
        if execution["status"] == "PASS"
    ]
    report.setdefault("runtime_stats_seconds_success_only", {})["rust"] = runtime_stats(successful)
    report.setdefault("status_counts", {})["rust"] = {
        status: sum(1 for item in executions.values() if item["status"] == status)
        for status in ("PASS", "FAIL")
    }
    report["measurement_method"] = {
        **report.get("measurement_method", {}),
        "rust_seconds_includes": "WSL perf_counter around each synchronous Rust release subprocess; Rust build and dataset preparation excluded.",
    }
    report["rust_run"] = {
        "run_id": run_id,
        "generated_at": utc_now(),
        "dataset_count": len(executions),
        "platform": PLATFORM,
        "binary": str(binary),
        "binary_sha256": hash_file(binary),
        "status_counts": {
            status: sum(1 for item in executions.values() if item["status"] == status)
            for status in ("PASS", "FAIL")
        },
    }
    report["timing_update_at"] = utc_now()
    write_json(path, report)


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    real_root = repo_root / "dataset" / "dataset" / "real"
    samples_root = real_root / "samples"
    evidence_root = real_root / "evidence" / "benchmark_150"
    reports_root = real_root / "reports"
    binary = repo_root / "src" / "rust_analyzer" / "target" / "release" / "oci-forensics-rust"
    if not binary.is_file():
        print(f"Rust release binary not found: {binary}", file=sys.stderr)
        return 2
    sample_dirs = sorted(
        (path for path in samples_root.iterdir() if path.is_dir() and SAMPLE_RE.fullmatch(path.name)),
        key=lambda path: int(path.name[1:]),
    )
    if len(sample_dirs) != 150:
        print(f"Expected 150 sample directories, found {len(sample_dirs)}", file=sys.stderr)
        return 2

    run_id = "rust_" + datetime.now().strftime("%Y%m%d_%H%M%S")
    executions: dict[str, dict[str, Any]] = {}
    started = time.perf_counter()
    for index, sample_dir in enumerate(sample_dirs, start=1):
        execution = run_sample(binary, sample_dir, evidence_root / sample_dir.name)
        executions[sample_dir.name] = execution
        print(
            f"[{index:03d}/150] {sample_dir.name} {execution['status']} "
            f"{execution['elapsed_seconds']:.6f}s residuals={execution['residual_count']}",
            flush=True,
        )

    update_per_image_csv(reports_root / "benchmark_150_per_image.csv", executions)
    update_vietnamese_report(reports_root / "Bang_kiem_thu.csv", executions)
    update_json_report(reports_root / "benchmark_150_results.json", executions, run_id, binary)
    summary_path = reports_root / "rust_benchmark_summary.json"
    write_json(
        summary_path,
        {
            "run_id": run_id,
            "generated_at": utc_now(),
            "dataset_count": len(executions),
            "platform": PLATFORM,
            "binary": str(binary),
            "binary_sha256": hash_file(binary),
            "elapsed_seconds_total": time.perf_counter() - started,
            "status_counts": {
                status: sum(1 for item in executions.values() if item["status"] == status)
                for status in ("PASS", "FAIL")
            },
            "runtime_stats_seconds_success_only": runtime_stats(
                [item["elapsed_seconds"] for item in executions.values() if item["status"] == "PASS"]
            ),
            "executions": executions,
        },
    )
    failures = [item for item in executions.values() if item["status"] != "PASS"]
    print(
        f"Rust benchmark finished: {len(executions) - len(failures)}/150 PASS; "
        f"total={time.perf_counter() - started:.3f}s; report={summary_path}",
        flush=True,
    )
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
