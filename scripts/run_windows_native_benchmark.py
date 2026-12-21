"""Benchmark the Python and Rust analyzers natively on Windows only."""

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
SUMMARY_KEYS = ("manifest_digest", "platform", "layers", "tar_entries", "regular_versions", "residual_count")


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", prefix=".windows-native-", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def write_csv(path: Path, fields: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8-sig", newline="", suffix=".csv", prefix=".windows-native-", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def run_process(command: list[str], cwd: Path, env: dict[str, str] | None = None, timeout: int = 3600) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", check=False, timeout=timeout,
        )
        returncode, stdout, stderr = completed.returncode, completed.stdout, completed.stderr
    except subprocess.TimeoutExpired as exc:
        returncode, stdout, stderr = -124, exc.stdout or "", f"timeout after {timeout}s\n{exc.stderr or ''}"
    except OSError as exc:
        returncode, stdout, stderr = -1, "", f"{type(exc).__name__}: {exc}"
    return {
        "command": command,
        "returncode": returncode,
        "elapsed_seconds": time.perf_counter() - started,
        "stdout": stdout[-65536:],
        "stderr": stderr[-65536:],
    }


def summary(document: dict[str, Any] | None) -> dict[str, Any]:
    if not document:
        return {}
    return {key: document.get(key) for key in SUMMARY_KEYS}


def finding_set(document: dict[str, Any] | None) -> set[tuple[Any, ...]]:
    if not document:
        return set()
    return {tuple(item.get(key) for key in FINDING_KEYS) for item in document.get("findings", [])}


def filesystem_matches_ground_truth(document: dict[str, Any], truth: dict[str, Any]) -> bool:
    """Compare the ground-truth schema while allowing analyzer-only metadata."""
    actual = document.get("final_filesystem")
    expected = truth.get("final_filesystem")
    if not isinstance(actual, dict) or not isinstance(expected, dict) or set(actual) != set(expected):
        return False
    for path, expected_node in expected.items():
        actual_node = actual.get(path)
        if not isinstance(expected_node, dict) or not isinstance(actual_node, dict):
            return False
        if any(actual_node.get(key) != value for key, value in expected_node.items()):
            return False
    return True


def ground_truth_match(document: dict[str, Any] | None, truth: dict[str, Any] | None) -> bool:
    if not document or not truth:
        return False
    return (
        summary(document) == summary(truth)
        and finding_set(document) == finding_set(truth)
        and filesystem_matches_ground_truth(document, truth)
    )


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int(len(ordered) * fraction + 0.999999) - 1))
    return ordered[index]


def stats(values: list[float]) -> dict[str, Any]:
    return {
        "n": len(values),
        "mean": statistics.mean(values) if values else None,
        "median": statistics.median(values) if values else None,
        "p95": percentile(values, 0.95),
    }


def select_ids(real_root: Path, explicit: list[str] | None, all_samples: bool) -> list[str]:
    available = sorted(
        (path.name for path in (real_root / "samples").iterdir() if path.is_dir() and path.name.startswith("R")),
        key=lambda value: int(value[1:]),
    )
    if all_samples or not explicit:
        return available
    selected = set(explicit)
    missing = sorted(selected - set(available))
    if missing:
        raise ValueError(f"sample directories not found: {missing}")
    return sorted(selected, key=lambda value: int(value[1:]))


def run_one(sample_id: str, repo_root: Path, real_root: Path, run_root: Path, rust_binary: Path) -> dict[str, Any]:
    layout = real_root / "samples" / sample_id / "layout"
    output = run_root / sample_id
    output.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(repo_root / "src")

    python_json = output / "analysis.json"
    python_csv = output / "findings.csv"
    python_run = run_process(
        [sys.executable, "-m", "oci_analyzer", "analyze", str(layout), "--platform", PLATFORM,
         "--json", str(python_json), "--csv", str(python_csv)],
        cwd=repo_root, env=environment,
    )
    try:
        python_document = load_json(python_json) if python_json.exists() else None
    except (OSError, json.JSONDecodeError):
        python_document = None
    python_status = "PASS" if python_run["returncode"] == 0 and python_document is not None else "FAIL"

    rust_json = output / "rust_analysis.json"
    rust_csv = output / "rust_findings.csv"
    rust_run = run_process(
        [str(rust_binary), "analyze", str(layout), "--platform", PLATFORM, "--quiet",
         "--json", str(rust_json), "--csv", str(rust_csv)],
        cwd=repo_root,
    )
    try:
        rust_document = load_json(rust_json) if rust_json.exists() else None
    except (OSError, json.JSONDecodeError):
        rust_document = None
    rust_status = "PASS" if rust_run["returncode"] == 0 and rust_document is not None else "FAIL"

    truth_path = real_root / "samples" / sample_id / "ground_truth.json"
    try:
        truth = load_json(truth_path) if truth_path.exists() else None
    except (OSError, json.JSONDecodeError):
        truth = None
    truth_status = truth.get("ground_truth_status") if truth else "MISSING_OR_INVALID"
    python_correct = ground_truth_match(python_document, truth)
    rust_correct = ground_truth_match(rust_document, truth)
    python_rust_equal = (
        python_document is not None and rust_document is not None
        and summary(python_document) == summary(rust_document)
        and finding_set(python_document) == finding_set(rust_document)
        and python_document.get("final_filesystem") == rust_document.get("final_filesystem")
    )
    record = {
        "sample_id": sample_id,
        "environment": "native Windows Python + native Windows Rust",
        "python_status": python_status,
        "python": python_run,
        "rust_status": rust_status,
        "rust": rust_run,
        "python_summary": summary(python_document),
        "rust_summary": summary(rust_document),
        "ground_truth_status": truth_status,
        "python_correct": python_correct,
        "rust_correct": rust_correct,
        "python_rust_equal": python_rust_equal,
        "evidence_dir": str(output),
    }
    write_json(output / "execution.json", record)
    return record


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--sample-id", action="append", dest="sample_ids")
    args = parser.parse_args()
    repo_root = Path(__file__).resolve().parents[1]
    real_root = repo_root / "dataset" / "dataset" / "real"
    sample_ids = select_ids(real_root, args.sample_ids, args.all)
    rust_binary = repo_root / "src" / "rust_analyzer" / "target" / "release" / "oci-forensics-rust.exe"
    if not rust_binary.is_file():
        raise SystemExit(f"native Rust binary not found: {rust_binary}")
    run_id = "windows_native_analyzer_rerun_" + datetime.now().strftime("%Y%m%d_%H%M%S")
    run_root = real_root / "evidence" / run_id
    run_root.mkdir(parents=True, exist_ok=False)
    records = []
    started = time.perf_counter()
    for index, sample_id in enumerate(sample_ids, start=1):
        record = run_one(sample_id, repo_root, real_root, run_root, rust_binary)
        records.append(record)
        print(
            f"[{index:03d}/{len(sample_ids):03d}] {sample_id} "
            f"python={record['python_status']} {record['python']['elapsed_seconds']:.3f}s "
            f"rust={record['rust_status']} {record['rust']['elapsed_seconds']:.3f}s "
            f"py_correct={record['python_correct']} rust_correct={record['rust_correct']}",
            flush=True,
        )
    payload = {
        "run_id": run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
        "sample_count": len(records),
        "platform": PLATFORM,
        "environment": "native Windows Python + native Windows Rust",
        "measurement_method": "time.perf_counter around each native Windows subprocess; dataset preparation and build excluded.",
        "status_counts": {
            key: {status: sum(1 for record in records if record.get(key) == status) for status in ("PASS", "FAIL")}
            for key in ("python_status", "rust_status")
        },
        "correctness_counts": {
            "python_correct": sum(1 for record in records if record["python_correct"]),
            "rust_correct": sum(1 for record in records if record["rust_correct"]),
            "python_rust_equal": sum(1 for record in records if record["python_rust_equal"]),
            "ground_truth_missing_or_invalid": sum(1 for record in records if record["ground_truth_status"] == "MISSING_OR_INVALID"),
        },
        "runtime_stats_seconds": {
            "python": stats([record["python"]["elapsed_seconds"] for record in records if record["python_status"] == "PASS"]),
            "rust": stats([record["rust"]["elapsed_seconds"] for record in records if record["rust_status"] == "PASS"]),
        },
        "elapsed_seconds_total": time.perf_counter() - started,
        "records": records,
    }
    write_json(run_root / "summary.json", payload)
    fields = ["sample_id", "ground_truth_status", "python_status", "python_seconds", "python_correct", "rust_status", "rust_seconds", "rust_correct", "python_rust_equal", "evidence_dir"]
    rows = [{
        "sample_id": record["sample_id"],
        "ground_truth_status": record["ground_truth_status"],
        "python_status": record["python_status"],
        "python_seconds": record["python"]["elapsed_seconds"],
        "python_correct": record["python_correct"],
        "rust_status": record["rust_status"],
        "rust_seconds": record["rust"]["elapsed_seconds"],
        "rust_correct": record["rust_correct"],
        "python_rust_equal": record["python_rust_equal"],
        "evidence_dir": record["evidence_dir"],
    } for record in records]
    write_csv(run_root / "timings.csv", fields, rows)
    print(f"RUN_ID={run_id}")
    print(f"SUMMARY={run_root / 'summary.json'}")
    print(f"TIMINGS={run_root / 'timings.csv'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
