"""Merge the hybrid Windows/WSL reruns into one final report."""

from __future__ import annotations

import argparse
import csv
import json
import os
import statistics
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


STATUSES = ("PASS", "FAIL", "MISMATCH", "NOT_EVALUATED")


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", prefix=".merge-", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def write_csv(path: Path, fields: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8-sig", newline="", suffix=".csv", prefix=".merge-", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def runtime_stats(records: list[dict[str, Any]], seconds_key: str, status_key: str) -> dict[str, Any]:
    values = [record[seconds_key] for record in records if record.get(status_key) == "PASS" and record.get(seconds_key) is not None]
    if not values:
        return {"n": 0, "mean": None, "median": None, "p95": None}
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int(len(ordered) * 0.95 + 0.999999) - 1))
    return {"n": len(values), "mean": statistics.mean(values), "median": statistics.median(values), "p95": ordered[index]}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-run", default="hybrid_windows_wsl_rerun_20261210_001012")
    parser.add_argument("--tag-run", default="hybrid_windows_wsl_rerun_20261210_002529")
    parser.add_argument("--first-comparator-run", default="hybrid_windows_wsl_rerun_20261210_002754")
    parser.add_argument("--r132-run", default="hybrid_windows_wsl_rerun_20261210_003710")
    parser.add_argument("--large-run", default="hybrid_windows_wsl_rerun_20261210_003819")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    real_root = repo_root / "dataset" / "dataset" / "real"
    evidence_root = real_root / "evidence"
    ordered_runs = [args.base_run, args.tag_run, args.first_comparator_run, args.r132_run, args.large_run]
    records: dict[str, dict[str, Any]] = {}
    source_for: dict[str, str] = {}
    for run_id in ordered_runs:
        summary_path = evidence_root / run_id / "summary.json"
        document = load_json(summary_path)
        for record in document["records"]:
            sample_id = record["sample_id"]
            records[sample_id] = record
            source_for[sample_id] = run_id

    final_records = []
    for sample_id in sorted(records, key=lambda value: int(value[1:])):
        record = dict(records[sample_id])
        record["source_run"] = source_for[sample_id]
        final_records.append(record)

    run_id = "hybrid_windows_wsl_rerun_merged_" + datetime.now().strftime("%Y%m%d_%H%M%S")
    run_root = evidence_root / run_id
    run_root.mkdir(parents=True, exist_ok=False)
    status_counts = {
        key: {status: sum(1 for record in final_records if record.get(key) == status) for status in STATUSES}
        for key in ("python_status", "rust_status", "skopeo_status", "dive_status", "umoci_status")
    }
    python_timing = [{"seconds": record["python"]["elapsed_seconds"], "status": record["python_status"]} for record in final_records]
    rust_timing = [{"seconds": record["rust"]["elapsed_seconds"], "status": record["rust_status"]} for record in final_records]
    timing = {
        "python": runtime_stats(python_timing, "seconds", "status"),
        "rust": runtime_stats(rust_timing, "seconds", "status"),
        "skopeo": runtime_stats(final_records, "skopeo_seconds", "skopeo_status"),
        "dive": runtime_stats(final_records, "dive_seconds", "dive_status"),
        "umoci": runtime_stats(final_records, "umoci_seconds", "umoci_status"),
    }
    payload = {
        "run_id": run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
        "sample_count": len(final_records),
        "sample_ids": [record["sample_id"] for record in final_records],
        "platform": "linux/amd64",
        "environment": "Windows Python + Windows Rust; WSL2 Skopeo/Dive/umoci",
        "source_runs_in_precedence_order": ordered_runs,
        "selection": "50 datasets that were Chưa đánh giá in Bang_kiem_thu.csv; later corrected reruns replace earlier records.",
        "measurement_method": {
            "windows_analyzer_and_rust": "time.perf_counter around native Windows subprocess",
            "wsl_tools": "time.perf_counter inside WSL helper; WSL launcher overhead recorded separately",
            "dataset_preparation_excluded": True,
            "umoci_comparison": "regular/symlink content and link-target comparison; special paths are ignored as content-comparison targets when Analyzer reports char/fifo.",
        },
        "status_counts": status_counts,
        "runtime_stats_seconds": timing,
        "agreement": {
            "python_rust_equal": sum(1 for record in final_records if record.get("python_rust_equal")),
            "python_rust_not_equal": sum(1 for record in final_records if not record.get("python_rust_equal")),
            "changed_vs_previous_evidence": sum(1 for record in final_records if record.get("changed_fields")),
        },
        "ground_truth": {
            "match_true": sum(1 for record in final_records if record.get("ground_truth_match") is True),
            "match_false_or_not_available": sum(1 for record in final_records if record.get("ground_truth_match") is not True),
        },
        "records": final_records,
    }
    write_json(run_root / "summary.json", payload)

    fields = [
        "sample_id", "source_run", "changed_fields", "python_status", "python_seconds",
        "rust_status", "rust_seconds", "python_rust_equal", "ground_truth_status",
        "ground_truth_match", "skopeo_status", "skopeo_seconds", "dive_status",
        "dive_seconds", "umoci_status", "umoci_seconds", "umoci_comparison_status",
        "evidence_dir",
    ]
    rows = []
    for record in final_records:
        rows.append({
            "sample_id": record["sample_id"],
            "source_run": record["source_run"],
            "changed_fields": json.dumps(record["changed_fields"], ensure_ascii=False, separators=(",", ":")),
            "python_status": record["python_status"],
            "python_seconds": record["python"]["elapsed_seconds"],
            "rust_status": record["rust_status"],
            "rust_seconds": record["rust"]["elapsed_seconds"],
            "python_rust_equal": record["python_rust_equal"],
            "ground_truth_status": record["ground_truth_status"],
            "ground_truth_match": record["ground_truth_match"],
            "skopeo_status": record["skopeo_status"],
            "skopeo_seconds": record["skopeo_seconds"],
            "dive_status": record["dive_status"],
            "dive_seconds": record["dive_seconds"],
            "umoci_status": record["umoci_status"],
            "umoci_seconds": record["umoci_seconds"],
            "umoci_comparison_status": (record.get("umoci_comparison") or {}).get("status"),
            "evidence_dir": record["evidence_dir"],
        })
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
