#!/usr/bin/env python3
"""Rerun the Python analyzer, Dive, and umoci on the pending samples.

The rerun is isolated in a new evidence directory. Existing benchmark
evidence and reports are retained so changes in the dataset can be compared
without losing the previous run.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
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
        "w", encoding="utf-8", suffix=".json", prefix=".three-tools-",
        dir=path.parent, delete=False,
    ) as stream:
        temporary = Path(stream.name)
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        "w", encoding="utf-8-sig", newline="", suffix=".csv",
        prefix=".three-tools-", dir=path.parent, delete=False,
    ) as stream:
        temporary = Path(stream.name)
        writer = csv.DictWriter(stream, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def truncate(value: str, limit: int = 65536) -> str:
    return value if len(value) <= limit else value[:limit] + "\n[truncated]"


def run_process(
    command: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None,
    timeout: int = 1800,
) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", check=False, timeout=timeout,
        )
        returncode = completed.returncode
        stdout = truncate(completed.stdout)
        stderr = truncate(completed.stderr)
    except subprocess.TimeoutExpired as exc:
        returncode = -124
        stdout = truncate((exc.stdout or "") if isinstance(exc.stdout, str) else "")
        stderr = f"timeout after {timeout}s\n" + truncate(
            (exc.stderr or "") if isinstance(exc.stderr, str) else ""
        )
    except OSError as exc:
        returncode = -1
        stdout = ""
        stderr = f"{type(exc).__name__}: {exc}"
    return {
        "command": command,
        "returncode": returncode,
        "elapsed_seconds": time.perf_counter() - started,
        "stdout": stdout,
        "stderr": stderr,
    }


def summary(document: dict[str, Any] | None) -> dict[str, Any]:
    if not document:
        return {}
    return {key: document.get(key) for key in (
        "manifest_digest", "platform", "layers", "tar_entries",
        "regular_versions", "residual_count",
    )}


def finding_set(document: dict[str, Any] | None) -> set[tuple[Any, ...]]:
    if not document:
        return set()
    return {
        tuple(item.get(key) for key in FINDING_KEYS)
        for item in document.get("findings", [])
    }


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def hash_regular(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return "sha256:" + digest.hexdigest(), size


def collect_supported_rootfs(rootfs: Path) -> dict[str, tuple[str, Path]]:
    found: dict[str, tuple[str, Path]] = {}

    def visit(directory: Path, prefix: str = "") -> None:
        try:
            entries = list(os.scandir(directory))
        except OSError:
            return
        for entry in entries:
            relative = f"{prefix}/{entry.name}" if prefix else entry.name
            item = Path(entry.path)
            try:
                mode = entry.stat(follow_symlinks=False).st_mode
            except OSError:
                continue
            if entry.is_symlink():
                found[relative] = ("symlink", item)
            elif entry.is_file(follow_symlinks=False):
                found[relative] = ("regular", item)
            elif entry.is_dir(follow_symlinks=False):
                visit(item, relative)

    visit(rootfs)
    return found


def compare_umoci(rootfs: Path, analysis: dict[str, Any] | None) -> dict[str, Any]:
    if not analysis or not rootfs.is_dir():
        return {"status": "NOT_EVALUATED", "reason": "analyzer output or umoci rootfs unavailable"}
    expected = {
        path: node for path, node in analysis.get("final_filesystem", {}).items()
        if node.get("entry_type") in {"regular", "symlink"}
    }
    actual = collect_supported_rootfs(rootfs)
    missing: list[str] = []
    extra: list[str] = []
    type_mismatch: list[str] = []
    regular_hash_mismatch: list[str] = []
    symlink_target_mismatch: list[str] = []
    unreadable: list[str] = []
    for path, node in expected.items():
        item = actual.get(path)
        if item is None:
            missing.append(path)
            continue
        expected_type = node.get("entry_type")
        actual_type, actual_path = item
        if actual_type != expected_type:
            type_mismatch.append(path)
            continue
        try:
            if expected_type == "regular":
                digest, size = hash_regular(actual_path)
                if digest != node.get("content_sha256") or size != node.get("size"):
                    regular_hash_mismatch.append(path)
            elif os.readlink(actual_path) != node.get("link_target"):
                symlink_target_mismatch.append(path)
        except OSError:
            unreadable.append(path)
    for path in actual:
        if path not in expected:
            extra.append(path)
    status = "PASS" if not any((missing, extra, type_mismatch, regular_hash_mismatch, symlink_target_mismatch, unreadable)) else "FAIL"
    return {
        "status": status,
        "expected_supported_entries": len(expected),
        "actual_supported_entries": len(actual),
        "missing": missing[:20],
        "extra": extra[:20],
        "type_mismatch": type_mismatch[:20],
        "regular_sha256_mismatch": regular_hash_mismatch[:20],
        "symlink_target_mismatch": symlink_target_mismatch[:20],
        "unreadable": unreadable[:20],
        "missing_count": len(missing),
        "extra_count": len(extra),
        "type_mismatch_count": len(type_mismatch),
        "regular_sha256_mismatch_count": len(regular_hash_mismatch),
        "symlink_target_mismatch_count": len(symlink_target_mismatch),
        "unreadable_count": len(unreadable),
    }


def choose_sample_ids(real_root: Path, mode: str, explicit: list[str] | None) -> list[str]:
    sample_root = real_root / "samples"
    available = {path.name for path in sample_root.iterdir() if path.is_dir() and path.name.startswith("R")}
    if explicit:
        selected = sorted(set(explicit), key=lambda value: int(value[1:]))
    elif mode == "all":
        selected = sorted(available, key=lambda value: int(value[1:]))
    else:
        report = real_root / "reports" / "Bang_kiem_thu.csv"
        with report.open("r", encoding="utf-8-sig", newline="") as stream:
            pending = {
                row.get("Bộ test", "")
                for row in csv.DictReader(stream)
                if row.get("Kết quả (Đúng / Sai / Chưa đánh giá)") == "Chưa đánh giá"
            }
        selected = sorted(pending, key=lambda value: int(value[1:]))
    missing = [sample_id for sample_id in selected if sample_id not in available]
    if missing:
        raise ValueError(f"sample directories not found: {missing}")
    return selected


def run_one(
    sample_id: str, repo_root: Path, real_root: Path, run_root: Path,
    dive: Path, umoci: Path, skopeo: str, work_root: Path,
) -> dict[str, Any]:
    sample_dir = real_root / "samples" / sample_id
    layout = sample_dir / "layout"
    output = run_root / sample_id
    output.mkdir(parents=True, exist_ok=True)
    work_root.mkdir(parents=True, exist_ok=True)
    previous_path = real_root / "evidence" / "benchmark_150" / sample_id / "analysis.json"
    previous = load_json(previous_path) if previous_path.exists() else None
    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo_root / "src")

    analyzer_json = output / "analysis.json"
    analyzer_csv = output / "findings.csv"
    analyzer = run_process(
        [sys.executable, "-m", "oci_analyzer", "analyze", str(layout),
         "--platform", PLATFORM, "--json", str(analyzer_json), "--csv", str(analyzer_csv)],
        cwd=repo_root, env=env,
    )
    current: dict[str, Any] | None = None
    try:
        if analyzer_json.exists():
            current = load_json(analyzer_json)
    except (OSError, json.JSONDecodeError):
        current = None
    current_summary = summary(current)
    previous_summary = summary(previous)
    changed_fields = {
        key: {"previous": previous_summary.get(key), "rerun": current_summary.get(key)}
        for key in set(previous_summary) | set(current_summary)
        if previous_summary.get(key) != current_summary.get(key)
    }
    analyzer_status = "PASS" if analyzer["returncode"] == 0 and current is not None else "FAIL"
    if analyzer_status == "FAIL" and "unsupported" in analyzer["stderr"].lower():
        analyzer_status = "UNSUPPORTED"

    skopeo_tar = work_root / "dive-image.tar"
    conversion = run_process(
        [skopeo, "copy", "--override-os", "linux", "--override-arch", "amd64",
         f"oci:{layout}:selected", f"docker-archive:{skopeo_tar}:sample"],
        timeout=1800,
    )
    dive_json = output / "dive.json"
    if conversion["returncode"] == 0:
        dive_run = run_process(
            [str(dive), "--source", "docker-archive", str(skopeo_tar), "--json", str(dive_json)],
            timeout=1800,
        )
    else:
        dive_run = {
            "command": [str(dive), "--source", "docker-archive", str(skopeo_tar), "--json", str(dive_json)],
            "returncode": -2,
            "elapsed_seconds": 0.0,
            "stdout": "",
            "stderr": "Skopeo conversion failed; Dive was not invoked",
        }
    dive_document = None
    try:
        if dive_json.exists():
            dive_document = load_json(dive_json)
    except (OSError, json.JSONDecodeError):
        dive_document = None
    dive_status = "PASS" if dive_run["returncode"] == 0 and dive_document is not None else "FAIL"
    dive_layer_count = len(dive_document.get("layer", [])) if dive_document else None
    if dive_status == "PASS" and current_summary.get("layers") is not None and dive_layer_count != current_summary["layers"]:
        dive_status = "MISMATCH"

    bundle_parent = work_root / "umoci-bundle"
    bundle = bundle_parent / "bundle"
    bundle_parent.mkdir(parents=True, exist_ok=True)
    umoci_run = run_process(
        [str(umoci), "unpack", "--rootless", "--image", f"{layout}:selected", str(bundle)],
        timeout=1800,
    )
    rootfs = bundle / "rootfs"
    umoci_comparison = compare_umoci(rootfs, current) if umoci_run["returncode"] == 0 else {
        "status": "NOT_EVALUATED", "reason": "umoci unpack failed",
    }
    umoci_status = "PASS" if umoci_run["returncode"] == 0 else "FAIL"
    if umoci_status == "PASS" and umoci_comparison.get("status") == "FAIL":
        umoci_status = "MISMATCH"
    write_json(output / "umoci-comparison.json", umoci_comparison)
    try:
        shutil.rmtree(bundle_parent)
    except OSError:
        pass
    try:
        skopeo_tar.unlink(missing_ok=True)
    except OSError:
        pass

    gt = None
    gt_path = sample_dir / "ground_truth.json"
    if gt_path.exists():
        try:
            gt = load_json(gt_path)
        except (OSError, json.JSONDecodeError):
            gt = None
    gt_match = bool(current and gt and finding_set(current) == finding_set(gt))
    record = {
        "sample_id": sample_id,
        "started_at": utc_now(),
        "manifest_digest": current_summary.get("manifest_digest"),
        "platform": current_summary.get("platform"),
        "analyzer_status": analyzer_status,
        "analyzer_returncode": analyzer["returncode"],
        "analyzer_seconds": analyzer["elapsed_seconds"],
        "analyzer_output_exists": analyzer_json.exists(),
        "analyzer_stderr": analyzer["stderr"],
        "previous_summary": previous_summary,
        "rerun_summary": current_summary,
        "changed_fields": changed_fields,
        "ground_truth_status": gt.get("ground_truth_status") if gt else None,
        "ground_truth_match": gt_match,
        "skopeo_status": "PASS" if conversion["returncode"] == 0 else "FAIL",
        "skopeo_returncode": conversion["returncode"],
        "skopeo_seconds": conversion["elapsed_seconds"],
        "skopeo_stderr": conversion["stderr"],
        "dive_status": dive_status,
        "dive_returncode": dive_run["returncode"],
        "dive_seconds": dive_run["elapsed_seconds"],
        "dive_layer_count": dive_layer_count,
        "dive_stderr": dive_run["stderr"],
        "umoci_status": umoci_status,
        "umoci_returncode": umoci_run["returncode"],
        "umoci_seconds": umoci_run["elapsed_seconds"],
        "umoci_stderr": umoci_run["stderr"],
        "umoci_comparison": umoci_comparison,
        "evidence_dir": str(output),
    }
    write_json(output / "execution.json", record)
    return record


def stats(records: list[dict[str, Any]], key: str, statuses: set[str] = {"PASS"}) -> dict[str, Any]:
    values = [record[key] for record in records if record.get(key) is not None and record.get(key.replace("seconds", "status")) in statuses]
    if not values:
        return {"n": 0, "mean": None, "median": None, "p95": None}
    ordered = sorted(values)
    return {
        "n": len(values),
        "mean": statistics.mean(values),
        "median": statistics.median(values),
        "p95": ordered[max(0, min(len(ordered) - 1, int(len(ordered) * 0.95 + 0.999999) - 1))],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--all", action="store_true", help="rerun all 150 samples instead of pending samples")
    parser.add_argument("--sample-id", action="append", dest="sample_ids")
    args = parser.parse_args()
    repo_root = Path(__file__).resolve().parents[1]
    project_root = repo_root.parent
    real_root = repo_root / "dataset" / "dataset" / "real"
    sample_ids = choose_sample_ids(real_root, "all" if args.all else "pending", args.sample_ids)
    run_id = "three_tools_rerun_" + datetime.now().strftime("%Y%m%d_%H%M%S")
    run_root = real_root / "evidence" / run_id
    run_root.mkdir(parents=True, exist_ok=False)
    dive = project_root / "tools" / "installers" / "dive-v0.13.1" / "dive"
    umoci = project_root / "tools" / "installers" / "umoci-v0.6.0" / "umoci"
    skopeo = shutil.which("skopeo")
    if not dive.is_file() or not umoci.is_file() or not skopeo:
        raise SystemExit("dive, umoci, and skopeo are required inside WSL")

    records: list[dict[str, Any]] = []
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix=f".{run_id}-", dir=real_root) as work_root_name:
        work_root = Path(work_root_name)
        for index, sample_id in enumerate(sample_ids, start=1):
            record = run_one(sample_id, repo_root, real_root, run_root, dive, umoci, skopeo, work_root / sample_id)
            records.append(record)
            print(
                f"[{index:03d}/{len(sample_ids):03d}] {sample_id} "
                f"analyzer={record['analyzer_status']} {record['analyzer_seconds']:.3f}s "
                f"dive={record['dive_status']} {record['dive_seconds']:.3f}s "
                f"umoci={record['umoci_status']} {record['umoci_seconds']:.3f}s",
                flush=True,
            )

    summary_payload = {
        "run_id": run_id,
        "generated_at": utc_now(),
        "sample_count": len(records),
        "sample_ids": sample_ids,
        "platform": PLATFORM,
        "measurement_method": {
            "clock": "WSL time.perf_counter around each synchronous subprocess",
            "python_seconds_includes": "Python analyzer process only; WSL startup excluded",
            "skopeo_seconds_includes": "OCI-to-Docker archive conversion; excluded from Dive seconds",
            "dive_seconds_includes": "Dive process only after Skopeo conversion",
            "umoci_seconds_includes": "umoci unpack process only; filesystem comparison excluded",
            "dataset_preparation_excluded": True,
        },
        "status_counts": {
            tool: {
                status: sum(1 for record in records if record.get(f"{tool}_status") == status)
                for status in ("PASS", "FAIL", "MISMATCH", "UNSUPPORTED", "NOT_EVALUATED")
            }
            for tool in ("analyzer", "skopeo", "dive", "umoci")
        },
        "runtime_stats_seconds": {
            "analyzer": stats(records, "analyzer_seconds"),
            "skopeo": stats(records, "skopeo_seconds", {"PASS"}),
            "dive": stats(records, "dive_seconds", {"PASS"}),
            "umoci": stats(records, "umoci_seconds", {"PASS"}),
        },
        "elapsed_seconds_total": time.perf_counter() - started,
        "records": records,
    }
    write_json(run_root / "summary.json", summary_payload)
    fields = [
        "sample_id", "manifest_digest", "changed_fields", "analyzer_status", "analyzer_seconds",
        "skopeo_status", "skopeo_seconds", "dive_status", "dive_seconds", "dive_layer_count",
        "umoci_status", "umoci_seconds", "umoci_comparison_status", "ground_truth_status",
        "ground_truth_match", "evidence_dir",
    ]
    rows = []
    for record in records:
        rows.append({
            "sample_id": record["sample_id"],
            "manifest_digest": record.get("manifest_digest"),
            "changed_fields": json.dumps(record.get("changed_fields", {}), ensure_ascii=False, separators=(",", ":")),
            "analyzer_status": record.get("analyzer_status"),
            "analyzer_seconds": record.get("analyzer_seconds"),
            "skopeo_status": record.get("skopeo_status"),
            "skopeo_seconds": record.get("skopeo_seconds"),
            "dive_status": record.get("dive_status"),
            "dive_seconds": record.get("dive_seconds"),
            "dive_layer_count": record.get("dive_layer_count"),
            "umoci_status": record.get("umoci_status"),
            "umoci_seconds": record.get("umoci_seconds"),
            "umoci_comparison_status": record.get("umoci_comparison", {}).get("status"),
            "ground_truth_status": record.get("ground_truth_status"),
            "ground_truth_match": record.get("ground_truth_match"),
            "evidence_dir": record.get("evidence_dir"),
        })
    write_csv(run_root / "three_tools_rerun.csv", fields, rows)
    print(f"RUN_ID={run_id}")
    print(f"SUMMARY={run_root / 'summary.json'}")
    print(f"CSV={run_root / 'three_tools_rerun.csv'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
