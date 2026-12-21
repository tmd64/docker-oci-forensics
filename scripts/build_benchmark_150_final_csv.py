"""Build the single user-facing 150-sample audit CSV."""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any


FIELDS = [
    "Bộ data",
    "Cần check ra được gì",
    "Đáp án",
    "Thời gian py chạy (s)",
    "Kết quả py chạy có đúng không",
    "Thời gian rust chạy (s)",
    "Kết quả rust chạy có đúng không",
    "Thời gian bộ Skopeo, Dive và umoci phối hợp chạy (s)",
    "Kết quả Skopeo, Dive và umoci có đúng không",
]


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def clean_error(value: str | None) -> str:
    return re.sub(r"\s+", " ", value or "").strip()[:320]


def fmt_seconds(value: float | None) -> str:
    return "" if value is None else f"{value:.6f}"


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8-sig", newline="", suffix=".csv", prefix=".benchmark-final-", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        writer = csv.DictWriter(stream, fieldnames=FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--windows-run", required=True)
    parser.add_argument("--wsl-run", required=True)
    parser.add_argument("--output", default="benchmark_150_final.csv")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    real_root = repo_root / "dataset" / "dataset" / "real"
    evidence_root = real_root / "evidence"
    windows_summary = load_json(evidence_root / args.windows_run / "summary.json")
    wsl_summary = load_json(evidence_root / args.wsl_run / "summary.json")
    windows = {record["sample_id"]: record for record in windows_summary["records"]}
    wsl = {record["sample_id"]: record for record in wsl_summary["records"]}
    sample_ids = sorted(windows, key=lambda value: int(value[1:]))
    if set(windows) != set(wsl) or len(sample_ids) != 150:
        raise ValueError(f"run sample sets do not contain exactly the same 150 datasets: windows={len(windows)} wsl={len(wsl)}")

    rows: list[dict[str, Any]] = []
    for sample_id in sample_ids:
        truth_path = real_root / "samples" / sample_id / "ground_truth.json"
        truth = None
        try:
            truth = load_json(truth_path)
        except (OSError, json.JSONDecodeError):
            pass
        if truth is None:
            truth_status = "MISSING_OR_INVALID"
            answer = "Không có ground_truth.json hợp lệ"
            check = "Ground truth; OCI manifest/platform; layer/TAR; residual findings; final filesystem"
        else:
            truth_status = truth.get("ground_truth_status", "UNKNOWN")
            check = "OCI manifest/platform; số layer; TAR entries; regular versions; residual findings; final filesystem"
            answer = "; ".join([
                f"ground_truth={truth_status}",
                f"manifest={truth.get('manifest_digest')}",
                f"platform={truth.get('platform')}",
                f"layers={truth.get('layers')}",
                f"TAR entries={truth.get('tar_entries')}",
                f"regular versions={truth.get('regular_versions')}",
                f"residual findings={truth.get('residual_count')}",
                f"final filesystem entries={len(truth.get('final_filesystem', {}))}",
            ])

        native = windows[sample_id]
        tool = wsl[sample_id]
        python_result = (
            "Đúng - khớp ground truth"
            if truth is not None and native["python_correct"]
            else ("Không đánh giá - thiếu ground truth" if truth is None else "Sai - không khớp ground truth")
        )
        rust_result = (
            "Đúng - khớp ground truth"
            if truth is not None and native["rust_correct"]
            else ("Không đánh giá - thiếu ground truth" if truth is None else "Sai - không khớp ground truth")
        )

        wsl_execution = load_json(Path(tool["evidence_dir"]) / "wsl_execution.json")
        skopeo = wsl_execution.get("skopeo", {})
        dive = wsl_execution.get("dive", {})
        umoci = wsl_execution.get("umoci", {})
        tool_seconds = sum(
            value for value in (
                skopeo.get("elapsed_seconds"),
                dive.get("elapsed_seconds"),
                umoci.get("elapsed_seconds"),
            ) if isinstance(value, (int, float))
        )
        if all(tool.get(key) == "PASS" for key in ("skopeo_status", "dive_status", "umoci_status")):
            tool_result = "Đúng - Skopeo chuyển đổi PASS, Dive đối chiếu layer PASS, umoci đối chiếu filesystem PASS"
        else:
            skopeo_error = clean_error(skopeo.get("stderr"))
            umoci_error = clean_error(umoci.get("stderr"))
            reason = "; ".join(item for item in (
                f"Skopeo: {skopeo_error}" if skopeo_error else "Skopeo không PASS",
                "Dive: không được gọi" if tool.get("dive_status") == "FAIL" and tool.get("skopeo_status") == "FAIL" else f"Dive status={tool.get('dive_status')}",
                f"umoci: {umoci_error}" if umoci_error else f"umoci status={tool.get('umoci_status')}",
            ))
            tool_result = f"Không đánh giá - bộ tool không hoàn tất ({reason})"

        rows.append({
            "Bộ data": sample_id,
            "Cần check ra được gì": check,
            "Đáp án": answer,
            "Thời gian py chạy (s)": fmt_seconds(native["python"]["elapsed_seconds"]),
            "Kết quả py chạy có đúng không": python_result,
            "Thời gian rust chạy (s)": fmt_seconds(native["rust"]["elapsed_seconds"]),
            "Kết quả rust chạy có đúng không": rust_result,
            "Thời gian bộ Skopeo, Dive và umoci phối hợp chạy (s)": fmt_seconds(tool_seconds),
            "Kết quả Skopeo, Dive và umoci có đúng không": tool_result,
        })

    output = real_root / "reports" / args.output
    write_csv(output, rows)
    print(f"OUTPUT={output}")
    print(f"ROWS={len(rows)}")
    print(f"GROUND_TRUTH_MISSING={sum(1 for row in rows if 'thiếu ground_truth' in row['Kết quả py chạy có đúng không'])}")
    print(f"PY_CORRECT={sum('Đúng' in row['Kết quả py chạy có đúng không'] for row in rows)}")
    print(f"RUST_CORRECT={sum('Đúng' in row['Kết quả rust chạy có đúng không'] for row in rows)}")
    print(f"TOOLS_PASS={sum(row['Kết quả Skopeo, Dive và umoci có đúng không'].startswith('Đúng') for row in rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
