"""Collect the selected final sample evidence under the merged run directory."""

from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any


def write_json(path: Path, value: Any) -> None:
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", prefix=".consolidate-", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    fields = list(rows[0]) if rows else []
    with tempfile.NamedTemporaryFile("w", encoding="utf-8-sig", newline="", suffix=".csv", prefix=".consolidate-", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def replace_text(value: Any, old: str, new: str) -> Any:
    if isinstance(value, str):
        return value.replace(old, new)
    if isinstance(value, list):
        return [replace_text(item, old, new) for item in value]
    if isinstance(value, dict):
        return {key: replace_text(item, old, new) for key, item in value.items()}
    return value


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-id", required=True)
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    real_root = repo_root / "dataset" / "dataset" / "real"
    evidence_root = (real_root / "evidence").resolve()
    run_root = (evidence_root / args.run_id).resolve()
    summary_path = run_root / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    if not summary.get("records"):
        raise ValueError("merged summary has no records")

    evidence_map: dict[str, str] = {}
    for record in summary["records"]:
        sample_id = record["sample_id"]
        source = Path(record["evidence_dir"]).resolve()
        destination = (run_root / sample_id).resolve()
        if source == run_root or not source.is_dir():
            raise FileNotFoundError(f"source evidence is missing or points to the target run: {source}")
        if evidence_root not in source.parents:
            raise ValueError(f"source evidence is outside the evidence root: {source}")
        if destination.exists():
            raise FileExistsError(f"target sample folder already exists: {destination}")
        shutil.copytree(source, destination)
        old_text = str(source)
        new_text = str(destination)
        record = replace_text(record, old_text, new_text)
        record["evidence_dir"] = new_text
        evidence_map[sample_id] = new_text

    # replace_text returns a new dict, so put each rewritten record back.
    rewritten = []
    for original in summary["records"]:
        sample_id = original["sample_id"]
        source = Path(original["evidence_dir"]).resolve()
        destination = evidence_map[sample_id]
        rewritten.append(replace_text(original, str(source), destination))
    summary["records"] = rewritten
    write_json(summary_path, summary)

    report_json = real_root / "reports" / f"{args.run_id}.json"
    report_csv = real_root / "reports" / f"{args.run_id}.csv"
    write_json(report_json, summary)
    if report_csv.exists():
        with report_csv.open("r", encoding="utf-8-sig", newline="") as stream:
            rows = list(csv.DictReader(stream))
        for row in rows:
            if row.get("sample_id") in evidence_map:
                row["evidence_dir"] = evidence_map[row["sample_id"]]
        write_csv(report_csv, rows)
    print(f"CONSOLIDATED_RUN={run_root}")
    print(f"SAMPLES={len(rewritten)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
