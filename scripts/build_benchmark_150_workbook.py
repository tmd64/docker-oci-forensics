"""Build a multi-sheet Excel analysis workbook for the 150 real OCI datasets.

The existing CSV remains the row-level source of truth.  This workbook adds
feature extraction, deterministic clustering, a correctness rubric, and an
explicit in-scope/out-of-scope treatment for the external tools.
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import math
import statistics
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.chart import BarChart, Reference
from openpyxl.formatting.rule import CellIsRule, FormulaRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.table import Table, TableStyleInfo


if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
OCI_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--csv",
        type=Path,
        default=Path("code/dataset/dataset/real/reports/benchmark_150_final.csv"),
    )
    parser.add_argument(
        "--samples",
        type=Path,
        default=Path("code/dataset/dataset/real/samples"),
    )
    parser.add_argument(
        "--evidence",
        type=Path,
        default=Path("code/dataset/dataset/real/evidence/final_150"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("code/dataset/dataset/real/reports/benchmark_150_analysis.xlsx"),
    )
    parser.add_argument(
        "--c32-csv",
        action="append",
        default=None,
        help="One or more C3.2_Bang_kiem_thu.csv inputs; defaults to the two files found under the project.",
    )
    parser.add_argument(
        "--merged-c32-csv",
        type=Path,
        default=Path("code/dataset/dataset/real/reports/C3.2_Bang_kiem_thu_gop.csv"),
    )
    return parser.parse_args()


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def as_int(value: Any) -> int:
    if value is None or value == "":
        return 0
    return int(value)


def as_float(value: Any) -> float:
    if value is None or value == "":
        return 0.0
    return float(value)


def p95(values: list[float]) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    index = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[index]


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    index = max(0, math.ceil(fraction * len(ordered)) - 1)
    return ordered[index]


def count_path_flags(filesystem: dict[str, Any]) -> dict[str, int]:
    flags = collections.Counter()
    for path, entry in filesystem.items():
        if path.startswith("/"):
            flags["absolute_path"] += 1
        if ".." in path.split("/"):
            flags["dotdot_path"] += 1
        if "\\" in path:
            flags["backslash_path"] += 1
        if "//" in path:
            flags["double_slash_path"] += 1
        if path.startswith("./") or "/./" in path:
            flags["dot_path"] += 1
        target = (entry.get("link_target") or "") if isinstance(entry, dict) else ""
        if target.startswith("/"):
            flags["absolute_link_target"] += 1
        if ".." in target.split("/"):
            flags["dotdot_link_target"] += 1
        if "\\" in target:
            flags["backslash_link_target"] += 1
    return dict(flags)


def config_features(layout: Path, descriptor: dict[str, Any]) -> dict[str, Any]:
    manifest_digest = descriptor["digest"].split(":", 1)[1]
    manifest = load_json(layout / "blobs" / "sha256" / manifest_digest)
    config_digest = manifest["config"]["digest"].split(":", 1)[1]
    config = load_json(layout / "blobs" / "sha256" / config_digest)
    runtime = config.get("config") or {}
    rootfs = config.get("rootfs") or {}
    layer_sizes = [as_int(layer.get("size")) for layer in manifest.get("layers", [])]
    media_types = [layer.get("mediaType", "") for layer in manifest.get("layers", [])]
    return {
        "manifest": manifest,
        "config": config,
        "manifest_media": manifest.get("mediaType", ""),
        "config_media": manifest.get("config", {}).get("mediaType", ""),
        "layer_media": ";".join(sorted(set(media_types))),
        "layer_media_mixed": len(set(media_types)) > 1,
        "layer_bytes": sum(layer_sizes),
        "largest_layer_bytes": max(layer_sizes or [0]),
        "config_os": config.get("os", ""),
        "config_architecture": config.get("architecture", ""),
        "rootfs_type": rootfs.get("type", ""),
        "diff_ids_count": len(rootfs.get("diff_ids") or []),
        "history_count": len(config.get("history") or []),
        "user": runtime.get("User", ""),
        "working_dir": runtime.get("WorkingDir", ""),
        "cmd_present": bool(runtime.get("Cmd")),
        "entrypoint_present": bool(runtime.get("Entrypoint")),
        "env_count": len(runtime.get("Env") or []),
        "labels_count": len(runtime.get("Labels") or {}),
        "ref_name": (descriptor.get("annotations") or {}).get(
            "org.opencontainers.image.ref.name", ""
        ),
        "annotation_count": len(descriptor.get("annotations") or {}),
        "layer_count_manifest": len(manifest.get("layers") or []),
    }


def build_base_rows(csv_path: Path, samples_root: Path, evidence_root: Path) -> list[dict[str, Any]]:
    with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
        csv_rows = list(csv.DictReader(handle))
    if len(csv_rows) != 150:
        raise ValueError(f"Expected 150 CSV rows, found {len(csv_rows)}")

    rows: list[dict[str, Any]] = []
    for csv_row in csv_rows:
        sample_id = csv_row["Bộ data"]
        sample_root = samples_root / sample_id
        ground_truth = load_json(sample_root / "ground_truth.json")
        layout = sample_root / "layout"
        index = load_json(layout / "index.json")
        descriptor = (index.get("manifests") or [{}])[0]
        config = config_features(layout, descriptor)
        filesystem = ground_truth.get("final_filesystem") or {}
        entry_types = collections.Counter(
            entry.get("entry_type", "")
            for entry in filesystem.values()
            if isinstance(entry, dict)
        )
        path_flags = count_path_flags(filesystem)
        mtime_fractional = 0
        uid_nonzero = 0
        gid_nonzero = 0
        for entry in filesystem.values():
            if not isinstance(entry, dict):
                continue
            mtime = entry.get("mtime")
            if isinstance(mtime, float) and not mtime.is_integer():
                mtime_fractional += 1
            if as_int(entry.get("uid")) != 0:
                uid_nonzero += 1
            if as_int(entry.get("gid")) != 0:
                gid_nonzero += 1

        findings = ground_truth.get("findings") or []
        finding_reasons = collections.Counter(
            finding.get("retirement_reason", "") for finding in findings
        )
        same_content_visible = sum(
            bool(finding.get("same_content_visible")) for finding in findings
        )
        for entry in filesystem.values():
            if isinstance(entry, dict) and entry.get("entry_type") == "symlink":
                pass

        index_media = descriptor.get("mediaType", "")
        standard_media = (
            index_media == OCI_MANIFEST
            and config["manifest_media"] == OCI_MANIFEST
            and config["config_media"] == OCI_CONFIG
            and set(config["layer_media"].split(";")) <= {OCI_LAYER}
        )
        media_class = "OCI_STANDARD" if standard_media else "MIXED_MEDIA"

        final_sample_root = evidence_root / sample_id
        execution = load_json(final_sample_root / "execution.json")
        wsl_execution = load_json(final_sample_root / "wsl_execution.json")
        tool_statuses = {
            "Skopeo": wsl_execution.get("skopeo_status", ""),
            "Dive": wsl_execution.get("dive_status", ""),
            "umoci": wsl_execution.get("umoci_status", ""),
        }
        tools_pass = all(status == "PASS" for status in tool_statuses.values())
        if tools_pass:
            tool_scope = "Trong phạm vi bộ tool"
            tool_conclusion = "Ba tool hoàn tất và đối chiếu PASS"
        else:
            tool_scope = "Không đánh giá đầy đủ với bộ tool"
            tool_conclusion = (
                "MediaType OCI/Docker trộn; Skopeo và umoci từ chối, Dive không được gọi"
                if media_class == "MIXED_MEDIA"
                else "Bộ tool không hoàn tất; cần kiểm tra log riêng"
            )

        flags: list[str] = []
        if media_class == "MIXED_MEDIA":
            flags.append("MIXED_MEDIA")
        if entry_types["symlink"]:
            flags.append("SYMLINK")
        if entry_types["char"]:
            flags.append("CHAR_DEVICE")
        if entry_types["fifo"]:
            flags.append("FIFO")
        if path_flags.get("backslash_path", 0):
            flags.append("LITERAL_BACKSLASH_PATH")
        if path_flags.get("absolute_link_target", 0):
            flags.append("ABSOLUTE_LINK_TARGET")
        if path_flags.get("dotdot_link_target", 0):
            flags.append("DOTDOT_LINK_TARGET")
        if ground_truth.get("residual_count", 0):
            flags.append("RESIDUAL_FINDINGS")
        if config["cmd_present"]:
            flags.append("CMD")
        if config["entrypoint_present"]:
            flags.append("ENTRYPOINT")
        if config["user"]:
            flags.append("CONFIG_USER")
        if config["labels_count"]:
            flags.append("LABELS")

        analyzer_correct = bool(
            execution.get("python_correct") and execution.get("rust_correct")
        )
        analyzer_score = 100 if analyzer_correct else 0
        tool_score: Any = 100 if tools_pass else "N/A"

        row: dict[str, Any] = dict(csv_row)
        row.update(
            {
                "ground_truth": ground_truth,
                "execution": execution,
                "wsl_execution": wsl_execution,
                "index_media": index_media,
                "manifest_media": config["manifest_media"],
                "config_media": config["config_media"],
                "layer_media": config["layer_media"],
                "media_class": media_class,
                "platform": ground_truth.get("platform", ""),
                "schema_version": ground_truth.get("schema_version", ""),
                "layers": as_int(ground_truth.get("layers")),
                "tar_entries": as_int(ground_truth.get("tar_entries")),
                "regular_versions": as_int(ground_truth.get("regular_versions")),
                "residual_count": as_int(ground_truth.get("residual_count")),
                "final_entries": len(filesystem),
                "regular_count": entry_types["regular"],
                "dir_count": entry_types["dir"],
                "symlink_count": entry_types["symlink"],
                "char_count": entry_types["char"],
                "fifo_count": entry_types["fifo"],
                "block_count": entry_types["block"],
                "unsupported_count": len(ground_truth.get("unsupported_entries") or []),
                "warning_count": len(ground_truth.get("warnings") or []),
                "path_abs": path_flags.get("absolute_path", 0),
                "path_dotdot": path_flags.get("dotdot_path", 0),
                "path_backslash": path_flags.get("backslash_path", 0),
                "path_double_slash": path_flags.get("double_slash_path", 0),
                "link_abs": path_flags.get("absolute_link_target", 0),
                "link_dotdot": path_flags.get("dotdot_link_target", 0),
                "link_backslash": path_flags.get("backslash_link_target", 0),
                "mtime_fractional": mtime_fractional,
                "uid_nonzero": uid_nonzero,
                "gid_nonzero": gid_nonzero,
                "finding_overwritten": finding_reasons.get("OVERWRITTEN", 0),
                "finding_deleted": finding_reasons.get("DELETED", 0),
                "same_content_visible": same_content_visible,
                "manifest_layer_count": config["layer_count_manifest"],
                "layer_bytes": config["layer_bytes"],
                "largest_layer_bytes": config["largest_layer_bytes"],
                "config_os": config["config_os"],
                "config_architecture": config["config_architecture"],
                "rootfs_type": config["rootfs_type"],
                "diff_ids_count": config["diff_ids_count"],
                "history_count": config["history_count"],
                "config_user": config["user"],
                "working_dir": config["working_dir"],
                "cmd_present": "Có" if config["cmd_present"] else "Không",
                "entrypoint_present": "Có" if config["entrypoint_present"] else "Không",
                "env_count": config["env_count"],
                "labels_count": config["labels_count"],
                "ref_name": config["ref_name"],
                "annotation_count": config["annotation_count"],
                "python_status": execution.get("python_status", ""),
                "rust_status": execution.get("rust_status", ""),
                "python_correct": bool(execution.get("python_correct")),
                "rust_correct": bool(execution.get("rust_correct")),
                "skopeo_status": tool_statuses["Skopeo"],
                "dive_status": tool_statuses["Dive"],
                "umoci_status": tool_statuses["umoci"],
                "tools_pass": tools_pass,
                "tool_scope": tool_scope,
                "tool_conclusion": tool_conclusion,
                "analyzer_score": analyzer_score,
                "tool_score": tool_score,
                "flags": "; ".join(flags) if flags else "Không có cờ đặc biệt",
            }
        )
        rows.append(row)
    return rows


def normalize_vectors(rows: list[dict[str, Any]], feature_names: list[str]) -> list[list[float]]:
    raw = [
        [math.log1p(as_float(row[name])) for name in feature_names]
        for row in rows
    ]
    columns = list(zip(*raw))
    mins = [min(column) for column in columns]
    maxes = [max(column) for column in columns]
    vectors: list[list[float]] = []
    for vector in raw:
        vectors.append(
            [
                0.0 if max_value == min_value else (value - min_value) / (max_value - min_value)
                for value, min_value, max_value in zip(vector, mins, maxes)
            ]
        )
    return vectors


def distance(left: list[float], right: list[float]) -> float:
    return sum((a - b) ** 2 for a, b in zip(left, right))


def deterministic_kmeans(vectors: list[list[float]], k: int) -> tuple[list[int], list[list[float]]]:
    if len(vectors) < k:
        raise ValueError("Not enough vectors for requested clusters")
    order = sorted(range(len(vectors)), key=lambda index: (vectors[index][1], index))
    positions = [round(index * (len(order) - 1) / (k - 1)) for index in range(k)]
    centroids = [vectors[order[position]][:] for position in positions]
    assignments = [-1] * len(vectors)
    for _ in range(100):
        next_assignments = [
            min(range(k), key=lambda cluster: distance(vector, centroids[cluster]))
            for vector in vectors
        ]
        if next_assignments == assignments:
            break
        assignments = next_assignments
        for cluster in range(k):
            members = [vector for vector, label in zip(vectors, assignments) if label == cluster]
            if members:
                centroids[cluster] = [
                    sum(values) / len(values) for values in zip(*members)
                ]
    return assignments, centroids


def add_clusters(rows: list[dict[str, Any]]) -> dict[str, list[str]]:
    standard_rows = [row for row in rows if row["media_class"] == "OCI_STANDARD"]
    cluster_features = [
        "layers",
        "tar_entries",
        "residual_count",
        "symlink_count",
        "layer_bytes",
    ]
    vectors = normalize_vectors(standard_rows, cluster_features)
    assignments, centroids = deterministic_kmeans(vectors, 4)
    raw_complexity = []
    for row in standard_rows:
        raw_complexity.append(
            sum(math.log1p(as_float(row[name])) for name in cluster_features)
        )
    cluster_complexity = {
        cluster: statistics.mean(
            score for score, label in zip(raw_complexity, assignments) if label == cluster
        )
        for cluster in range(4)
    }
    ordered_clusters = [
        cluster for cluster, _ in sorted(cluster_complexity.items(), key=lambda item: item[1])
    ]
    names = {
        cluster: f"C{position + 1}_OCI_"
        + ("nho" if position == 0 else "vua" if position == 1 else "lon" if position == 2 else "rat_lon")
        for position, cluster in enumerate(ordered_clusters)
    }
    for row, label in zip(standard_rows, assignments):
        row["cluster"] = names[label]
        row["cluster_basis"] = "K-means 4 cụm trên log1p(layers, TAR, residual, symlink, layer bytes)"
    for row in rows:
        if row["media_class"] == "MIXED_MEDIA":
            row["cluster"] = "M1_MIXED_MEDIA"
            row["cluster_basis"] = "Tách riêng vì manifest/config/layer mediaType OCI/Docker trộn"
    return {
        "features": cluster_features,
        "names": [names[cluster] for cluster in ordered_clusters] + ["M1_MIXED_MEDIA"],
        "centroids": [centroids[cluster] for cluster in ordered_clusters],
    }


def feature_flags_catalog() -> list[list[Any]]:
    return [
        ["MediaType OCI chuẩn", "index/manifest/config/layer đồng nhất OCI", "OCI_STANDARD", "Analyzer + Skopeo/Dive/umoci", "Đối chiếu đầy đủ nếu tool PASS"],
        ["MediaType OCI/Docker trộn", "index OCI nhưng manifest/config/layer Docker", "MIXED_MEDIA", "Python/Rust analyzer", "Skopeo/umoci reject; Dive không gọi; ghi N/A, không chấm là analyzer sai"],
        ["Symlink", "final_filesystem.entry_type=symlink", "SYMLINK", "Python/Rust + umoci khi PASS", "Giữ link_target và so khớp type/target"],
        ["Char device", "entry_type=char", "CHAR_DEVICE", "Python/Rust; external tool theo khả năng", "Không đổi thành regular; giữ major/minor/mode"],
        ["FIFO", "entry_type=fifo", "FIFO", "Python/Rust; external tool theo khả năng", "Giữ loại đặc biệt; không đọc payload như file thường"],
        ["Backslash trong path", "path chứa backslash literal", "LITERAL_BACKSLASH_PATH", "Python/Rust", "Giữ nguyên ký tự; không tự đổi thành slash"],
        ["Absolute/dotdot path", "path hoặc link target bắt đầu / hoặc có ..", "PATH_SAFETY", "Analyzer bắt buộc kiểm tra", "Gắn cờ an toàn; không coi là path bình thường nếu vượt root"],
        ["Residual findings", "residual_count > 0", "RESIDUAL_FINDINGS", "Python/Rust + finding comparator", "Đối chiếu count, path, digest, reason, final status"],
        ["Config flags", "User/Cmd/Entrypoint/Env/Labels/WorkingDir", "CONFIG_METADATA", "Manifest/config parser", "Ghi nhận metadata; không suy diễn thành hành vi runtime"],
        ["Ground truth thiếu/invalid", "ground_truth_status khác VERIFIED_FULL", "GROUND_TRUTH_INVALID", "Không chấm correctness", "Dừng đánh giá hoặc ghi N/A; không dùng thời gian để bù"],
        ["unsupported_entries/warnings", "danh sách trong ground_truth", "UNSUPPORTED_OR_WARNING", "Ghi riêng", "Unsupported => partial/N/A; warning => ghi nhận, không tự coi là fail"],
    ]


def scope_rows(rows: list[dict[str, Any]]) -> list[list[Any]]:
    groups: list[tuple[str, str, str, str, str]] = [
        (
            "Analyzer core",
            "Python/Rust trên OCI layout",
            "Trong phạm vi",
            "Tái tạo manifest, TAR, findings và final filesystem",
            "Pass nếu rubric correctness đạt; không dựa thời gian",
        ),
        (
            "OCI_STANDARD",
            "Skopeo + Dive + umoci",
            "Trong phạm vi bộ tool",
            "136 bộ có mediaType OCI đồng nhất",
            "Ba tool PASS và comparison PASS",
        ),
        (
            "MIXED_MEDIA",
            "Skopeo + Dive + umoci",
            "Không đánh giá đầy đủ",
            "14 bộ: index OCI nhưng manifest/config/layer Docker",
            "Không gọi là sai analyzer; external tool N/A vì không hoàn tất",
        ),
        (
            "Ground truth",
            "Đáp án chuẩn",
            "Hợp lệ",
            "150/150 VERIFIED_FULL; unsupported=0; warnings=0",
            "Được dùng làm oracle cho correctness",
        ),
    ]
    out: list[list[Any]] = []
    for group, subject, scope, behavior, conclusion in groups:
        matching = rows if group == "Analyzer core" else [row for row in rows if row["media_class"] == group]
        if group == "Ground truth":
            count = len(rows)
        else:
            count = len(matching)
        ids = ", ".join(row["Bộ data"] for row in matching[:30])
        if len(matching) > 30:
            ids += " ..."
        out.append([group, count, subject, scope, behavior, conclusion, ids])

    attr_specs = [
        ("Có symlink", lambda row: row["symlink_count"] > 0, "Giữ type + link_target; analyzer đối chiếu chính xác"),
        ("Có char device", lambda row: row["char_count"] > 0, "Giữ entry_type=char và metadata device"),
        ("Có FIFO", lambda row: row["fifo_count"] > 0, "Giữ entry_type=fifo, không đọc như regular"),
        ("Có backslash path", lambda row: row["path_backslash"] > 0, "Giữ literal backslash, không normalize nhầm"),
        ("Có absolute/dotdot path", lambda row: row["path_abs"] + row["path_dotdot"] > 0, "Gắn cờ path safety; hiện không có bộ nào"),
        ("Có residual findings", lambda row: row["residual_count"] > 0, "Đối chiếu finding-level, không chỉ count"),
    ]
    for name, predicate, behavior in attr_specs:
        matching = [row for row in rows if predicate(row)]
        out.append([
            name,
            len(matching),
            "Dataset attribute",
            "Xử lý theo cờ",
            behavior,
            "Đây là thuộc tính cần kiểm tra, không tự suy diễn ngoài scope",
            ", ".join(row["Bộ data"] for row in matching[:30]) + (" ..." if len(matching) > 30 else ""),
        ])
    return out


def setup_workbook() -> tuple[Workbook, dict[str, PatternFill]]:
    workbook = Workbook()
    workbook.remove(workbook.active)
    fills = {
        "header": PatternFill("solid", fgColor="1F4E78"),
        "subheader": PatternFill("solid", fgColor="D9EAF7"),
        "green": PatternFill("solid", fgColor="E2F0D9"),
        "yellow": PatternFill("solid", fgColor="FFF2CC"),
        "red": PatternFill("solid", fgColor="F4CCCC"),
        "blue": PatternFill("solid", fgColor="DDEBF7"),
    }
    return workbook, fills


def write_table_sheet(
    workbook: Workbook,
    title: str,
    headers: list[str],
    data: list[list[Any]],
    fills: dict[str, PatternFill],
    widths: dict[str, int] | None = None,
) -> Any:
    sheet = workbook.create_sheet(title)
    sheet.append(headers)
    for row in data:
        sheet.append(row)
    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = sheet.dimensions
    for cell in sheet[1]:
        cell.fill = fills["header"]
        cell.font = Font(color="FFFFFF", bold=True)
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    for row in sheet.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)
    if widths:
        for column, width in widths.items():
            sheet.column_dimensions[column].width = width
    else:
        for column_index, header in enumerate(headers, 1):
            max_length = min(50, max(len(str(header)), *(len(str(row[column_index - 1])) for row in data[:200])))
            sheet.column_dimensions[get_column_letter(column_index)].width = max(12, max_length + 2)
    table_name = "T_" + "".join(char for char in title if char.isalnum())
    table_name = table_name[:200] or "T_Data"
    table = Table(displayName=table_name, ref=sheet.dimensions)
    table.tableStyleInfo = TableStyleInfo(
        name="TableStyleMedium2", showFirstColumn=False, showLastColumn=False, showRowStripes=True, showColumnStripes=False
    )
    sheet.add_table(table)
    return sheet


def apply_status_formatting(sheet: Any, fills: dict[str, PatternFill]) -> None:
    for row in sheet.iter_rows():
        for cell in row:
            value = str(cell.value or "")
            if "Đúng" in value or value == "PASS" or value == "100":
                cell.fill = fills["green"]
            elif "Không đánh giá" in value or value in {"N/A", "NOT_EVALUATED"}:
                cell.fill = fills["yellow"]
            elif "FAIL" in value or "Sai" in value:
                cell.fill = fills["red"]


def read_csv_utf8(path: Path) -> tuple[list[str], list[list[str]]]:
    last_error: Exception | None = None
    for encoding in ("utf-8-sig", "utf-8"):
        try:
            with path.open("r", encoding=encoding, newline="") as handle:
                reader = csv.reader(handle)
                rows = list(reader)
            if not rows:
                raise ValueError(f"CSV is empty: {path}")
            return rows[0], rows[1:]
        except (UnicodeDecodeError, OSError, ValueError) as error:
            last_error = error
    raise ValueError(f"Cannot decode CSV as UTF-8: {path}: {last_error}")


def discover_c32_csvs(explicit: list[str] | None) -> list[Path]:
    if explicit:
        paths = [Path(value) for value in explicit]
    else:
        paths = sorted(Path(".").rglob("C3.2_Bang_kiem_thu.csv"))
    if len(paths) < 2:
        raise ValueError(f"Expected at least two C3.2 CSV files, found {len(paths)}")
    return paths


def add_c32_csv_sheets(
    workbook: Workbook,
    fills: dict[str, PatternFill],
    csv_paths: list[Path],
    merged_csv_path: Path,
) -> tuple[list[Path], int]:
    loaded: list[tuple[Path, list[str], list[list[str]]]] = []
    expected_headers: list[str] | None = None
    for path in csv_paths:
        headers, rows = read_csv_utf8(path)
        if expected_headers is None:
            expected_headers = headers
        elif headers != expected_headers:
            raise ValueError(f"C3.2 CSV headers differ: {path}")
        loaded.append((path, headers, rows))

    assert expected_headers is not None
    merged: dict[tuple[str, ...], list[str]] = {}
    row_order: list[tuple[str, ...]] = []
    for path, _headers, rows in loaded:
        source_label = path.parent.name
        for row in rows:
            key = tuple(row)
            if key not in merged:
                merged[key] = [source_label]
                row_order.append(key)
            elif source_label not in merged[key]:
                merged[key].append(source_label)

    merged_csv_path.parent.mkdir(parents=True, exist_ok=True)
    with merged_csv_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["Nguồn CSV", *expected_headers])
        for key in row_order:
            writer.writerow(["; ".join(merged[key]), *key])

    widths = {
        "A": 12,
        "B": 42,
        "C": 60,
        "D": 48,
        "E": 72,
        "F": 72,
        "G": 32,
        "H": 20,
        "I": 24,
        "J": 18,
    }
    merged_headers = ["Nguồn CSV", *expected_headers]
    merged_rows = [["; ".join(merged[key]), *key] for key in row_order]
    merged_sheet = write_table_sheet(
        workbook,
        "C3.2_Bang_kiem_thu_gop",
        merged_headers,
        merged_rows,
        fills,
        widths,
    )
    apply_status_formatting(merged_sheet, fills)
    return [path for path, _headers, _rows in loaded], len(merged_rows)


def build_readme(workbook: Workbook, fills: dict[str, PatternFill], rows: list[dict[str, Any]], cluster_info: dict[str, Any], output: Path) -> None:
    sheet = workbook.create_sheet("README")
    sheet.column_dimensions["A"].width = 32
    sheet.column_dimensions["B"].width = 110
    sheet.append(["Mục", "Nội dung"])
    readme = [
        ["Mục đích", "Workbook phân tích 150 dataset OCI: kết quả, phân cụm theo cấu trúc, rubric correctness, thuộc tính/cờ và phạm vi xử lý của từng tool."],
        ["Vì sao là XLSX", "CSV không hỗ trợ nhiều tab/sheet; CSV gốc được giữ nguyên, workbook này là file phân tích bổ sung."],
        ["Nguồn kết quả", "code/dataset/dataset/real/reports/benchmark_150_final.csv"],
        ["Nguồn ground truth", "code/dataset/dataset/real/samples/R001..R150/ground_truth.json"],
        ["Nguồn evidence", "code/dataset/dataset/real/evidence/final_150"],
        ["Môi trường đo", "Python và Rust chạy native Windows; Skopeo/Dive/umoci chạy WSL. Dataset preparation không tính vào thời gian."],
        ["Cách phân cụm", "Tách riêng MIXED_MEDIA trước. 136 OCI_STANDARD được k-means 4 cụm trên log1p của layers, TAR entries, residual findings, symlink count và compressed layer bytes. Thời gian không dùng để tạo cụm."],
        ["Ý nghĩa N/A", "N/A/Không đánh giá không đồng nghĩa với analyzer sai. R118–R131 có mediaType OCI/Docker trộn; Skopeo và umoci reject, Dive không được gọi."],
        ["Rubric", "Điểm correctness độc lập với thời gian: ground truth, manifest/platform/layers, TAR inventory, findings, final filesystem, edge/path metadata và evidence/repro."],
        ["Kết luận hiện tại", f"{len(rows)} bộ: Python đúng {sum(row['python_correct'] for row in rows)}/{len(rows)}, Rust đúng {sum(row['rust_correct'] for row in rows)}/{len(rows)}, external tools PASS {sum(row['tools_pass'] for row in rows)}/{len(rows)}."],
        ["Lưu ý", "Tên folder cũ có chữ hybrid chỉ là tên lịch sử; trong evidence hiện hành folder đã gộp thành final_150."],
        ["Sinh file", datetime.now().astimezone().isoformat(timespec="seconds")],
    ]
    for row in readme:
        sheet.append(row)
    for cell in sheet[1]:
        cell.fill = fills["header"]
        cell.font = Font(color="FFFFFF", bold=True)
    for row in sheet.iter_rows(min_row=2):
        row[0].font = Font(bold=True)
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)
    sheet.freeze_panes = "A2"


def main() -> None:
    args = parse_args()
    rows = build_base_rows(args.csv, args.samples, args.evidence)
    cluster_info = add_clusters(rows)
    workbook, fills = setup_workbook()
    build_readme(workbook, fills, rows, cluster_info, args.output)
    c32_paths = discover_c32_csvs(args.c32_csv)
    c32_sources, c32_merged_rows = add_c32_csv_sheets(
        workbook, fills, c32_paths, args.merged_c32_csv
    )
    readme_sheet = workbook["README"]
    readme_sheet.append(["CSV C3.2 nguồn", "; ".join(str(path) for path in c32_sources)])
    readme_sheet.append(["CSV C3.2 gộp", str(args.merged_c32_csv)])
    readme_sheet.append(["Số dòng C3.2 sau gộp", c32_merged_rows])

    result_headers = list(csv.DictReader(args.csv.open("r", encoding="utf-8-sig", newline=""))) [0].keys()
    result_extra = [
        "Ground truth status",
        "Nhom phan cum",
        "Loai media",
        "Pham vi analyzer",
        "Pham vi external tool",
        "Co thuoc tinh",
        "Diem Python/Rust theo rubric",
        "Diem external tool",
        "Ghi chu danh gia",
    ]
    result_data: list[list[Any]] = []
    for row in rows:
        result_data.append(
            [
                *(row[header] for header in result_headers),
                row["ground_truth"].get("ground_truth_status", ""),
                row["cluster"],
                row["media_class"],
                "Trong phạm vi analyzer" if row["python_correct"] and row["rust_correct"] else "Cần kiểm tra lại",
                row["tool_scope"],
                row["flags"],
                row["analyzer_score"],
                row["tool_score"],
                row["tool_conclusion"],
            ]
        )
    result_sheet = write_table_sheet(
        workbook,
        "Ket_qua_150",
        [*result_headers, *result_extra],
        result_data,
        fills,
        {"A": 12, "B": 36, "C": 100, "D": 18, "E": 28, "F": 18, "G": 28, "H": 24, "I": 34, "J": 20, "K": 22, "L": 22, "M": 24, "N": 24, "O": 44},
    )
    apply_status_formatting(result_sheet, fills)
    result_sheet.conditional_formatting.add("J2:J151", CellIsRule(operator="equal", formula=["100"], fill=fills["green"]))

    cluster_headers = [
        "Bộ data", "Nhom phan cum", "Media class", "Platform", "Layers", "TAR entries", "Regular versions", "Residual findings", "Final FS entries", "Symlink", "Char", "FIFO", "Layer bytes", "Largest layer bytes", "Cơ sở phân cụm", "Kết quả xử lý"
    ]
    cluster_data = []
    for row in rows:
        cluster_data.append([
            row["Bộ data"], row["cluster"], row["media_class"], row["platform"], row["layers"], row["tar_entries"], row["regular_versions"], row["residual_count"], row["final_entries"], row["symlink_count"], row["char_count"], row["fifo_count"], row["layer_bytes"], row["largest_layer_bytes"], row["cluster_basis"], row["tool_conclusion"],
        ])
    cluster_sheet = write_table_sheet(workbook, "Phan_cum_dataset", cluster_headers, cluster_data, fills, {"A": 12, "B": 20, "C": 16, "D": 16, "E": 10, "F": 14, "G": 18, "H": 18, "I": 18, "J": 12, "K": 10, "L": 10, "M": 18, "N": 20, "O": 75, "P": 75})
    apply_status_formatting(cluster_sheet, fills)

    cluster_headers_summary = ["Nhom phan cum", "So bo", "TAR trung binh", "Layers trung binh", "Residual trung binh", "Final FS trung binh", "Symlink trung binh", "Python đúng", "Rust đúng", "External PASS", "External N/A", "Python mean s", "Rust mean s", "Tool mean s", "Kết luận nhóm"]
    summary_data = []
    cluster_order = cluster_info["names"]
    for cluster in cluster_order:
        members = [row for row in rows if row["cluster"] == cluster]
        py_times = [as_float(row["Thời gian py chạy (s)"]) for row in members]
        rust_times = [as_float(row["Thời gian rust chạy (s)"]) for row in members]
        tool_times = [as_float(row["Thời gian bộ Skopeo, Dive và umoci phối hợp chạy (s)"]) for row in members]
        is_mixed = cluster == "M1_MIXED_MEDIA"
        summary_data.append([
            cluster,
            len(members),
            round(statistics.mean(row["tar_entries"] for row in members), 2),
            round(statistics.mean(row["layers"] for row in members), 2),
            round(statistics.mean(row["residual_count"] for row in members), 2),
            round(statistics.mean(row["final_entries"] for row in members), 2),
            round(statistics.mean(row["symlink_count"] for row in members), 2),
            sum(row["python_correct"] for row in members),
            sum(row["rust_correct"] for row in members),
            sum(row["tools_pass"] for row in members),
            sum(not row["tools_pass"] for row in members),
            round(statistics.mean(py_times), 4),
            round(statistics.mean(rust_times), 4),
            round(statistics.mean(tool_times), 4),
            "Analyzer xử lý được; external tools PASS" if not is_mixed else "Analyzer xử lý được; external tools không đánh giá đầy đủ do mediaType trộn",
        ])
    overall = rows
    summary_data.append([
        "ALL_150", len(overall), round(statistics.mean(row["tar_entries"] for row in overall), 2), round(statistics.mean(row["layers"] for row in overall), 2), round(statistics.mean(row["residual_count"] for row in overall), 2), round(statistics.mean(row["final_entries"] for row in overall), 2), round(statistics.mean(row["symlink_count"] for row in overall), 2), sum(row["python_correct"] for row in overall), sum(row["rust_correct"] for row in overall), sum(row["tools_pass"] for row in overall), sum(not row["tools_pass"] for row in overall), round(statistics.mean(as_float(row["Thời gian py chạy (s)"]) for row in overall), 4), round(statistics.mean(as_float(row["Thời gian rust chạy (s)"]) for row in overall), 4), round(statistics.mean(as_float(row["Thời gian bộ Skopeo, Dive và umoci phối hợp chạy (s)"]) for row in overall), 4), "Correctness tách riêng khỏi performance; N/A không tính là fail analyzer"],
    )
    summary_sheet = write_table_sheet(workbook, "Tong_hop_nhom", cluster_headers_summary, summary_data, fills, {"A": 20, "B": 10, "C": 16, "D": 16, "E": 18, "F": 18, "G": 18, "H": 12, "I": 12, "J": 14, "K": 14, "L": 16, "M": 16, "N": 16, "O": 80})
    apply_status_formatting(summary_sheet, fills)
    chart = BarChart()
    chart.type = "bar"
    chart.style = 10
    chart.title = "Số dataset theo nhóm"
    chart.y_axis.title = "Nhóm"
    chart.x_axis.title = "Số bộ"
    chart.add_data(Reference(summary_sheet, min_col=2, min_row=1, max_row=1 + len(summary_data) - 1), titles_from_data=True)
    chart.set_categories(Reference(summary_sheet, min_col=1, min_row=2, max_row=1 + len(summary_data) - 1))
    chart.height = 7
    chart.width = 12
    summary_sheet.add_chart(chart, "Q2")

    rubric_headers = ["ID", "Tiêu chí", "Trọng số correctness", "Bằng chứng phải kiểm tra", "Điều kiện PASS", "Nếu thiếu/không hỗ trợ", "Áp dụng cho"]
    rubric_data = [
        ["A1", "Ground truth hợp lệ", 10, "ground_truth_status, schema, missing/invalid", "VERIFIED_FULL và có đáp án", "Không chấm correctness; ghi N/A", "Python/Rust"],
        ["A2", "Manifest/index/platform", 15, "digest, mediaType, platform, layer count", "Các trường khớp ground truth", "Sai => fail tiêu chí", "Python/Rust"],
        ["A3", "TAR inventory", 15, "tar_entries, regular_versions, layer order", "Khớp số lượng và thứ tự/identity cần thiết", "Sai => fail tiêu chí", "Python/Rust"],
        ["A4", "Findings/residual", 20, "count + version/path/layer/digest/reason/status", "Khớp finding-level, không chỉ count", "Sai count hoặc field => fail tiêu chí", "Python/Rust"],
        ["A5", "Final filesystem", 25, "path set, type, metadata, link target, content digest", "Khớp exact normalized filesystem", "Thiếu entry hoặc sai type => fail tiêu chí", "Python/Rust"],
        ["A6", "Edge/path metadata", 10, "symlink, char, FIFO, backslash, dotdot, PAX mtime", "Giữ đúng loại/metadata và xử lý path an toàn", "Unsupported => partial/N/A, không đoán", "Python/Rust"],
        ["A7", "Evidence/reproducibility", 5, "return code, JSON/CSV, command, no missing output", "PASS và evidence đầy đủ", "Thiếu evidence => N/A", "Python/Rust"],
        ["P1", "Performance", 0, "mean/median/p95 theo từng tool", "Chỉ dùng để so sánh hiệu năng", "Không được dùng để bù correctness", "Tất cả"],
        ["T1", "External tool comparison", "N/A/riêng", "Skopeo/Dive/umoci status + comparison", "Cả 3 PASS và đối chiếu đúng", "Nếu mediaType ngoài khả năng: N/A, không tính analyzer fail", "Skopeo/Dive/umoci"],
    ]
    rubric_sheet = write_table_sheet(workbook, "Tieu_chi_danh_gia", rubric_headers, rubric_data, fills, {"A": 10, "B": 28, "C": 22, "D": 55, "E": 65, "F": 45, "G": 24})
    apply_status_formatting(rubric_sheet, fills)

    attr_headers = ["Bộ data", "Nhom", "Media class", "Index mediaType", "Manifest mediaType", "Config mediaType", "Layer mediaType", "Platform", "Layers", "TAR entries", "Regular versions", "Final FS", "Residual", "Regular", "Dir", "Symlink", "Char", "FIFO", "Block", "Absolute path", ".. path", "Backslash path", "Absolute link", ".. link", "Fractional mtime", "UID nonzero", "GID nonzero", "Config User", "WorkingDir", "Cmd", "Entrypoint", "Env", "Labels", "History", "Diff IDs", "Skopeo", "Dive", "umoci", "Cờ", "Cách xử lý"]
    attr_data = []
    for row in rows:
        attr_data.append([
            row["Bộ data"], row["cluster"], row["media_class"], row["index_media"], row["manifest_media"], row["config_media"], row["layer_media"], row["platform"], row["layers"], row["tar_entries"], row["regular_versions"], row["final_entries"], row["residual_count"], row["regular_count"], row["dir_count"], row["symlink_count"], row["char_count"], row["fifo_count"], row["block_count"], row["path_abs"], row["path_dotdot"], row["path_backslash"], row["link_abs"], row["link_dotdot"], row["mtime_fractional"], row["uid_nonzero"], row["gid_nonzero"], row["config_user"], row["working_dir"], row["cmd_present"], row["entrypoint_present"], row["env_count"], row["labels_count"], row["history_count"], row["diff_ids_count"], row["skopeo_status"], row["dive_status"], row["umoci_status"], row["flags"], row["tool_conclusion"] if row["media_class"] == "MIXED_MEDIA" else "Giữ metadata; analyzer đối chiếu exact; external tools hoàn tất nếu PASS"],
        )
    attr_sheet = write_table_sheet(workbook, "Thuoc_tinh_dataset", attr_headers, attr_data, fills, {"A": 12, "B": 20, "C": 16, "D": 38, "E": 38, "F": 38, "G": 42, "H": 16, "I": 10, "J": 14, "K": 18, "L": 14, "M": 12, "N": 12, "O": 10, "P": 12, "Q": 10, "R": 10, "S": 10, "T": 14, "U": 12, "V": 14, "W": 14, "X": 12, "Y": 16, "Z": 14, "AA": 14, "AB": 18, "AC": 24, "AD": 12, "AE": 14, "AF": 10, "AG": 10, "AH": 10, "AI": 12, "AJ": 12, "AK": 12, "AL": 42, "AM": 75})
    apply_status_formatting(attr_sheet, fills)

    scope_headers = ["Nhóm/điều kiện", "Số bộ", "Đối tượng", "Phạm vi", "Cách xử lý", "Kết luận", "Các bộ tiêu biểu"]
    scope_sheet = write_table_sheet(workbook, "Pham_vi_xu_ly", scope_headers, scope_rows(rows), fills, {"A": 28, "B": 12, "C": 30, "D": 28, "E": 65, "F": 65, "G": 75})
    apply_status_formatting(scope_sheet, fills)

    time_headers = ["Nhóm", "N", "Python mean s", "Python median s", "Python p95 s", "Rust mean s", "Rust median s", "Rust p95 s", "Tools mean s", "Rust nhanh hơn (count)"]
    time_data = []
    for cluster in [*cluster_info["names"], "ALL_150"]:
        members = rows if cluster == "ALL_150" else [row for row in rows if row["cluster"] == cluster]
        py = [as_float(row["Thời gian py chạy (s)"]) for row in members]
        rust = [as_float(row["Thời gian rust chạy (s)"]) for row in members]
        tools = [as_float(row["Thời gian bộ Skopeo, Dive và umoci phối hợp chạy (s)"]) for row in members]
        time_data.append([cluster, len(members), round(statistics.mean(py), 6), round(statistics.median(py), 6), round(p95(py), 6), round(statistics.mean(rust), 6), round(statistics.median(rust), 6), round(p95(rust), 6), round(statistics.mean(tools), 6), sum(r < p for r, p in zip(rust, py))])
    time_sheet = write_table_sheet(workbook, "Thoi_gian", time_headers, time_data, fills, {"A": 22, "B": 10, "C": 18, "D": 20, "E": 16, "F": 18, "G": 20, "H": 16, "I": 18, "J": 22})
    apply_status_formatting(time_sheet, fills)
    time_chart = BarChart()
    time_chart.type = "col"
    time_chart.style = 10
    time_chart.title = "Mean runtime theo nhóm"
    time_chart.y_axis.title = "Giây"
    time_chart.x_axis.title = "Nhóm"
    time_chart.add_data(Reference(time_sheet, min_col=3, max_col=6, min_row=1, max_row=1 + len(time_data)), titles_from_data=True)
    time_chart.set_categories(Reference(time_sheet, min_col=1, min_row=2, max_row=1 + len(time_data)))
    time_chart.height = 8
    time_chart.width = 16
    time_sheet.add_chart(time_chart, "L2")

    catalog_headers = ["Thuộc tính/cờ", "Điều kiện phát hiện", "Giá trị/ý nghĩa", "Cách xử lý", "Kết quả hiện tại"]
    catalog_data = feature_flags_catalog()
    catalog_sheet = write_table_sheet(workbook, "Danh_muc_co", catalog_headers, catalog_data, fills, {"A": 28, "B": 55, "C": 30, "D": 65, "E": 65})
    apply_status_formatting(catalog_sheet, fills)

    for sheet in workbook.worksheets:
        sheet.sheet_view.showGridLines = False
        for row in sheet.iter_rows():
            for cell in row:
                cell.border = Border(bottom=Side(style="hair", color="D9E2F3"))
        sheet.row_dimensions[1].height = 32

    args.output.parent.mkdir(parents=True, exist_ok=True)
    workbook.save(args.output)
    print(f"OUTPUT={args.output.resolve()}")
    print(f"C32_INPUTS={';'.join(str(path) for path in c32_sources)}")
    print(f"C32_MERGED_OUTPUT={args.merged_c32_csv.resolve()}")
    print(f"C32_MERGED_ROWS={c32_merged_rows}")
    print(f"ROWS={len(rows)}")
    print(f"SHEETS={','.join(workbook.sheetnames)}")
    print(f"CLUSTERS={','.join(cluster_info['names'])}")


if __name__ == "__main__":
    main()
