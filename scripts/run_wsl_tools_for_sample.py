#!/usr/bin/env python3
"""Run Skopeo, Dive, and umoci for one sample inside WSL.

The Windows-side runner invokes this file with ``wsl.exe``. All temporary
archives and umoci bundles stay in WSL /tmp; only JSON evidence is written to
the mounted Windows output directory.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def layout_reference(layout: Path) -> str:
    """Return the tag recorded by the OCI index, or its manifest digest."""
    index = load_json(layout / "index.json")
    manifests = index.get("manifests", [])
    for manifest in manifests:
        annotations = manifest.get("annotations") or {}
        reference = annotations.get("org.opencontainers.image.ref.name")
        if reference:
            return reference
    if manifests and manifests[0].get("digest"):
        return "@" + str(manifests[0]["digest"])
    raise ValueError(f"OCI index has no manifest reference: {layout / 'index.json'}")


def truncate(value: str, limit: int = 65536) -> str:
    return value if len(value) <= limit else value[:limit] + "\n[truncated]"


def run_process(command: list[str], timeout: int = 1800) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            encoding="utf-8", errors="replace", check=False, timeout=timeout,
        )
        returncode = completed.returncode
        stdout = truncate(completed.stdout)
        stderr = truncate(completed.stderr)
    except subprocess.TimeoutExpired as exc:
        returncode = -124
        stdout = truncate(exc.stdout or "") if isinstance(exc.stdout, str) else ""
        stderr = f"timeout after {timeout}s\n" + (truncate(exc.stderr or "") if isinstance(exc.stderr, str) else "")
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


def hash_regular(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    try:
        stream = path.open("rb")
    except PermissionError:
        # Rootless unpack preserves mode 000 for files such as shadow files.
        # This temporary extraction is only used for content comparison, so
        # add owner-read permission without changing the source image.
        current_mode = path.stat().st_mode
        os.chmod(path, current_mode | stat.S_IRUSR)
        stream = path.open("rb")
    with stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return "sha256:" + digest.hexdigest(), size


def collect_supported(rootfs: Path) -> dict[str, tuple[str, Path]]:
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
                metadata = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISLNK(metadata.st_mode):
                found[relative] = ("symlink", item)
            elif stat.S_ISREG(metadata.st_mode):
                found[relative] = ("regular", item)
            elif stat.S_ISDIR(metadata.st_mode):
                visit(item, relative)

    visit(rootfs)
    return found


def compare_umoci(rootfs: Path, analysis: dict[str, Any] | None) -> dict[str, Any]:
    if not analysis or not rootfs.is_dir():
        return {"status": "NOT_EVALUATED", "reason": "analyzer output or rootfs unavailable"}
    expected = {
        path: node for path, node in analysis.get("final_filesystem", {}).items()
        if node.get("entry_type") in {"regular", "symlink"}
    }
    expected_special = {
        path for path, node in analysis.get("final_filesystem", {}).items()
        if node.get("entry_type") not in {"regular", "symlink", "dir"}
    }
    actual = collect_supported(rootfs)
    missing: list[str] = []
    extra: list[str] = []
    type_mismatch: list[str] = []
    regular_mismatch: list[str] = []
    symlink_mismatch: list[str] = []
    unreadable: list[str] = []
    for path, node in expected.items():
        item = actual.get(path)
        if item is None:
            missing.append(path)
            continue
        actual_type, actual_path = item
        expected_type = node.get("entry_type")
        if actual_type != expected_type:
            type_mismatch.append(path)
            continue
        try:
            if expected_type == "regular":
                digest, size = hash_regular(actual_path)
                if digest != node.get("content_sha256") or size != node.get("size"):
                    regular_mismatch.append(path)
            elif os.readlink(actual_path) != node.get("link_target"):
                symlink_mismatch.append(path)
        except OSError:
            unreadable.append(path)
    for path in actual:
        # Rootless umoci may materialize image char/fifo entries as ordinary
        # readable entries. They are not extra when Analyzer saw the same
        # path with a special entry type.
        if path not in expected and path not in expected_special:
            extra.append(path)
    status = "PASS" if not any((missing, extra, type_mismatch, regular_mismatch, symlink_mismatch, unreadable)) else "FAIL"
    return {
        "status": status,
        "expected_supported_entries": len(expected),
        "actual_supported_entries": len(actual),
        "missing_count": len(missing),
        "extra_count": len(extra),
        "type_mismatch_count": len(type_mismatch),
        "regular_sha256_mismatch_count": len(regular_mismatch),
        "symlink_target_mismatch_count": len(symlink_mismatch),
        "unreadable_count": len(unreadable),
        "missing": missing[:20],
        "extra": extra[:20],
        "type_mismatch": type_mismatch[:20],
        "regular_sha256_mismatch": regular_mismatch[:20],
        "symlink_target_mismatch": symlink_mismatch[:20],
        "unreadable": unreadable[:20],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample-id", required=True)
    parser.add_argument("--layout", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--dive", required=True)
    parser.add_argument("--umoci", required=True)
    args = parser.parse_args()
    layout = Path(args.layout)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    dive = Path(args.dive)
    umoci = Path(args.umoci)
    analysis_path = output / "analysis.json"
    analysis = None
    try:
        if analysis_path.exists():
            analysis = load_json(analysis_path)
    except (OSError, json.JSONDecodeError):
        analysis = None

    with tempfile.TemporaryDirectory(prefix=f".oci-{args.sample_id}-") as temporary_name:
        temporary = Path(temporary_name)
        archive = temporary / "dive-image.tar"
        reference = layout_reference(layout)
        conversion = run_process([
            "skopeo", "copy", "--override-os", "linux", "--override-arch", "amd64",
            f"oci:{layout}:{reference}", f"docker-archive:{archive}:sample",
        ])
        dive_json = output / "dive.json"
        if conversion["returncode"] == 0:
            dive_run = run_process([
                str(dive), "--source", "docker-archive", str(archive),
                "--json", str(dive_json),
            ])
        else:
            dive_run = {
                "command": [str(dive), "--source", "docker-archive", str(archive), "--json", str(dive_json)],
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
        dive_layers = len(dive_document.get("layer", [])) if dive_document else None

        bundle = temporary / "umoci-bundle"
        umoci_run = run_process([
            str(umoci), "unpack", "--rootless", "--image", f"{layout}:{reference}", str(bundle),
        ])
        comparison = compare_umoci(bundle / "rootfs", analysis) if umoci_run["returncode"] == 0 else {
            "status": "NOT_EVALUATED", "reason": "umoci unpack failed",
        }
        umoci_status = "PASS" if umoci_run["returncode"] == 0 else "FAIL"
        if umoci_status == "PASS" and comparison.get("status") == "FAIL":
            umoci_status = "MISMATCH"

    write_json(output / "umoci-comparison.json", comparison)
    execution = {
        "sample_id": args.sample_id,
        "measurement_environment": "WSL2 Ubuntu; Skopeo/Dive/umoci only",
        "skopeo_status": "PASS" if conversion["returncode"] == 0 else "FAIL",
        "skopeo": conversion,
        "dive_status": dive_status,
        "dive": dive_run,
        "dive_layer_count": dive_layers,
        "umoci_status": umoci_status,
        "umoci": umoci_run,
        "umoci_comparison": comparison,
    }
    write_json(output / "wsl_execution.json", execution)
    print(json.dumps({
        "sample_id": args.sample_id,
        "skopeo_status": execution["skopeo_status"],
        "dive_status": dive_status,
        "umoci_status": umoci_status,
        "dive_layer_count": dive_layers,
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
