"""Repair Excel table metadata in the generated report workbook.

Excel tables keep their column names and IDs in ``xl/tables/table*.xml`` in
addition to the visible header row.  The report was edited so those two
representations drifted apart, which makes Excel show "Repaired Records" on
open.  This utility rebuilds only the table metadata from each sheet's actual
header row and verifies that cell values survive the rewrite.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

from openpyxl import load_workbook
from openpyxl.utils.cell import get_column_letter, range_boundaries


DEFAULT_REPORT = Path("code/dataset/dataset/real/reports/report.xlsx")
CODE_RELATIVE_REPORT = Path("dataset/dataset/real/reports/report.xlsx")


def _header_names(sheet, min_row: int, min_col: int, width: int) -> list[str]:
    names: list[str] = []
    used: set[str] = set()
    for offset in range(width):
        value = sheet.cell(min_row, min_col + offset).value
        base = str(value).strip() if value is not None else ""
        if not base:
            base = f"Column{offset + 1}"
        name = base
        suffix = 2
        while name.casefold() in used:
            name = f"{base}_{suffix}"
            suffix += 1
        used.add(name.casefold())
        names.append(name)
    return names


def _snapshot_cells(workbook) -> dict[tuple[str, str], object]:
    return {
        (sheet.title, cell.coordinate): cell.value
        for sheet in workbook.worksheets
        for row in sheet.iter_rows()
        for cell in row
        if cell.value is not None
    }


def normalize_tables(workbook) -> int:
    repaired = 0
    for sheet in workbook.worksheets:
        for table in sheet.tables.values():
            min_col, min_row, max_col, max_row = range_boundaries(table.ref)
            width = max_col - min_col + 1
            if len(table.tableColumns) != width:
                raise ValueError(
                    f"{sheet.title}/{table.name}: table has {len(table.tableColumns)} "
                    f"columns but ref {table.ref} spans {width}"
                )
            names = _header_names(sheet, min_row, min_col, width)
            changed = [column.id != index or column.name != name
                       for index, (column, name) in enumerate(zip(table.tableColumns, names), 1)]
            for index, (column, name) in enumerate(zip(table.tableColumns, names), 1):
                column.id = index
                column.name = name
            if table.autoFilter is not None:
                table.autoFilter.ref = table.ref
            if any(changed):
                repaired += 1
    return repaired


def validate(workbook, expected_cells: dict[tuple[str, str], object]) -> None:
    actual_cells = _snapshot_cells(workbook)
    if actual_cells != expected_cells:
        missing = sorted(set(expected_cells) - set(actual_cells))[:5]
        changed = sorted(key for key in expected_cells if actual_cells.get(key) != expected_cells[key])[:5]
        raise ValueError(f"cell data changed; missing={missing}, changed={changed}")
    for sheet in workbook.worksheets:
        for table in sheet.tables.values():
            min_col, min_row, max_col, _max_row = range_boundaries(table.ref)
            width = max_col - min_col + 1
            if [column.id for column in table.tableColumns] != list(range(1, width + 1)):
                raise ValueError(f"{sheet.title}/{table.name}: non-contiguous table column IDs")
            expected_names = _header_names(sheet, min_row, min_col, width)
            actual_names = [column.name for column in table.tableColumns]
            if actual_names != expected_names:
                raise ValueError(f"{sheet.title}/{table.name}: table headers do not match sheet headers")


def repair(source: Path, destination: Path) -> int:
    original = load_workbook(source, data_only=False)
    expected_cells = _snapshot_cells(original)
    repaired = normalize_tables(original)

    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", suffix=".xlsx", prefix=".report-repair-", dir=destination.parent, delete=False
        ) as stream:
            temporary = Path(stream.name)
        original.save(temporary)
        checked = load_workbook(temporary, data_only=False)
        validate(checked, expected_cells)
        os.replace(temporary, destination)
        temporary = None
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()
    return repaired


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__)
    default_input = DEFAULT_REPORT if DEFAULT_REPORT.exists() else CODE_RELATIVE_REPORT
    parser.add_argument("input", nargs="?", type=Path, default=default_input)
    parser.add_argument("--output", type=Path, help="write a repaired copy instead of replacing input")
    parser.add_argument("--in-place", action="store_true", help="replace input after validation")
    args = parser.parse_args()
    if args.output and args.in_place:
        parser.error("use either --output or --in-place")
    destination = args.input if args.in_place or not args.output else args.output
    repaired = repair(args.input, destination)
    print(f"REPAIRED_TABLES={repaired}")
    print(f"OUTPUT={destination.resolve()}")
    print("VALIDATION=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
