import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import pdata_ranges as pr  # noqa: E402
from merge_split_functions import read_ranges  # noqa: E402

SHA = "c" * 64


def record(begin, end, chained_to=None):
    unwind = {"chained": {"begin_rva": chained_to, "end_rva": 0, "unwind_rva": 0}} \
        if chained_to is not None else {}
    return {"begin_rva": begin, "end_rva": end, "unwind": unwind}


def test_function_starts_become_ranges():
    ranges, counts = pr.function_ranges([record(0x2000, 0x2040), record(0x1000, 0x1010)])
    assert ranges == [(0x1000, 0x10), (0x2000, 0x40)] and counts["function"] == 2


def test_adjacent_chained_records_join_their_function():
    # 0x1000 continues at 0x1020 (chained to it) and again at 0x1030 (chained to
    # the continuation): one function 0x1000..0x1040.
    rows = [record(0x1000, 0x1020), record(0x1020, 0x1030, 0x1000),
            record(0x1030, 0x1040, 0x1020), record(0x2000, 0x2010)]
    ranges, counts = pr.function_ranges(rows)
    assert ranges == [(0x1000, 0x40), (0x2000, 0x10)]
    assert counts["chained-joined"] == 2


def test_cold_code_elsewhere_is_left_out():
    rows = [record(0x1000, 0x1020), record(0x8000, 0x8010, 0x1000)]
    ranges, counts = pr.function_ranges(rows)
    assert ranges == [(0x1000, 0x20)] and counts["chained-apart"] == 1


def test_a_join_never_runs_into_the_next_function():
    rows = [record(0x1000, 0x1020), record(0x1020, 0x1030, 0x1000), record(0x1028, 0x1040)]
    ranges, counts = pr.function_ranges(rows)
    assert ranges == [(0x1000, 0x20), (0x1028, 0x18)]
    assert counts["chained-overlaps-next"] == 1


def test_chains_without_a_function_start_are_orphans():
    rows = [record(0x1000, 0x1010, 0x5000), record(0x2000, 0x2010, 0x2000)]
    ranges, counts = pr.function_ranges(rows)
    assert ranges == [] and counts["chained-orphan"] == 2


def test_the_table_reads_back_through_the_merge_reader(tmp_path):
    path = tmp_path / "t.csv"
    pr.write_table(path, SHA, [(0x1000, 0x40), (0x2000, 0x10)], "pdata (x.exe)")
    assert read_ranges(str(path)) == (SHA, [(0x1000, 0x40), (0x2000, 0x10)])
    assert b"\r\n" not in path.read_bytes()
