#!/usr/bin/env python3
"""Summarize HTTPS phase traces without opening network connections."""

import argparse
from collections import Counter
import csv
import json
from pathlib import Path


CLOCK_FIELDS = ("due_ns", "start_ns", "connected_ns", "tls_ns", "first_byte_ns", "end_ns")
PHASES = ("generator_ms", "tcp_ms", "tls_ms", "first_byte_ms", "body_ms")


def milliseconds(nanoseconds):
    return round(nanoseconds / 1_000_000, 3)


def percentile_request(requests, key, percentile):
    if not requests:
        return None
    ordered = sorted(requests, key=lambda row: (row[key], row["due_ns"]))
    rank = (len(ordered) * percentile + 99) // 100
    sample = ordered[rank - 1]
    return {
        "rank": rank,
        "due_ns": sample["due_ns"],
        "start_ns": sample["start_ns"],
        "end_ns": sample["end_ns"],
        "latency_ms": milliseconds(sample[key]),
        **{name: milliseconds(value) for name, value in zip(PHASES, sample["phases_ns"])},
    }


def report(path):
    errors = Counter()
    complete = []
    first_due = None
    last_end = None
    with path.open(encoding="utf-8", newline="") as source:
        rows = csv.DictReader(source, dialect="excel-tab")
        if rows.fieldnames != [*CLOCK_FIELDS, "body_bytes", "error"]:
            raise ValueError(f"{path}: invalid trace header")
        for row in rows:
            due, start, connected, tls, first, end = (int(row[name]) for name in CLOCK_FIELDS)
            first_due = due if first_due is None else min(first_due, due)
            last_end = end if last_end is None else max(last_end, end)
            size = int(row["body_bytes"])
            if row["error"]:
                errors[row["error"]] += 1
            elif not due <= start <= connected <= tls <= first <= end or size <= 0:
                raise ValueError(f"{path}:{rows.line_num}: inconsistent successful trace")
            else:
                complete.append({
                    "due_ns": due, "start_ns": start, "end_ns": end,
                    "elapsed_ns": end - start, "from_schedule_ns": end - due,
                    "phases_ns": (start - due, connected - start, tls - connected, first - tls, end - first),
                    "body_bytes": size,
                })
    if first_due is None:
        raise ValueError(f"{path}: empty trace")
    payload_bytes = sum(row["body_bytes"] for row in complete)
    seconds = (last_end - first_due) / 1_000_000_000
    return {
        "trace": str(path),
        "attempted": len(complete) + sum(errors.values()),
        "complete": len(complete),
        "errors": dict(errors),
        "payload_bytes": payload_bytes,
        "duration_s": round(seconds, 3),
        "payload_mbit_s": round(payload_bytes * 8 / seconds / 1_000_000, 3) if seconds > 0 else None,
        "from_request_start": {
            f"p{percentile}": percentile_request(complete, "elapsed_ns", percentile)
            for percentile in (95, 99)
        },
        "from_schedule": {
            f"p{percentile}": percentile_request(complete, "from_schedule_ns", percentile)
            for percentile in (95, 99)
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("traces", type=Path, nargs="+")
    args = parser.parse_args()
    try:
        results = [report(path) for path in args.traces]
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
