#!/usr/bin/env python3
"""Generate bounded CPU pressure in a disposable test guest."""

import argparse
import multiprocessing
import os
from pathlib import Path
import signal
import time


WINDOW_NS = 100_000_000


def load(cpu, start, duration, duty):
    os.sched_setaffinity(0, {cpu})
    while time.monotonic_ns() < start:
        time.sleep(0.01)
    end = start + duration * 1_000_000_000
    while time.monotonic_ns() < end:
        now = time.monotonic_ns()
        stop_work = min(end, now + WINDOW_NS * duty // 100)
        while time.monotonic_ns() < stop_work:
            pass
        interval_end = min(end, now + WINDOW_NS)
        time.sleep(max(interval_end - time.monotonic_ns(), 0) / 1_000_000_000)


def terminate(_signal, _frame):
    raise SystemExit(128 + signal.SIGTERM)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=("skew", "short", "sustained"))
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    allowed = sorted(os.sched_getaffinity(0))
    if args.profile == "skew":
        cpus, delay, duration, duty = allowed[:1], 0, 120, 100
    elif args.profile == "short":
        cpus, delay, duration, duty = allowed, 3, 3, 90
    else:
        cpus, delay, duration, duty = allowed, 3, 20, 90

    start = time.monotonic_ns() + delay * 1_000_000_000
    workers = []
    signal.signal(signal.SIGTERM, terminate)
    try:
        for cpu in cpus:
            worker = multiprocessing.Process(target=load, args=(cpu, start, duration, duty))
            worker.start()
            workers.append(worker)
        args.output.write_text(
            f"start_ns={start} duration_s={duration} duty_pct={duty} cpus={cpus}\n",
            encoding="ascii",
        )
        for worker in workers:
            worker.join()
        return int(any(worker.exitcode != 0 for worker in workers))
    finally:
        for worker in workers:
            if worker.is_alive():
                worker.kill()
        for worker in workers:
            worker.join()


if __name__ == "__main__":
    raise SystemExit(main())
