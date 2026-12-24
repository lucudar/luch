#!/usr/bin/env python3
"""Summarize retained diagnostic evidence without attributing profiler cost to the app."""
import collections
import json
import pathlib
import statistics
import sys

root = pathlib.Path(sys.argv[1])
profile = json.loads((root / "profile.json").read_text())
stages = collections.defaultdict(list)
for path in sorted(root.glob("app-*.log")):
    for line in path.read_text().splitlines():
        if "PERF_STAGE " in line:
            row = json.loads(line.split("PERF_STAGE ", 1)[1])
            stages[row["stage"]].append(row["ms"])
result = {
    "conditions": "Separate instrumented production server build; fresh empty data; same local lab. CPU and allocation profiles include profiler overhead. Allocation sampling rate 65536 bytes. Both allocation snapshots flushed with two GC cycles.",
    "startup_stages": {
        k: {"samples_ms": v, "median_ms": statistics.median(v)}
        for k, v in stages.items()
    },
    "core_version_rpc_ms": [
        next(r["duration_ms"] for r in s["rpc"] if r["method"].endswith(".CoreVersion"))
        for s in profile["startup"]
    ],
    "phases": {},
}
for phase, key in [
    ("disconnected-idle", "disconnected_idle"),
    ("connected-idle", "connected_idle"),
    ("load", "connected_load"),
]:
    events = json.loads((root / f"{phase}.trace.json").read_text())["traceEvents"]
    source = profile[key]
    summary = {
        "seconds": source["seconds"],
        "engine_calls": source.get("engine_calls", {}),
        "runtime_http_requests": len(source["requests"]),
        "ui_events": dict(collections.Counter(r["name"] for r in source["events"])),
        "ui_observations": source["ui_observations"],
        "trace": {},
    }
    for name in ["TimerFire", "FunctionCall", "Layout", "Paint", "RasterTask", "RunTask"]:
        matches = [e for e in events if e.get("ph") == "X" and e["name"] == name]
        summary["trace"][name] = {
            "count": len(matches),
            "total_ms": sum(e.get("dur", 0) for e in matches) / 1000,
            "max_ms": max([e.get("dur", 0) for e in matches] or [0]) / 1000,
        }
    # RunTask intervals above include multiple threads/processes: do not sum with nested events.
    summary["trace_scope"] = "All trace processes/threads, per event name; nested durations must not be added together."
    result["phases"][phase] = summary
(root / "summary.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
