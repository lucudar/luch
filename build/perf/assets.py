#!/usr/bin/env python3
"""Append binary provenance and deterministic Windows package sizes."""
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import zipfile

output = pathlib.Path(sys.argv[1])
work = pathlib.Path(os.environ["PERF_WORK"])
data = json.loads(output.read_text())
a = data["assets"]
machine = data["machine"]
machine["os_release"] = pathlib.Path("/etc/os-release").read_text().strip()
for key, command in [
    ("npm", ["npm", "--version"]),
    ("gtk4", ["pkg-config", "--modversion", "gtk4"]),
    ("webkitgtk6", ["pkg-config", "--modversion", "webkitgtk-6.0"]),
]:
    r = subprocess.run(command, capture_output=True, text=True)
    machine[key] = r.stdout.strip() if r.returncode == 0 else "not available"
source = pathlib.Path(os.environ["PERF_SOURCE"])
machine["frontend_package_versions"] = {
    name: json.loads((source / "frontend/node_modules" / name / "package.json").read_text())["version"]
    for name in ["playwright", "svelte", "vite", "@wailsio/runtime"]
}
machine["wails_go"] = subprocess.check_output(
    ["go", "list", "-m", "-f", "{{.Version}}", "github.com/wailsapp/wails/v3"],
    cwd=source, text=True,
).strip()
for key, path in [
    ("linux_server_binary", work / "bin/luch"),
    ("linux_native_binary", work / "bin/luch-native"),
    ("windows_exe_built", work / "bin/Luch.exe"),
]:
    if path.exists():
        a[key + "_bytes"] = path.stat().st_size
        a[key + "_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
template = os.environ.get("WINDOWS_ZIP")
dest = work / "Luch-rebuilt-windows-x64-portable.zip"
with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as out:
    if template:
        with zipfile.ZipFile(template) as original:
            a["windows_release_exe_bytes"] = original.getinfo("Luch/Luch.exe").file_size
            for entry in sorted(original.namelist()):
                content = (work / "bin/Luch.exe").read_bytes() if entry == "Luch/Luch.exe" else original.read(entry)
                info = zipfile.ZipInfo(entry, date_time=(2026, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                out.writestr(info, content, compresslevel=9)
        a["windows_rebuilt_zip_method"] = "original portable zip contents; replace Luch/Luch.exe with source build; deflate level 9; fixed timestamps"
    else:
        out.write(work / "bin/Luch.exe", "Luch/Luch.exe")
        a["windows_rebuilt_zip_method"] = "exe only; WINDOWS_ZIP template not provided; not a portable distribution"
a["windows_rebuilt_zip_bytes"] = dest.stat().st_size
data["conditions"]["diagnostics"] = "Go pprof and CDP trace collected in a separate instrumented run, never the primary resource run"
data["conditions"]["worker_allocation"] = "medium worker: 4 allocated vCPU, 8 GB RAM; guest exposes more CPU IDs; cgroup limits not exposed"
data["limitations"] = [
    "No native Linux window: native build fails on unavailable GTK APIs; see linux-native-build.log. Linux binary size is server-mode binary.",
    "No Windows/WebView2 performance measurements, Windows TUN/WFP checks, or real-network throughput measurements.",
    "Fresh process/context, not OS-cache-cold startup; browser process was already running.",
    "UI-ready time is a post-render double-animation-frame presentation opportunity, not a physical display first-pixel timestamp.",
    "Connect timing includes bridge round trips and an immediate on-status verification; explicit local server A, not automatic server selection.",
    "Empty initial store: existing subscriptions, large stores and Windows DPAPI decryption are not benchmarked.",
    "Geo databases absent; local-only failed geo attempts/retries are included in connected phases.",
    "CPU quantization uses Linux clock ticks; Chromium RSS is an entire browser subtree with shared pages double-counted.",
    "pprof describes the app only, not internals of the official separately shipped Xray executable.",
]
output.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
