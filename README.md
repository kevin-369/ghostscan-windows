# 👻 GhostScan — Hidden Process & Threat Detector for Windows

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python)
![Platform](https://img.shields.io/badge/Platform-Windows-0078d7?style=flat-square&logo=windows)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

GhostScan is a lightweight Windows forensics tool that surfaces hidden, suspicious, and performance-draining processes that Task Manager won't show you clearly. It scans five attack surfaces in one pass and flags anything that looks wrong.

---

## What It Detects

**Processes**
- Processes with no executable path (possible injected or kernel-level threads)
- Legitimate system process names (`svchost.exe`, `lsass.exe`, etc.) running from the wrong folder — a classic masquerading technique
- Zombie/stopped processes holding large amounts of RAM
- High-CPU processes with no identifiable path

**Startup Entries**
- Every `Run` / `RunOnce` registry key across HKCU and HKLM
- Ghost entries pointing to files that no longer exist on disk
- Entries launching from non-standard directories
- Task Scheduler tasks outside Microsoft's own namespace

**Network Connections**
- All established outbound connections with the owning process
- Processes communicating on unusual ports
- Outbound connections from processes living outside trusted system paths

**Windows Services**
- All running services cross-referenced with their actual binary path via WMI
- Services whose executable is missing from disk
- Services running from non-standard locations

**DLL Injection Hints**
- Non-system DLLs loaded into running processes — a common persistence and injection technique

---

## Screenshots

> Run the tool and results populate in real time with colour-coded severity rows.

---

## Requirements

- Windows 10 / 11
- Python 3.8 or higher
- The following Python packages (most are likely already installed):

```
psutil
pywin32
wmi
```

---

## Installation

**1. Clone the repo**

```powershell
git clone https://github.com/kevin-369/ghostscan-windows.git
cd ghostscan-windows
```

**2. Install dependencies**

```powershell
pip install psutil pywin32 wmi
```

**3. Run the scanner**

```powershell
python ghost_scanner.py
```

> For full visibility into protected system processes, right-click PowerShell and choose **Run as Administrator** before running the script.

---

## How to Use

1. Launch the app (as Administrator for best results — a banner will warn you if not)
2. Click **▶ RUN FULL SCAN** — all five modules run automatically in sequence
3. Results populate in real time with colour-coded severity:
   - 🔴 **DANGER** — high confidence threat or anomaly
   - 🟡 **WARN** — suspicious, worth investigating
   - 🟢 **CLEAN** — checked and looks normal
4. Click any row to see full detail in the panel below
5. Use the **category filter** on the left to focus on Processes, Startup, Network, Services, or DLL findings
6. Click **⬇ EXPORT REPORT** to save a plain-text report to your home folder

---

## What It Won't Catch

GhostScan operates at the Windows API level. This means it will catch the vast majority of malware, stalkerware, bloatware, and persistence tools. However, kernel-level rootkits that patch Windows internals require a boottime scanner (Windows Defender Offline or a dedicated rootkit scanner). Running GhostScan alongside Defender Offline covers both bases.

---

## Contributing

Pull requests welcome. Areas that would benefit from contributions:

- VirusTotal API integration for hash lookups
- Scheduled / background scan mode
- Export to JSON or CSV
- Dark/light theme toggle

---

## License

MIT — free to use, modify, and distribute.

---

*Built by [Episteme Digital](https://github.com/kevin-369)*
