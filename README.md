# NetRecon — Python TCP Port & Banner Scanner (Browser UI + CLI)

A zero-dependency Python TCP port scanner and service banner grabber with an interactive **Browser UI** (`app.py`), standalone **CLI** (`scanner.py`), and a built-in **Controlled Local Lab** (`lab_server.py`) for safe testing on `127.0.0.1`.

> **Ethical & Legal Notice:** Only scan `127.0.0.1`, your own lab VMs, or targets you have explicit written permission to test.

## Features

- **Browser Dashboard (`app.py`)**: Configure targets, port ranges, timeouts, thread counts, and banner grabbing from a dark SOC-style web UI.
- **1-Click Local Mock Lab**: Spin up harmless mock TCP services on `127.0.0.1` (`2121` FTP, `2222` SSH, `8080` HTTP) right from the browser or CLI to test passive and HTTP banner grabbing safely.
- **Real Python `socket` Engine (`scanner.py`)**: Multi-threaded TCP Connect (`-sT`) scanner using `ThreadPoolExecutor`, OS service lookup (`getservbyport`), passive banner reads, and HTTP `HEAD` probes.
- **Live Nmap Command Generator**: Builds the equivalent `nmap` command for every scan configuration.
- **Export Results**: Download discovered open ports and banners as JSON or CSV.
- **Static Demo Fallback**: If opened statically (e.g., via GitHub Pages), the UI automatically falls back to an interactive browser demo mode while explaining how to run the local Python socket backend.

## Quick Start (Browser UI)

Requires Python 3.8+ (no `pip install` needed):

```bash
python app.py --start-lab --open
```

Then visit `http://127.0.0.1:5000` and click **Scan Lab Ports**.

## CLI Usage

Start the mock lab in Terminal 1:
```bash
python lab_server.py
```

Run the CLI scanner in Terminal 2:
```bash
python scanner.py 127.0.0.1 -p 2120-2125,2220-2225,8078-8082
```

Other CLI examples:
```bash
# Scan default well-known ports (1-1024) on localhost
python scanner.py

# Fast scan without banner grabbing
python scanner.py 127.0.0.1 -p 1-1024 --no-banner -t 0.2 -w 200
```

## Nmap Equivalents (Lab Comparison)

```bash
# TCP Connect scan + service/version detection (closest to scanner.py)
nmap -sT -sV -p 2121,2222,8080 127.0.0.1

# Fast SYN (half-open) scan (requires Admin/root)
nmap -sS -sV -p 1-1024 127.0.0.1
```

## Project Structure

```text
port-scanner/
├── app.py              # Local HTTP server + JSON API + LabManager (zero dependencies)
├── scanner.py          # Reusable TCP Connect & banner grabbing engine + CLI
├── lab_server.py       # Controlled localhost mock services (FTP, SSH, HTTP)
├── index.html          # Browser dashboard UI
└── static/
    ├── styles.css      # Dark lab UI styling
    └── app.js          # Frontend scanner client, Nmap builder, export, & demo fallback
```
