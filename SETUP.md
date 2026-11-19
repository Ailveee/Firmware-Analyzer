# Full setup — multi-agent firmware analyzer

> This file covers the original stdio demo (`orchestrator.py` at the repo root).
> The containerized service lives in `scalable/`; its quick start is in `README.md`.

## Project structure

```
firmware-analyzer/
├── extraction_agent.py    # MCP server — binwalk extraction
├── filesystem_agent.py    # MCP server — creds/keys/debug-service scan
├── cve_agent.py           # MCP server — version detection + NVD matching
├── orchestrator.py        # MCP client — runs the pipeline, builds the chain
├── requirements.txt
├── setup.sh               # automated setup (Debian/Ubuntu)
├── README.md
├── SETUP.md                # this file
├── venv/                   # created by setup.sh, not committed
└── report.json             # generated after each orchestrator run
```

## 1. System requirements

- Linux (Debian/Ubuntu assumed below; adapt package manager if different)
- Python 3.9+
- Outbound internet access (for the NVD API call in `cve_agent.py`)
- ~500MB free disk space (extracted firmware filesystems add up fast)

## 2. Automated setup

```bash
cd firmware-analyzer
chmod +x setup.sh
./setup.sh
```

This installs binwalk + extraction helpers, creates a venv, installs Python
deps, and sanity-checks that everything imports. If it fails partway,
follow the manual steps below for whichever stage broke.

## 3. Manual setup (if the script fails or you're not on Debian/Ubuntu)

**System packages:**
```bash
# Debian/Ubuntu
sudo apt-get install -y binwalk squashfs-tools cpio p7zip-full

# Fedora
sudo dnf install -y binwalk squashfs-tools cpio p7zip

# macOS (Homebrew)
brew install binwalk squashfs cpio p7zip
```

binwalk's extraction depends on several format-specific tools
(sasquatch for SquashFS, jefferson for JFFS2, etc.). If extraction on
your specific firmware fails with "no extraction performed", binwalk's
own error output will usually name the missing tool — install it and
re-run.

**Python environment:**
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## 4. Get a firmware sample

Use **DVRF (Damn Vulnerable Router Firmware)** — public, intentionally
vulnerable, no legal ambiguity:
```
https://github.com/b1ack0wl/DVRF   (the original praetorian-inc/DVRF is archived)
```
Download one of the pre-built `.bin` images from the repo (check its
`Firmware/` folder or releases). Save it somewhere convenient, e.g.
`~/firmware-samples/dvrf.bin`.

## 5. Verify each agent runs standalone

Each agent is a normal Python script that starts an MCP server over
stdio — it will sit waiting for a client, which is expected. Ctrl+C
once you see no import errors.

```bash
source venv/bin/activate
python extraction_agent.py    # Ctrl+C after it starts cleanly
python filesystem_agent.py    # Ctrl+C after it starts cleanly
python cve_agent.py           # Ctrl+C after it starts cleanly
```

If any of these throw an `ImportError` for `mcp`, re-run
`pip install -r requirements.txt` inside the activated venv.

## 6. Run the full pipeline

```bash
source venv/bin/activate
python orchestrator.py ~/firmware-samples/dvrf.bin
```

The orchestrator launches each agent as a subprocess over stdio, calls
its tool(s), and prints staged progress. On success it writes
`report.json` in the current directory with the full structured
findings.

## 7. NVD rate limiting (optional fix)

`cve_agent.py` calls the public NVD API without a key, which is capped
at a low request rate. The agent already sleeps 1 second between
calls to stay under it. If you still get 403/429 responses:

1. Get a free API key: https://nvd.nist.gov/developers/request-an-api-key
2. In `cve_agent.py`, add the header to the `requests.get` call:
   ```python
   headers = {"apiKey": "YOUR_KEY_HERE"}
   resp = requests.get(NVD_API, params=params, headers=headers, timeout=15)
   ```
   A keyed request raises your rate limit substantially.

## 8. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `extraction_dir` is `None` after extraction | binwalk extracted but into a different folder name than expected | Check the actual `.extracted/` directory manually, pass the correct path to `filesystem_agent.py` / `cve_agent.py` directly for testing |
| `scan_filesystem` finds nothing | wrong `root` path — pointed at the `.extracted` wrapper dir, not the inner `squashfs-root`/`cpio-root` | `ls` the extracted dir and find the actual filesystem root |
| `match_cve` returns empty `candidate_cves` | NVD keyword search is picky about phrasing, or no CVEs matched that exact string | Try a looser keyword, or treat empty results as "nothing indexed under that name" rather than "nothing exists" |
| `ModuleNotFoundError: mcp` | venv not activated, or deps not installed | `source venv/bin/activate && pip install -r requirements.txt` |
| binwalk extraction silently does nothing | missing format-specific extractor (sasquatch, jefferson, ubi_reader) | Install the tool binwalk names in its own warning output |

## 9. Cleaning up between runs

Extracted filesystems accumulate in `<firmware>.extracted/` next to each
image. Delete these between test runs if disk space matters:
```bash
rm -rf ~/firmware-samples/*.extracted
```
