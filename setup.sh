#!/usr/bin/env bash
# Setup script for the multi-agent firmware analyzer.
# Tested on Debian/Ubuntu. Run from the project root:
#   chmod +x setup.sh && ./setup.sh

set -e

echo "== 1/5: System packages (binwalk + extraction helpers) =="
sudo apt-get update
sudo apt-get install -y binwalk squashfs-tools cpio p7zip-full

echo "== 2/5: Python virtual environment =="
python3 -m venv venv
source venv/bin/activate

echo "== 3/5: Python dependencies =="
pip install --upgrade pip
pip install -r requirements.txt

echo "== 4/5: Sanity check binwalk =="
binwalk --help > /dev/null && echo "binwalk OK"

echo "== 5/5: Sanity check MCP agents import cleanly =="
python - <<'PY'
import importlib
for mod in ("extraction_agent", "filesystem_agent", "cve_agent"):
    importlib.import_module(mod)
    print(f"{mod} imports OK")
PY

echo ""
echo "Setup complete."
echo "Activate the venv in new shells with:  source venv/bin/activate"
echo "Then run:  python orchestrator.py /path/to/firmware.bin"
