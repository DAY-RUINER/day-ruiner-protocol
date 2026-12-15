#!/usr/bin/env python3
"""Build a single-file executable (no Python needed on target machine)."""
import subprocess, sys
subprocess.check_call([sys.executable, "-m", "pip", "install", "--upgrade", "pyinstaller"])
subprocess.check_call([sys.executable, "-m", "PyInstaller", "--onefile", "--name",
    "DAY-RUINER-PROTOCOL", "--add-data", "catalog.json:.", "--add-data",
    "glossary.json:.", "day_ruiner_protocol.py"])
print("Built dist/DAY-RUINER-PROTOCOL")
