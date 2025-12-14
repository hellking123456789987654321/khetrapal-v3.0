#!/usr/bin/env python3
"""
Simple server starter for testing
"""
import os
import subprocess
import sys

# Change to backend directory
backend_dir = r"c:\Users\abira\khetrapal-v3\backend"
os.chdir(backend_dir)

# Start the server
try:
    subprocess.run([sys.executable, "app.py"], cwd=backend_dir, check=False)
except KeyboardInterrupt:
    print("Server stopped")
except Exception as e:
    print(f"Error: {e}")
