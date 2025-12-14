#!/usr/bin/env python3
"""
Khetrapal v3.2 Startup Script
Ensures proper working directory and initialization
"""
import os
import sys
import subprocess

def start_khetrapal():
    try:
        # Get the script directory (backend folder)
        backend_dir = os.path.dirname(os.path.abspath(__file__))
        
        # Change to backend directory
        os.chdir(backend_dir)
        print(f"Working directory: {os.getcwd()}")
        
        # Start the application
        print("Starting Khetrapal v3.2 Cyber Defense Protocol...")
        result = subprocess.run([sys.executable, "app.py"], 
                              cwd=backend_dir,
                              capture_output=False)
        
        return result.returncode
        
    except Exception as e:
        print(f"Error starting Khetrapal: {e}")
        return 1

if __name__ == "__main__":
    exit_code = start_khetrapal()
    sys.exit(exit_code)
