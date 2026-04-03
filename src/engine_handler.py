import subprocess
import os
import sys
from pathlib import Path
from config import HAYABUSA_PATH, SIGMA_REPO_DIR, OUTPUT_DIR

def execute_hayabusa(input_evtx, profile="verbose", timeout_seconds=300):
    """
    Executes the Hayabusa forensic engine using long-flags and absolute paths.
    Ensures compatibility with version 3.x and handles silent engine failures.
    """
    # 1. Forensic Integrity: Define and resolve absolute paths
    output_file = (OUTPUT_DIR / "results.jsonl").resolve()
    abs_input = os.path.abspath(input_evtx)
    abs_rules = os.path.abspath(SIGMA_REPO_DIR)
    abs_output = os.path.abspath(output_file)

    # 2. Command Construction: Using strict long-flags for v3 compatibility
    command = [
        str(HAYABUSA_PATH),
        "json-timeline",
        "--no-wizard",            # Disable interactive CLI mode
        "--file", abs_input,      # Input .evtx target
        "--rules", abs_rules,     # Rules + Config directory
        "--output", abs_output,   # Destination for analysis results
        "--profile", profile,     # Verbosity level (verbose/standard/minimal)
        "--clobber",              # Overwrite existing result files
        "--quiet"                 # Suppress non-essential engine output
    ]
    
    try:
        print(f"[*] Analysis Started: Scanning {os.path.basename(abs_input)}...")
        
        # 3. Execution with Timeout and Error Capture
        # We capture stdout/stderr to help debug silent failures in the UI
        result = subprocess.run(
            command, 
            capture_output=True, 
            text=True, 
            check=True, 
            timeout=timeout_seconds
        )
        
        # 4. Post-Execution Validation
        # Success check: file must exist and have content (> 0 bytes)
        if output_file.exists() and output_file.stat().st_size > 0:
            print(f"[+] Analysis Complete. Results generated ({output_file.stat().st_size} bytes).")
            return output_file
        else:
            print("[!] Critical: Engine finished but produced an empty results file.")
            # Optional: Log the engine's stdout for internal forensics
            if result.stdout:
                print(f"Engine Log: {result.stdout[:500]}")
            return None

    except subprocess.TimeoutExpired:
        print(f"[!] Security Alert: Scan timed out after {timeout_seconds}s. File might be too large.")
        return None

    except subprocess.CalledProcessError as e:
        # Detailed debugging output for the Terminal
        print("\n--- [ENGINE DEBUG START] ---")
        print(f"Return Code: {e.returncode}")
        print(f"Command: {' '.join(command)}")
        print(f"Error Output: {e.stderr.strip()}")
        print("--- [ENGINE DEBUG END] ---\n")
        return None

    except Exception as e:
        print(f"[!] Unexpected Handler Error: {str(e)}")
        return None

if __name__ == "__main__":
    # Local unit test: Ensure a sample exists in your logs folder
    sample = "logs/sysmon_rdrleakdiag_lsass_dump.evtx"
    if os.path.exists(sample):
        execute_hayabusa(sample)
    else:
        print(f"[?] Test skipped: {sample} not found.")