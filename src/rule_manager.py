import subprocess
import os
from config import HAYABUSA_PATH, SIGMA_REPO_DIR

def sync_sigma_rules():
    """
    Leverages Hayabusa's internal update mechanism to fetch 
    compatible Sigma rules and required configuration files.
    """
    if not HAYABUSA_PATH.exists():
        print(f"[!] Error: Hayabusa binary not found at {HAYABUSA_PATH}")
        return False

    try:
        print("[*] Initiating Engine-Native Rule Update...")
        
        # We execute 'update-rules' which creates the 'rules' and 'config' 
        # subdirectories automatically within the current working directory.
        # Note: Hayabusa creates these in the folder where it's executed 
        # or as specified in its internal logic.
        
        command = [
            str(HAYABUSA_PATH),
            "update-rules"
        ]
        
        # Execute the update from the BASE_DIR to ensure 'rules/' is populated correctly
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=True,
            cwd=str(SIGMA_REPO_DIR.parent) # Run from project root
        )
        
        print("[+] Intelligence Sync Successful.")
        print(f"Engine Output: {result.stdout.strip()}")
        return True

    except subprocess.CalledProcessError as e:
        print(f"[!] Rule Sync Failed (Code {e.returncode}): {e.stderr}")
        return False
    except Exception as e:
        print(f"[!] Unexpected Error during sync: {e}")
        return False

if __name__ == "__main__":
    sync_sigma_rules()