import os
import platform
from pathlib import Path

# Base Directory: The root of the project (SentinelThread/)
BASE_DIR = Path(__file__).resolve().parents[1]

# Engine Configuration
BIN_DIR = BASE_DIR / "bin"
CURRENT_OS = platform.system()
HAYABUSA_PATH = BIN_DIR / ("hayabusa.exe" if CURRENT_OS == "Windows" else "hayabusa")

# Intelligence Configuration
# We name it 'rules' because Hayabusa 3.x expects config/ inside the rules path
SIGMA_REPO_DIR = BASE_DIR / "rules"

# Data Channels
LOGS_DIR = BASE_DIR / "logs"
OUTPUT_DIR = BASE_DIR / "output"

def init_folders():
    """
    Creates the required directory structure.
    Ensures the 'rules' folder is ready for the engine's own update command.
    """
    folders = [BIN_DIR, SIGMA_REPO_DIR, LOGS_DIR, OUTPUT_DIR]
    for folder in folders:
        folder.mkdir(parents=True, exist_ok=True)
    
    # Forensic Integrity: Ensure the engine is executable on Unix-like systems
    if CURRENT_OS != "Windows" and HAYABUSA_PATH.exists():
        if not os.access(HAYABUSA_PATH, os.X_OK):
            HAYABUSA_PATH.chmod(HAYABUSA_PATH.stat().st_mode | 0o111)

if __name__ == "__main__":
    init_folders()
    print(f"[+] Project Structure Initialized at: {BASE_DIR}")