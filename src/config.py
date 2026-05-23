import os
from pathlib import Path
from dotenv import load_dotenv

# Base directory of the project
BASE_DIR = Path(__file__).resolve().parent.parent

# Load environment variables from .env file
load_dotenv(dotenv_path=BASE_DIR / ".env")

# API Configuration
NVD_API_KEY = os.getenv("NVD_API_KEY", "")
DATABASE_PATH = BASE_DIR / os.getenv("DATABASE_PATH", "data/cve.db")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
FETCH_INTERVAL_HOURS = int(os.getenv("FETCH_INTERVAL_HOURS", 4))

# Default Watchlist Technologies to track
DEFAULT_WATCHLIST = ["linux", "kernel", "github", "npm"]

# Ensure directories exist
DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
