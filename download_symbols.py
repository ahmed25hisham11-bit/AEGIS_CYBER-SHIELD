import os
import sys
import urllib.request
import zipfile
from pathlib import Path
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("download_symbols")

VOLATILITY_SYMBOLS_URL = "https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip"
MAC_SYMBOLS_URL = "https://downloads.volatilityfoundation.org/volatility3/symbols/mac.zip"
LINUX_SYMBOLS_URL = "https://downloads.volatilityfoundation.org/volatility3/symbols/linux.zip"

def download_and_extract(url, extract_to):
    logger.info(f"Downloading symbols from {url}...")
    zip_path = extract_to / "temp_symbols.zip"
    try:
        urllib.request.urlretrieve(url, zip_path)
        logger.info(f"Download complete. Extracting to {extract_to}...")
        with zipfile.ZipFile(zip_path, 'r') as zip_ref:
            zip_ref.extractall(extract_to)
        logger.info("Extraction complete.")
    except Exception as e:
        logger.error(f"Failed to download or extract {url}: {e}")
    finally:
        if zip_path.exists():
            zip_path.unlink()

def main():
    logger.info("AEGIS Volatility 3 Offline Symbols Downloader")
    # Determine the path for volatility 3 symbols. Usually inside site-packages/volatility3/symbols or local folder.
    # We will try to find where volatility3 is installed.
    try:
        import volatility3
        vol_path = Path(volatility3.__file__).parent
        symbols_path = vol_path / "symbols"
    except ImportError:
        logger.error("volatility3 module not found. Please ensure it is installed.")
        sys.exit(1)

    symbols_path.mkdir(parents=True, exist_ok=True)
    logger.info(f"Target Symbols Path: {symbols_path}")

    # For Windows XDR, we primarily need Windows symbols
    windows_path = symbols_path / "windows"
    windows_path.mkdir(parents=True, exist_ok=True)
    
    download_and_extract(VOLATILITY_SYMBOLS_URL, symbols_path)

    logger.info("Offline symbols cache successfully populated!")

if __name__ == "__main__":
    main()
