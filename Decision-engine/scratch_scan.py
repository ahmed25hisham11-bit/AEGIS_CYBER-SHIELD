import gzip
import glob
import os

indicators = ['13.125.33.130', 'mimikatz', 'powershell', 'cmd.exe']
found = 0

base_dir = r"d:\Ahmed\universty_final level\graduation project\ahmed\AEGIS\AEGIS\AEGIS final"
paths = glob.glob(os.path.join(base_dir, 'botsv3_data_set', 'botsv3_data_set', 'var', 'lib', 'splunk', 'botsv3', 'db', '**', 'journal.gz'), recursive=True)
print(f"Found {len(paths)} journals.")

for p in paths:
    print(f"Scanning {p}...")
    try:
        with gzip.open(p, 'rb') as f:
            # Read first 5MB
            content = f.read(5 * 1024 * 1024)
            for ind in indicators:
                if ind.encode() in content:
                    print(f"  FOUND {ind}")
                    found += 1
    except Exception as e:
        print(f"  Error reading {p}: {e}")

print(f"Total findings: {found}")
