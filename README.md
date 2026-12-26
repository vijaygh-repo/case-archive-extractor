# Case Archive Auto-Extractor (`case_extract.py`)

Zero-dependency macOS watcher and CLI utility that automatically extracts `.zip`, `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tar.xz`, `.txz`, `.tar.zst`, nested bundles, and rotated `.gz`/`.bz2`/`.xz` logs whenever files are downloaded into support case folders.

## Key Behavior

- **Dedicated Subfolders (No `opt 2` Collisions)**: Extracts each archive into `<case>/<archive_stem>/` (for example `host1_OpsManager.tgz` -> `host1_OpsManager/opt/...`). If an archive already wraps its files inside a single `<archive_stem>/` root directory, the redundant outer layer is unwrapped automatically.
- **Recursive Nested Bundles & Parallel `.gz` Gunzipping**: Automatically extracts nested `.tgz`/`.tar*`/`.zip` archives inside bundles and decompresses rotated `.gz` logs (`*.log.gz`, `*.log-YYYYMMDD.gz`, `*.log.<timestamp>.gz`) in parallel across CPU cores.
- **Preserves Originals & Skips Duplicates**: Keeps all original `.zip`, `.tar*`, and `.gz` files intact and records processed files by `(path, size, mtime_ns)` in `.case_extractor/state.json` so nothing is extracted twice unless `--force` is used.
- **Download-Safe macOS FSEvents Watcher**: Uses native macOS `CoreServices` `FSEvents` (0% idle CPU), ignores in-progress browser downloads (`.crdownload`, `.part`, `.download`, `.tmp`), and verifies file stability and archive trailers before extracting.

---

## Quick Start

### 1. Background Watcher (Auto-Extract New Downloads)

```bash
# Start background watcher daemon
./case_extract.py start

# Check watcher status (PID, backend, tracked file count, log file)
./case_extract.py status

# View recent watcher logs
./case_extract.py logs -n 50

# Stop background watcher daemon
./case_extract.py stop

# Or run in foreground with live terminal output
./case_extract.py watch
```

> By default, starting the watcher baselines pre-existing archives so historical case folders are left untouched and only newly downloaded/updated archives are auto-extracted. Pass `--include-existing` (`./case_extract.py start --include-existing`) if you also want all previously unextracted archives processed on startup.

### 2. On-Demand CLI Extraction

```bash
# Extract all unextracted archives & .gz logs in a specific case folder
./case_extract.py extract 00123456

# Extract a specific archive file
./case_extract.py extract 00123456/automation-agent-verbose.zip

# Preview what would be extracted without writing any files
./case_extract.py extract --dry-run 00123456

# Force re-extraction even if already extracted
./case_extract.py extract --force 00123456

# Extract across all case folders (or specify --root /path/to/Cases)
./case_extract.py extract --all
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
