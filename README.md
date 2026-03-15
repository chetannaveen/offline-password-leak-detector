# offline-password-leak-detector

## Project Overview

`offline-password-leak-detector` is a local-first Python CLI for checking plaintext passwords against a locally downloaded Have I Been Pwned password corpus stored in the raw `pwnedpasswords` format:

```text
SHA1HASH:COUNT
```

The project is intentionally split into preprocessing and query phases. It builds a SQLite exact-lookup index and a Bloom filter precheck artifact from the raw dataset, then uses those generated artifacts for fast offline password checks and batch scanning.

No online APIs are used.

## Why This Project Exists

Security teams and engineers often need to assess password exposure risk in environments where external API calls are not allowed, not trusted, or not operationally practical. This project provides a fully offline workflow that is fast enough for repeated checks, transparent about tradeoffs, and engineered in a way that demonstrates practical security tooling design.

It is also designed to be resume-worthy: it shows data engineering, probabilistic data structures, indexed storage, CLI design, batch processing, and security-focused risk scoring in a single coherent system.

## Architecture Overview

The system uses the exact architecture requested:

1. Raw input layer
   - Reads the local plain text `pwnedpasswords` file
2. Exact lookup layer
   - Builds a SQLite database containing:
     - `sha1_hash`
     - `breach_count`
   - Uses a primary key and index for fast exact lookups
3. Fast precheck layer
   - Builds a Bloom filter from the same dataset
   - Negative Bloom result means the password is definitely not present
   - Positive Bloom result means possibly present and triggers an exact SQLite lookup
4. Password evaluation layer
   - Hashes plaintext passwords to uppercase SHA-1 hex
   - Checks Bloom first and SQLite second
   - Computes password strength
   - Produces breach status, breach count, strength score, and overall risk
5. Batch scanning layer
   - Scans password lists from text or CSV
   - Supports CSV export of results

## Why the Project Is Split into Phases

The project is split into phases because the raw `pwnedpasswords` dataset is large and expensive to process repeatedly. Building the artifacts once and querying them many times is the correct operational model.

- `build-index` is a preprocessing phase
- `check-password` is a fast query phase
- `batch-scan` is an operational bulk-analysis phase
- `index-info` is an inspection and observability phase

This keeps long-running indexing separate from short, repeatable password evaluations and makes the tool much easier to use in real workflows.

## Algorithms and Data Structures Used

### Bloom filter

The Bloom filter is used as a probabilistic membership precheck. It stores hash membership compactly in a bit array and uses multiple hash functions to set and test bit positions.

- Lookup result `false` means the SHA-1 hash is definitely not in the dataset
- Lookup result `true` means the SHA-1 hash is possibly in the dataset
- Bloom filter positives are always verified with SQLite

This means the final result has:

- no false negatives
- possible Bloom filter false positives before exact verification
- no false positives in the final answer after SQLite confirmation

### SQLite indexed exact lookup

The exact lookup layer stores:

- `sha1_hash TEXT PRIMARY KEY`
- `breach_count INTEGER`

SQLite was chosen because it is local, durable, easy to inspect, operationally simple, and fast for indexed point lookups. It also makes the project stronger from an engineering perspective than a one-off text scanning approach.

### SHA-1 hashing

Plaintext passwords are hashed with SHA-1 and converted to uppercase hexadecimal before lookup because the raw HIBP password corpus is keyed in that format.

### Password strength heuristics

The strength layer uses a custom scoring model that considers:

- length
- uppercase letters
- lowercase letters
- digits
- special characters
- repeated characters
- common weak-password patterns
- simple sequential patterns
- an entropy-inspired estimate based on approximate character set size

### Entropy / scoring logic

The entropy estimate uses a practical approximation:

- estimate the character set size used by the password
- multiply password length by `log2(character_set_size)`

This is not a guarantee of true resistance against targeted guessing, but it is a useful supporting signal when combined with breach status and structural heuristics.

### Indexing strategy

The indexing flow is:

1. Stream the raw dataset line by line
2. Insert each SHA-1 hash and breach count into SQLite
3. Insert the same SHA-1 hash into the Bloom filter
4. Persist metadata for later inspection

The SQLite table uses a primary key on `sha1_hash`, which gives efficient exact point lookups. The Bloom filter reduces the number of unnecessary SQLite reads for negative queries.

### Time complexity

- Build phase:
  - raw file read: `O(n)`
  - SQLite inserts: `O(n)` total work, with indexed storage overhead
  - Bloom filter inserts: `O(k)` per item, where `k` is the number of hash functions
- Lookup phase:
  - Bloom precheck: `O(k)`
  - SQLite exact lookup for positives: approximately `O(log n)` internally using indexed lookup behavior

### Space complexity

- SQLite index: `O(n)` for all hash and count records
- Bloom filter: `O(m)` bits, where `m` depends on expected item count and target false positive rate

### False positives vs false negatives

- Bloom filter alone can produce false positives
- Bloom filter alone does not produce false negatives if built correctly
- Final system correctness comes from SQLite exact lookup
- Final user-facing result has no false negatives and no false positives, assuming the local dataset is complete and correctly indexed

### Why Bloom filter + SQLite is a good design for large offline breach datasets

This combination gives both speed and correctness:

- Bloom filter makes negative checks very cheap
- SQLite provides exact confirmation and breach counts
- The system stays fully offline
- Artifacts are reusable across many checks
- The architecture is operationally stronger than repeatedly scanning a large text file

### Why binary search on a sorted file was considered but not selected as the main exact lookup strategy

Binary search over a sorted text file was considered because the raw dataset is sorted by SHA-1 hash and, in principle, sorted data can support efficient search.

It was not chosen as the main exact lookup mechanism for this project because:

- text-file binary search is operationally awkward due to variable-length lines
- random seeks over giant text files are more brittle than using a database
- extracting breach counts still requires careful parsing around file offsets
- batching and maintainability are weaker than with a structured local index
- SQLite provides a cleaner, more professional exact-lookup layer

Binary search is a valid idea for discussion and tradeoff analysis, but Bloom filter plus SQLite is the stronger end-to-end system for this project.

## Setup Instructions

```bash
cd offline-password-leak-detector
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## How to Place the Raw `pwnedpasswords` File

Place the raw file at the project root:

```text
offline-password-leak-detector/pwnedpasswords
```

You can also point the CLI at a different location with `--raw-file` or `--file-path`.

If you do not already have the dataset, you can download it using the official downloader project:

https://github.com/HaveIBeenPwned/PwnedPasswordsDownloader?tab=readme-ov-file

## How to Run `build-index`

```bash
python3 detector.py build-index
```

Optional tuning:

```bash
python3 detector.py build-index \
  --file-path ./pwnedpasswords \
  --max-records 1000000 \
  --false-positive-rate 0.001 \
  --progress-interval 500000
```

This command:

- reads the raw file
- builds `data/index/pwned_passwords.sqlite3`
- builds `data/index/pwned_passwords.bloom`
- writes metadata to `data/index/index_metadata.json`
- prints progress during long processing

`--max-records` is useful for development, testing, and benchmarking when the full dataset is too large to preprocess immediately. It creates a partial index from only the first `N` rows of the raw file.

Important:

- partial indexes are not full-dataset coverage
- lookups are exact only for the loaded subset
- because the raw file is sorted by SHA-1 hash, the first `N` rows are a prefix, not a representative sample

## How to Run `check-password`

Interactive mode:

```bash
python3 detector.py check-password
```

Command-line argument mode:

```bash
python3 detector.py check-password --password "CorrectHorseBatteryStaple!"
```

The command:

- hashes the plaintext password with SHA-1 uppercase hex
- checks the Bloom filter first
- confirms any positive with SQLite
- performs strength analysis
- returns breach status, breach count, strength score, entropy estimate, and overall risk

## How to Run `batch-scan`

Text file input:

```bash
python3 detector.py batch-scan --input-file passwords.txt
```

CSV input:

```bash
python3 detector.py batch-scan --input-file passwords.csv --password-column password
```

CSV export:

```bash
python3 detector.py batch-scan \
  --input-file passwords.csv \
  --password-column password \
  --label-column username \
  --export-csv results.csv
```

## How to Run `index-info`

```bash
python3 detector.py index-info
```

This displays:

- number of records indexed
- whether the build is partial or full
- requested max record limit if used
- SQLite path and size
- Bloom filter path and size
- Bloom bit count
- number of Bloom hash functions
- estimated false positive rate
- build timestamps

## Example Outputs

### `check-password`

```text
================================================================
OFFLINE PASSWORD LEAK DETECTOR
================================================================
Password Label: <interactive>
SHA1: 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
Breached: YES
Breach Count: 3,864,178
Strength Score: 15/100 (VERY_WEAK)
Entropy Estimate: 37.60 bits
Overall Risk: CRITICAL
Notes:
- Bloom filter reported a possible match; verifying with SQLite exact lookup.
- Contains a common weak-password pattern.
- Estimated entropy is low for a modern password.
================================================================
```

### `batch-scan`

```text
================================================================
BATCH SCAN SUMMARY
================================================================
Passwords Scanned: 250
Breached Passwords: 43
Critical Risk: 9
High Risk: 18
Medium Risk: 72
Low Risk: 151
================================================================
```

## Limitations

- The tool depends on the completeness and freshness of the local `pwnedpasswords` dataset.
- SHA-1 is used because the source dataset is keyed that way, not because SHA-1 is recommended for new password storage.
- The strength model is heuristic and should not be mistaken for a full password-cracking simulation.
- The Bloom filter uses additional disk space to reduce lookup latency.
- Plaintext passwords passed on the command line may be visible in shell history; interactive input is safer.

## Future Improvements

- Support parallelized build pipelines for even faster indexing
- Add resumable build checkpoints for very large datasets
- Add optional JSON output for automation
- Add richer strength analysis via `zxcvbn`
- Add packaging with `pyproject.toml` and console-script entrypoints
- Add benchmark tooling for Bloom hit rates and lookup latency
- Add encrypted local result export options

## Resume-Ready Project Description

Built a local-first password exposure detection CLI in Python that preprocesses the Have I Been Pwned password corpus into a Bloom filter plus SQLite exact-lookup index, enabling fast offline breach checks, batch scanning, strength scoring, and risk classification without any external API dependencies.
