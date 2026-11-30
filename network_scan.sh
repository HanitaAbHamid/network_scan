#!/usr/bin/env bash
# ==============================================================================
# network_scan.sh — Automated Nmap Network Discovery Script
# Cron-safe, least-privilege implementation (no root/777 required)
# ==============================================================================

set -euo pipefail

# Explicit PATH so cron (which runs with a minimal environment) finds binaries
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Configuration — update TARGET_RANGE to match your VM's subnet (check with `ip a`)
TARGET_RANGE="${1:-10.0.2.0/24}"
OUTPUT_FILE="/var/www/html/scan_results.txt"
LOCK_FILE="/tmp/network_scan.lock"

# Prevent overlapping scans if a previous 5-minute cron run is still active
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
    echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Scan skipped: previous scan still running." >&2
    exit 0
fi

# Verify output file exists and is writable before running scan
if [[ ! -w "$OUTPUT_FILE" ]]; then
    echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] ERROR: $OUTPUT_FILE does not exist or is not writable by $(whoami)." >&2
    exit 1
fi

# Write to a secure temporary file first so the web dashboard never reads a half-written scan
TMP_FILE="$(mktemp /tmp/nmap_scan.XXXXXX)"
trap 'rm -f "$TMP_FILE"' EXIT

SCAN_START="$(date '+%Y-%m-%d %H:%M:%S %Z')"

{
    echo "# Network Discovery Scan"
    echo "# Scan Started: ${SCAN_START}"
    echo "# Target Range: ${TARGET_RANGE}"
    echo "# ----------------------------------------------------------------------"
    /usr/bin/nmap -sV -T4 "$TARGET_RANGE"
    echo "# ----------------------------------------------------------------------"
    echo "# Scan Completed: $(date '+%Y-%m-%d %H:%M:%S %Z')"
} > "$TMP_FILE"

# Overwrite contents in-place (`cat >` instead of `mv`) to preserve 640 ownership ($USER:www-data)
cat "$TMP_FILE" > "$OUTPUT_FILE"
