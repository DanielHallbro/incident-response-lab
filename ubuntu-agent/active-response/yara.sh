#!/bin/bash
# yara.sh - Wazuh Active Response for Linux agents.
#
# Triggered by FIM rules (100300/100301). Scans the reported file with YARA
# and moves it to a root-only quarantine directory on a match.
#
# Hardened rewrite of the course-provided script, which is based on
# Wazuh's yara.sh (Copyright (C) 2015-2022, Wazuh Inc., GPLv2).
# The log format is unchanged so the stock yara_decoder and
# rules 108000-108002 keep working.
#
# Author: Daniel Hallbro
# License: GPLv2
#
# Hardening compared to the original:
#   - extra_args are parsed by flag name, not by fixed array index
#   - only regular files under ALLOWED_PREFIXES are handled, symlinks are skipped
#   - the file is opened once and scanned through that descriptor, so the
#     attacker-controlled filename never shows up in YARA output
#   - paths are percent-encoded before logging: no log injection via
#     newlines in filenames, and no broken decoder fields on spaces
#   - the rules file must be owned by root and not group/world writable
#   - the size-settle loop and the YARA run are both time-bounded
#   - the quarantined file is never chmod'ed through a symlink
#   - SHA256 of the scanned content is logged for threat intel lookups
#   - all matching rules are logged on one line, so one file gives one
#     detection alert instead of one alert per rule (less alert fatigue)

set -uo pipefail
export LC_ALL=C
umask 077

readonly LOG_FILE="/var/ossec/logs/active-responses.log"
readonly QUARANTINE_DIR="/var/ossec/quarantine"
readonly ALLOWED_PREFIXES=("/home/")
readonly SETTLE_MAX_SECONDS=30
readonly YARA_TIMEOUT_SECONDS=60

log() {
    printf 'wazuh-yara: %s - %s\n' "$1" "$2" >> "$LOG_FILE"
}

# Percent-encode every byte outside a conservative safe set.
encode() {
    local in="$1" out="" c i
    for (( i = 0; i < ${#in}; i++ )); do
        c="${in:i:1}"
        case "$c" in
            [A-Za-z0-9._/+@,:~=-]) out+="$c" ;;
            *) printf -v c '%%%02X' "'$c"; out+="${c: -3}" ;;
        esac
    done
    printf '%s' "$out"
}

# Return the value following a flag in parameters.extra_args.
get_arg() {
    jq -r --arg f "$1" '
        .parameters.extra_args as $a
        | ($a | index($f)) as $i
        | if $i == null then empty else ($a[$i + 1] // empty) end
    ' <<< "$INPUT_JSON"
}

# ===== Read input =====

IFS= read -r INPUT_JSON || [[ -n "${INPUT_JSON:-}" ]] || exit 1

# Stateless response: only act on "add".
COMMAND=$(jq -r '.command // empty' <<< "$INPUT_JSON") || exit 1
[[ "$COMMAND" == "add" ]] || exit 0

YARA_PATH=$(get_arg "-yara_path")
YARA_RULES=$(get_arg "-yara_rules")
FILENAME=$(jq -r '.parameters.alert.syscheck.path // empty' <<< "$INPUT_JSON")

# ===== Validate setup =====

if [[ -z "$YARA_PATH" || -z "$YARA_RULES" || -z "$FILENAME" ]]; then
    log ERROR "Missing parameter: -yara_path, -yara_rules and syscheck.path are mandatory"
    exit 1
fi

YARA_BIN="${YARA_PATH%/}/yara"
if [[ ! -x "$YARA_BIN" ]]; then
    log ERROR "YARA binary not found or not executable: $(encode "$YARA_BIN")"
    exit 1
fi

if [[ ! -f "$YARA_RULES" || -L "$YARA_RULES" ]]; then
    log ERROR "Rules file missing or not a regular file: $(encode "$YARA_RULES")"
    exit 1
fi

read -r rules_uid rules_mode < <(stat -c '%u %a' -- "$YARA_RULES")
if [[ "$rules_uid" != "0" ]] || (( 8#$rules_mode & 8#022 )); then
    log ERROR "Rules file must be owned by root and not group/world writable: $(encode "$YARA_RULES")"
    exit 1
fi

if [[ ! -d "$QUARANTINE_DIR" || -L "$QUARANTINE_DIR" ]]; then
    log ERROR "Quarantine directory missing: $QUARANTINE_DIR"
    exit 1
fi

# ===== Validate target =====

SAFE_NAME=$(encode "$FILENAME")

# Gone already (e.g. deleted right after creation): nothing to do.
[[ -e "$FILENAME" || -L "$FILENAME" ]] || exit 0

if [[ -L "$FILENAME" ]]; then
    log WARN "Skipped symlink: $SAFE_NAME"
    exit 0
fi

# Resolve symlinked directory components and enforce the allowlist.
REAL=$(realpath -e -- "$FILENAME" 2>/dev/null) || exit 0
allowed=0
for prefix in "${ALLOWED_PREFIXES[@]}"; do
    [[ "$REAL" == "$prefix"* ]] && allowed=1
done
if (( ! allowed )); then
    log WARN "Outside allowed paths, skipped: $SAFE_NAME"
    exit 0
fi

[[ -f "$REAL" ]] || exit 0
SAFE_REAL=$(encode "$REAL")

# Wait until the file stops growing (download in progress), bounded.
prev=-1
cur=$(stat -c %s -- "$REAL" 2>/dev/null) || exit 0
for (( i = 0; i < SETTLE_MAX_SECONDS && prev != cur; i++ )); do
    sleep 1
    prev=$cur
    cur=$(stat -c %s -- "$REAL" 2>/dev/null) || exit 0
done

# ===== Scan =====

# Open once. YARA and sha256sum read the same inode through fd 3.
exec 3< "$REAL" || exit 0

yara_flags=(-w)
[[ "$YARA_RULES" == *.yarc ]] && yara_flags+=(-C)

yara_output=$(timeout "$YARA_TIMEOUT_SECONDS" "$YARA_BIN" "${yara_flags[@]}" \
    "$YARA_RULES" /dev/fd/3 2>&1)
yara_rc=$?

if (( yara_rc != 0 )); then
    log ERROR "YARA scan failed (exit $yara_rc) on $SAFE_REAL: $(encode "${yara_output%%$'\n'*}")"
    exit 1
fi

# Output lines are "<rule> /dev/fd/3". Keep only valid rule identifiers.
matched=()
while read -r rule _; do
    [[ "$rule" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] && matched+=("$rule")
done <<< "$yara_output"

(( ${#matched[@]} > 0 )) || exit 0

# One line per file with all matching rules comma-separated. Rule names
# contain no spaces, so the stock decoder still splits rule and path
# correctly, and one malicious file gives one alert instead of one per rule.
rule_list=$(IFS=,; printf '%s' "${matched[*]}")
log INFO "Scan result: $rule_list $SAFE_REAL"

scanned_sha256=$(sha256sum /dev/fd/3 | cut -d' ' -f1)

# ===== Quarantine =====

base=$(encode "$(basename -- "$REAL")")
QUARANTINE_FILE="${QUARANTINE_DIR}/$(date +%Y%m%d_%H%M%S)_$$_${base:0:150}"

if ! mv -- "$REAL" "$QUARANTINE_FILE"; then
    log ERROR "Failed to quarantine file: $SAFE_REAL"
    exit 1
fi

# The quarantine dir is root-only, so nothing can be swapped in after this
# point. A symlink here means the path was swapped before the move.
if [[ -L "$QUARANTINE_FILE" || ! -f "$QUARANTINE_FILE" ]]; then
    rm -f -- "$QUARANTINE_FILE"
    log ERROR "Target was replaced by a non-regular file before quarantine: $SAFE_REAL"
    exit 1
fi

chown root:root -- "$QUARANTINE_FILE"
chmod 000 -- "$QUARANTINE_FILE"

quarantined_sha256=$(sha256sum -- "$QUARANTINE_FILE" | cut -d' ' -f1)
if [[ "$quarantined_sha256" != "$scanned_sha256" ]]; then
    log WARN "File changed between scan and quarantine: $SAFE_REAL scanned_sha256=$scanned_sha256"
fi

log INFO "File quarantined: $SAFE_REAL -> $QUARANTINE_FILE sha256=$quarantined_sha256"
# Last line of a successful run: the correlation rule 100112 hangs off it,
# so the Scan result and File quarantined alerts always reach Slack first.
log INFO "Scan complete: $rule_list $SAFE_REAL sha256=$quarantined_sha256"

exec 3<&-
exit 0
