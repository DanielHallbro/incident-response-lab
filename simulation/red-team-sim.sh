#!/bin/bash

# Red Team FIM Simulation Script
# Lab use only. Generates controlled, reversible test events
# for Wazuh FIM/syscheck detection practice.
#
# Author: Daniel Hallbro
#
# Steps and MITRE ATT&CK mapping:
#   1. /etc/hosts tampering        - T1565.001
#   2. Masquerading                - T1036
#   3. Permission change           - T1222.002
#   4. Cron persistence (inert)    - T1053.003
#
# Everything created by this script is removed again
# before it exits.

set -u

GREEN='\e[32m'
RED='\e[31m'
YELLOW='\e[33m'
RESET='\e[0m'

RUN_ID="$(tr -dc 'a-z0-9' </dev/urandom | head -c 4)"
LOG_TAG="REDTEAM_SIM_${RUN_ID}"

sleep_random() {
    local duration=$((RANDOM % 3 + 1))
    local spin='/-\|'
    local end=$((SECONDS + duration))
    local i=0
    while [ "$SECONDS" -lt "$end" ]; do
        printf "\r${YELLOW}[%c] working...${RESET}" "${spin:i%4:1}"
        i=$((i + 1))
        sleep 0.1
    done
    printf "\r                     \r"
}

log_event() {
    logger -t "$LOG_TAG" "$1"
}

STEP_MESSAGES=(
    "Infiltrating target subsystem"
    "Deploying covert payload"
    "Escalating access level"
    "Establishing hidden foothold"
)

CLEANUP_MESSAGES=(
    "Erasing fingerprints"
    "Covering tracks"
    "Reverting access level"
    "Removing hidden foothold"
)

print_banner() {
    echo -e "$GREEN"
    echo "╔═════════════════════════════════════╗"
    echo "║         FIM TEST SIMULATION          ║"
    echo "║           Daniel Hallbro             ║"
    echo "╚═════════════════════════════════════╝"
    echo -e "$RESET"
}

HOSTS_LINE="10.0.6.99 fakeupdate.local"

# --------------------------------------------------
# Step 1: Add a bogus entry to /etc/hosts, simulating
# DNS/hosts hijacking (Stored Data Manipulation, T1565.001)
# --------------------------------------------------

inject_hosts_entry() {
    echo -e "${GREEN}[+] ${STEP_MESSAGES[0]}...${RESET}"
    sudo sh -c "echo '$HOSTS_LINE' >> /etc/hosts"
    log_event "Modified /etc/hosts: added entry"
}

restore_hosts_entry() {
    echo -e "${RED}[-] ${CLEANUP_MESSAGES[0]}...${RESET}"
    sudo sed -i "\\#^${HOSTS_LINE}\$#d" /etc/hosts
    log_event "Restored /etc/hosts"
}

REAL_USER="${SUDO_USER:-$USER}"
REAL_HOME="$(getent passwd "$REAL_USER" | cut -d: -f6)"

PAYLOAD_FILE="$REAL_HOME/.cache_update_1337"

# --------------------------------------------------
# Step 2: Drop a payload file disguised as an ordinary
# dotfile (Masquerading, T1036)
# --------------------------------------------------

create_masquerade_file() {
    echo -e "${GREEN}[+] ${STEP_MESSAGES[1]}...${RESET}"
    echo "cache refresh token: $(date +%s)" > "$PAYLOAD_FILE"
    sleep_random
    echo "flag{fim_c4ught_y0u_${RUN_ID}}" >> "$PAYLOAD_FILE"
    log_event "Created masquerading file $PAYLOAD_FILE"
}

cleanup_masquerade_file() {
    echo -e "${RED}[-] ${CLEANUP_MESSAGES[1]}...${RESET}"
    rm -f "$PAYLOAD_FILE"
    log_event "Removed masquerading file $PAYLOAD_FILE"
}

# --------------------------------------------------
# Step 3: Loosen permissions on the dropped file
# (Linux File and Directory Permissions Modification,
# T1222.002)
# --------------------------------------------------

change_file_permissions() {
    echo -e "${GREEN}[+] ${STEP_MESSAGES[2]}...${RESET}"
    chmod 777 "$PAYLOAD_FILE"
    log_event "Changed permissions on $PAYLOAD_FILE to 777"
}

# Purely cosmetic: there is nothing to actually revert here, since
# removing the file in cleanup_masquerade_file also clears the
# permission change. This exists only to keep the step count even.
cleanup_file_permissions() {
    echo -e "${RED}[-] ${CLEANUP_MESSAGES[2]}...${RESET}"
    log_event "Permission change on $PAYLOAD_FILE will be cleared with file removal"
}

CRON_FILE="/etc/cron.d/sim1337-$RUN_ID"

# --------------------------------------------------
# Step 4: Drop a cron persistence file in /etc/cron.d
# (Scheduled Task/Job: Cron, T1053.003). The schedule
# is set to Feb 31, a date that never exists, so the
# job can never actually fire. Safe by construction.
# --------------------------------------------------

create_cron_persistence() {
    echo -e "${GREEN}[+] ${STEP_MESSAGES[3]}...${RESET}"
    echo "0 0 31 2 * root true" | sudo tee "$CRON_FILE" > /dev/null
    sleep_random
    {
        echo "# flag{cr0n_p3rsist_${RUN_ID}}"
        echo "# This cron entry is intentionally inert: Feb 31 never exists,"
        echo "# so the job above can never actually fire. Safe by design."
    } | sudo tee -a "$CRON_FILE" > /dev/null
    log_event "Created cron persistence file $CRON_FILE"
}

cleanup_cron_persistence() {
    echo -e "${RED}[-] ${CLEANUP_MESSAGES[3]}...${RESET}"
    sudo rm -f "$CRON_FILE"
    log_event "Removed cron persistence file $CRON_FILE"
}

print_banner
echo -e "${YELLOW}[***] Starting FIM test simulation (run: $RUN_ID)${RESET}"
sleep_random

inject_hosts_entry
sleep_random

create_masquerade_file
sleep_random

change_file_permissions
sleep_random

create_cron_persistence
sleep_random

cleanup_cron_persistence
sleep_random

cleanup_file_permissions
sleep_random

cleanup_masquerade_file
sleep_random

restore_hosts_entry
sleep_random

echo -e "${GREEN}[***] DONE! - Check Wazuh dashboard for run: $RUN_ID${RESET}"
