#!/bin/bash
# unisolate.sh - lift the network quarantine applied by isolate.sh (IPv4 + IPv6).
LOG="/var/ossec/logs/active-responses.log"
SNAP="/var/ossec/active-response/quarantine.rules.bak"
SNAP6="/var/ossec/active-response/quarantine6.rules.bak"
log() { echo "$(date '+%Y/%m/%d %H:%M:%S') wazuh-quarantine: INFO - $1" >> "$LOG"; }
[ -t 0 ] || cat >/dev/null 2>&1
# --- IPv6 ---
ip6tables -P INPUT   ACCEPT
ip6tables -P OUTPUT  ACCEPT
ip6tables -P FORWARD ACCEPT
ip6tables -F
if [ -f "$SNAP6" ]; then
    ip6tables-restore < "$SNAP6"; rm -f "$SNAP6"
fi
# --- IPv4 ---
iptables -P INPUT   ACCEPT
iptables -P OUTPUT  ACCEPT
iptables -P FORWARD ACCEPT
iptables -F
if [ -f "$SNAP" ]; then
    iptables-restore < "$SNAP"; rm -f "$SNAP"
    log "Host isolation lifted - firewall restored to pre-quarantine state"
else
    log "Host isolation lifted - no snapshot found, left firewall open (ACCEPT)"
fi
exit 0
