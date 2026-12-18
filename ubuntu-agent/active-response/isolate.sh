#!/bin/bash
# isolate.sh - Wazuh Active Response: network-quarantine a Linux endpoint.
# IPv4: only the Wazuh manager and Velociraptor are reachable (all ports, both
# directions; no conntrack exception, so already-open sessions are cut too).
# IPv6: everything blocked except loopback (manager and Velo are IPv4-only).
LOG="/var/ossec/logs/active-responses.log"
SNAP="/var/ossec/active-response/quarantine.rules.bak"
SNAP6="/var/ossec/active-response/quarantine6.rules.bak"
MANAGER="10.0.6.1"
VELO="10.0.6.40"
log() { echo "$(date '+%Y/%m/%d %H:%M:%S') wazuh-quarantine: INFO - $1" >> "$LOG"; }
IFS= read -r INPUT
COMMAND=$(echo "$INPUT" | grep -o '"command":"[^"]*"' | head -1 | cut -d'"' -f4)
[ "$COMMAND" = "add" ] || exit 0
if [ -f "$SNAP" ]; then
    log "Host already isolated, nothing to do"; exit 0
fi
# --- IPv4 ---
iptables-save > "$SNAP"
iptables -F
iptables -A INPUT  -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -d "$MANAGER" -j ACCEPT
iptables -A INPUT  -s "$MANAGER" -j ACCEPT
iptables -A OUTPUT -d "$VELO" -j ACCEPT
iptables -A INPUT  -s "$VELO" -j ACCEPT
iptables -P INPUT   DROP
iptables -P OUTPUT  DROP
iptables -P FORWARD DROP
# --- IPv6 ---
ip6tables-save > "$SNAP6"
ip6tables -F
ip6tables -A INPUT  -i lo -j ACCEPT
ip6tables -A OUTPUT -o lo -j ACCEPT
ip6tables -P INPUT   DROP
ip6tables -P OUTPUT  DROP
ip6tables -P FORWARD DROP
log "Host isolated - only $MANAGER (Wazuh) and $VELO (Velociraptor) reachable, IPv6 blocked"
exit 0
