#!/bin/sh
# FerrumGate Wake-on-LAN Agent (macOS launchd daemon)
# Copyright (c) FerrumGate Contributors. Derivative of Gately WoL agent (Apache-2.0).
# Licensed under the Apache License, Version 2.0.
#
# Config: /Library/Application Support/FerrumGateAgent/config.env (chmod 0600, root:wheel)
# Logs:   /var/log/ferrumgate-agent.log

set -eu

CONFIG_FILE="${FERRUMGATE_CONFIG:-/Library/Application Support/FerrumGateAgent/config.env}"
LOG_FILE="${FERRUMGATE_LOG:-/var/log/ferrumgate-agent.log}"

log_msg() {
    level="$1"
    shift
    ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    line="$ts [$level] $*"
    printf '%s\n' "$line" >&2
    if [ -n "$LOG_FILE" ] && [ -w "$(dirname "$LOG_FILE")" ]; then
        printf '%s\n' "$line" >> "$LOG_FILE" 2>/dev/null || true
    fi
}

if [ -f "$CONFIG_FILE" ]; then
    # shellcheck disable=SC1090
    . "$CONFIG_FILE"
fi

SERVER_URL="${FERRUMGATE_SERVER:-}"
AGENT_TOKEN="${FERRUMGATE_TOKEN:-}"
CLIENT_ID="${FERRUMGATE_CLIENT_ID:-}"

if [ -z "$SERVER_URL" ] || [ -z "$AGENT_TOKEN" ]; then
    log_msg ERROR "Missing FERRUMGATE_SERVER or FERRUMGATE_TOKEN"
    exit 1
fi

if [ -z "$CLIENT_ID" ]; then
    hw_uuid="$(/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | awk '/IOPlatformUUID/ { gsub(/"/, "", $3); print $3; exit }')"
    if [ -n "$hw_uuid" ]; then
        CLIENT_ID="$(hostname -s)-${hw_uuid}"
    else
        CLIENT_ID="$(hostname -s)"
    fi
fi

SERVER_URL="${SERVER_URL%/}"
POLL_URL="${SERVER_URL}/api/wol/public/agent/poll"
ACK_URL_BASE="${SERVER_URL}/api/wol/public/agent/ack"

http_post() {
    url="$1"
    timeout_sec="$2"
    /usr/bin/curl -fsS -X POST \
        --max-time "$timeout_sec" \
        -H "Authorization: Bearer ${AGENT_TOKEN}" \
        -H "X-Agent-Client: ${CLIENT_ID}" \
        "$url"
}

exec_action() {
    action="$1"
    case "$action" in
        shutdown)
            log_msg INFO "Executing shutdown"
            /sbin/shutdown -h now
            ;;
        reboot)
            log_msg INFO "Executing reboot"
            /sbin/shutdown -r now
            ;;
        sleep)
            log_msg INFO "Executing sleep"
            /usr/bin/pmset sleepnow
            ;;
        *)
            log_msg WARN "Ignoring unsupported action: $action"
            return 1
            ;;
    esac
}

BACKOFF=5
MAX_BACKOFF=60

log_msg INFO "FerrumGate WoL agent starting (client=${CLIENT_ID})"

while true; do
    if resp="$(http_post "$POLL_URL" 35 2>/dev/null)"; then
        BACKOFF=5
        trimmed="$(printf '%s' "$resp" | tr -d '\r\n')"
        if [ -z "$trimmed" ] || [ "$trimmed" = "noop" ]; then
            continue
        fi

        set -- $trimmed
        if [ "$#" -eq 3 ] && [ "$1" = "cmd" ]; then
            cmd_id="$2"
            action="$3"
            case "$cmd_id" in
                *[!A-Za-z0-9_-]*|"")
                    log_msg WARN "Rejected malformed command id"
                    continue
                    ;;
            esac
            case "$action" in
                shutdown|reboot|sleep) ;;
                *)
                    log_msg WARN "Rejected unknown action: $action"
                    continue
                    ;;
            esac

            if http_post "${ACK_URL_BASE}?id=${cmd_id}" 10 >/dev/null 2>&1; then
                exec_action "$action" || true
            else
                log_msg WARN "Ack failed for command ${cmd_id}; skipping action ${action}"
            fi
        else
            log_msg WARN "Unexpected poll response"
        fi
    else
        log_msg WARN "Poll failed; retrying in ${BACKOFF}s"
        sleep "$BACKOFF"
        BACKOFF=$((BACKOFF * 2))
        if [ "$BACKOFF" -gt "$MAX_BACKOFF" ]; then
            BACKOFF="$MAX_BACKOFF"
        fi
    fi
done
