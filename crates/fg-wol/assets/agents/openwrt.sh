#!/bin/sh
# FerrumGate Wake-on-LAN Agent (OpenWrt procd service)
# Copyright (c) FerrumGate Contributors. Derivative of Gately WoL agent (Apache-2.0).
# Licensed under the Apache License, Version 2.0.
#
# Config: /etc/ferrumgate-agent/config.env (chmod 0600, preserved across sysupgrade via /etc/sysupgrade.conf)
# Logs:   logread -e ferrumgate-agent

set -eu

CONFIG_FILE="${FERRUMGATE_CONFIG:-/etc/ferrumgate-agent/config.env}"

log_msg() {
    level="$1"
    shift
    if command -v logger >/dev/null 2>&1; then
        logger -t ferrumgate-agent "[$level] $*"
    else
        printf '[%s] %s\n' "$level" "$*" >&2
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
    CLIENT_ID="$(cat /proc/sys/kernel/hostname 2>/dev/null || echo openwrt)"
fi

SERVER_URL="${SERVER_URL%/}"
POLL_URL="${SERVER_URL}/api/wol/public/agent/poll"
ACK_URL_BASE="${SERVER_URL}/api/wol/public/agent/ack"

http_post() {
    url="$1"
    timeout_sec="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsS -X POST \
            --max-time "$timeout_sec" \
            -H "Authorization: Bearer ${AGENT_TOKEN}" \
            -H "X-Agent-Client: ${CLIENT_ID}" \
            "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- --post-data="" \
            -T "$timeout_sec" \
            --header="Authorization: Bearer ${AGENT_TOKEN}" \
            --header="X-Agent-Client: ${CLIENT_ID}" \
            "$url"
    else
        log_msg ERROR "Neither curl nor wget is available"
        return 1
    fi
}

exec_action() {
    action="$1"
    case "$action" in
        shutdown)
            log_msg INFO "Executing shutdown"
            /sbin/poweroff
            ;;
        reboot)
            log_msg INFO "Executing reboot"
            /sbin/reboot
            ;;
        sleep)
            log_msg INFO "Executing sleep"
            if [ -w /sys/power/state ] && grep -q mem /sys/power/state 2>/dev/null; then
                printf 'mem' > /sys/power/state
            else
                log_msg ERROR "Suspend to RAM is not supported on this OpenWrt device"
                return 1
            fi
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
