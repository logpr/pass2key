#!/usr/bin/env sh
# Waybar custom module helper for pass2key.
# Example Waybar config:
#   "custom/pass2key": {
#     "exec": "pass2key-waybar.sh",
#     "return-type": "json",
#     "interval": 2,
#     "on-click": "pass2key-ui"
#   }
RUNTIME="${XDG_RUNTIME_DIR:-/tmp}/pass2key"
STATUS_FILE="$RUNTIME/status.json"
UI_STATE_FILE="$RUNTIME/ui-state.json"

if [ -r "$STATUS_FILE" ]; then
    cat "$STATUS_FILE"
elif [ -r "$UI_STATE_FILE" ]; then
    if grep -q '"uhid_active":true' "$UI_STATE_FILE" 2>/dev/null; then
        printf '{"text":"P2K","tooltip":"pass2key: UHID Aktif","class":"active"}\n'
    else
        printf '{"text":"P2K","tooltip":"pass2key: Kasa Kilitli (arka planda)","class":"locked"}\n'
    fi
else
    printf '{"text":"P2K","tooltip":"pass2key kapalı","class":"inactive"}\n'
fi
