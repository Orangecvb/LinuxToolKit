#!/usr/bin/env bash
# Try already-built LinuxToolKit binaries with a fresh, private portable profile.
# No installation, service registration, or change to the default profile.
set -eu
usage() {
    printf '%s\n' "Usage: bash scripts/try-hub-local.sh /absolute/bin-directory [--keep] [--daemon /absolute/file --daemon-sha256 SHA256]" \
        "The optional daemon override requires a trusted expected SHA-256 and a compatible candidate." \
        "A fresh temporary portable profile is used; --keep preserves only this trial's data." \
        "No system service or default indexing/clipboard capture is enabled. GUI actions may explicitly request access."
}
if [ "$#" -lt 1 ]; then usage; exit 64; fi
case "$1" in /*) ;; *) usage; exit 64 ;; esac
bin=$(realpath -e -- "$1")
shift
keep=false
daemon_override=
daemon_sha256=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --keep)
            [ "$keep" = false ] || { usage; exit 64; }
            keep=true; shift ;;
        --daemon)
            [ "$#" -ge 2 ] && [ -z "$daemon_override" ] && [ -n "$2" ] || { usage; exit 64; }
            daemon_override=$2; shift 2 ;;
        --daemon-sha256)
            [ "$#" -ge 2 ] && [ -z "$daemon_sha256" ] && [ -n "$2" ] || { usage; exit 64; }
            daemon_sha256=$2; shift 2 ;;
        *) usage; exit 64 ;;
    esac
done
[ -d "$bin" ] || exit 66
for name in ltk-hub ltk-daemon; do
    [ -f "$bin/$name" ] && [ ! -L "$bin/$name" ] && [ -x "$bin/$name" ] || {
        printf 'Missing real candidate executable: %s\n' "$bin/$name" >&2; exit 66;
    }
done
daemon="$bin/ltk-daemon"
verify_override() {
    local canonical actual
    case "$daemon_override" in
        /*) ;;
        *) echo 'Daemon override must be an absolute canonical path.' >&2; return 1 ;;
    esac
    if [[ "$daemon_override" =~ [[:cntrl:]] ]] || [[ ! "$daemon_sha256" =~ ^[0-9a-fA-F]{64}$ ]]; then
        echo 'Daemon override requires a valid path and trusted 64-hex SHA-256.' >&2
        return 1
    fi
    canonical=$(realpath -e -- "$daemon_override") || return 1
    if [ "$canonical" != "$daemon_override" ] || [ -L "$daemon_override" ] || [ ! -f "$daemon_override" ] || [ ! -x "$daemon_override" ]; then
        echo 'Daemon override must be a real executable using its exact canonical (no symlink) path.' >&2
        return 1
    fi
    actual=$(sha256sum -- "$daemon_override") || return 1
    actual=${actual%% *}
    if [ "$actual" != "${daemon_sha256,,}" ]; then
        echo 'Daemon SHA-256 mismatch; refusing to start.' >&2
        return 1
    fi
}
if [ -n "$daemon_override" ] || [ -n "$daemon_sha256" ]; then
    [ -n "$daemon_override" ] && [ -n "$daemon_sha256" ] || { usage; exit 64; }
    verify_override || exit 65
    daemon="$daemon_override"
fi
[ "$(id -u)" != 0 ] || { echo 'Run as your normal desktop user, not root.' >&2; exit 77; }
if [ -z "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ]; then
    echo 'No desktop display available; run from your desktop session.' >&2; exit 69
fi
umask 077
profile=$(mktemp -d /tmp/ltk-hub-trial.XXXXXXXX)
profile_identity=$(stat -c '%d:%i' -- "$profile")
daemon_pid=
hub_pid=
stop_child() {
    local pid="$1" job
    [ -n "$pid" ] || return 0
    # Only signal a live background job started by this shell.
    for job in $(jobs -pr); do
        if [ "$job" = "$pid" ]; then
            kill "$pid" 2>/dev/null || :
            break
        fi
    done
    for _ in {1..30}; do
        if ! jobs -pr | grep -Fxq "$pid"; then break; fi
        sleep .1
    done
    for job in $(jobs -pr); do
        if [ "$job" = "$pid" ]; then kill -KILL "$pid" 2>/dev/null || :; break; fi
    done
    wait "$pid" 2>/dev/null || :
}
cleanup() {
    local code=$?
    trap - EXIT INT TERM
    stop_child "$hub_pid"
    stop_child "$daemon_pid"
    if [ ! -d "$profile" ] || [ -L "$profile" ] || [ "$(stat -c '%d:%i' -- "$profile" 2>/dev/null || :)" != "$profile_identity" ]; then
        echo 'Trial directory identity changed; not deleting anything.' >&2
    elif "$keep"; then
        printf 'Trial data preserved: %s\n' "$profile"
        echo 'To reuse it deliberately, run the same candidate with --portable and that exact path; do not start a second daemon for the same profile.'
    else
        rm -rf -- "$profile"
        echo 'Temporary trial data removed.'
    fi
    exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
printf 'Private trial: %s\n' "$profile"
sha256sum -- "$bin/ltk-hub" "$daemon"
if [ -n "$daemon_override" ]; then
    echo "Using explicitly verified daemon override for the trial service; Hub sibling CLI binaries remain unchanged."
fi
mkdir -m 700 "$profile/config"
cat > "$profile/config/config.toml" <<'TOML'
schema_version = 3
[general]
language = "auto"
theme = "system"
log_level = "info"
allow_network = false
[search]
authorized_roots = []
enable_fulltext = false
[nearby]
enabled = false
[fonts]
enabled = false
[tray]
enabled = false
[modules."core.health"]
enabled = false
[modules."search.index"]
enabled = false
[modules."clipboard.manager"]
enabled = false
[modules."nearby.mta"]
enabled = false
[modules."fonts.manager"]
enabled = false
[modules."tray.enhanced"]
enabled = false
[modules."desktop.windows"]
enabled = false
[modules."input.gestures"]
enabled = false
[modules."image.tools"]
enabled = false
[modules."automation.engine"]
enabled = false
TOML
if [ -n "$daemon_override" ]; then verify_override || exit 65; fi
"$daemon" --portable "$profile" run >"$profile/daemon.log" 2>&1 &
daemon_pid=$!
ready=false
for _ in {1..60}; do
    kill -0 "$daemon_pid" 2>/dev/null || break
    if [ -S "$profile/runtime/daemon.sock" ] && "$daemon" --portable "$profile" ping > "$profile/ping.json" 2>/dev/null && grep -Eq '"kind"[[:space:]]*:[[:space:]]*"pong"' "$profile/ping.json"; then
        ready=true; break
    fi
    sleep .1
done
if ! "$ready"; then
    echo 'Private daemon did not become ready.' >&2
    tail -10 "$profile/daemon.log" >&2
    exit 70
fi
"$bin/ltk-hub" --portable "$profile" >"$profile/hub.log" 2>&1 &
hub_pid=$!
if wait "$hub_pid"; then
    hub_pid=
else
    code=$?
    hub_pid=
    tail -10 "$profile/hub.log" >&2
    exit "$code"
fi
