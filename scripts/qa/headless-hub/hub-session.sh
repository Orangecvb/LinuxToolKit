#!/bin/sh
set -eu
if [ "$1" = boot ]; then
    umask 077
    test "$(id -u)" != 0
    sha256sum /fixture/ltk-hub
    if [ "$2" = todo ]; then sha256sum /fixture/ltk-daemon; fi
    if { [ "$2" = clipboard ] || [ "$2" = image ]; }; then sha256sum /fixture/ltk-clipboard /fixture/ltk-daemon; fi
    # Keep all user and system buses inside this filesystem namespace.
    test -z "$(find /home -mindepth 1 -maxdepth 1 -print -quit)"
    test ! -e /run/user
    test ! -e /run/dbus
    test ! -e /tmp/.X11-unix
    test ! -e /dev/dri
    test "$(sed -n '3,$s/^ *\([^:]*\):.*/\1/p' /proc/net/dev)" = lo
    mkdir -p "$HOME" "$XDG_RUNTIME_DIR" /run/dbus
    printf 'fixture:x:%s:%s:fixture:/home/fixture:/bin/sh\n' "$(id -u)" "$(id -g)" >/etc/passwd
    printf 'fixture:x:%s:\n' "$(id -g)" >/etc/group
    dbus-uuidgen >/etc/machine-id
    printf '%s\n' '<fontconfig><dir>/usr/share/fonts</dir><cachedir>/home/fixture/.cache/fontconfig</cachedir></fontconfig>' >/etc/fixture-fonts.conf
    printf '%s\n' '<busconfig><type>system</type><listen>unix:path=/run/dbus/system_bus_socket</listen><policy context="default"><allow own="*"/><allow send_destination="*"/><allow receive_sender="*"/></policy></busconfig>' >/tmp/private-system-bus.conf
    dbus-daemon --config-file=/tmp/private-system-bus.conf --fork
    printf 'ISOLATION PASS: private home, no host sockets/GPU, loopback only\n'
    export WAYLAND_DISPLAY=fixture-display
    exec dbus-run-session -- /bin/sh /fixture/hub-session.sh run "$2"
fi
# Only the wrapper's fresh tmpfs namespaces may run a writable font case.
if [ "$2" = fonts ]; then
    test "$HOME" = /home/fixture
    test "$XDG_RUNTIME_DIR" = /run/fixture
    test "$GSETTINGS_BACKEND" = dconf
    test ! -e /run/user
    test ! -e /tmp/.X11-unix
    test ! -e /dev/dri
    test "$(sed -n '3,$s/^ *\([^:]*\):.*/\1/p' /proc/net/dev)" = lo
    for path in / /home /run /tmp; do
        test "$(findmnt -n -o FSTYPE --mountpoint "$path")" = tmpfs
    done
    test "$(find /home -mindepth 1 -maxdepth 1 -print)" = "$HOME"
    case "${DBUS_SESSION_BUS_ADDRESS:-}" in
        unix:path=/tmp/*|unix:abstract=/tmp/*) ;;
        *) echo 'not an isolated temporary session bus' >&2; exit 73;;
    esac
    test -S /run/dbus/system_bus_socket
    export XDG_CONFIG_HOME="$HOME/.config"
    export XDG_DATA_HOME="$HOME/.local/share"
    export XDG_STATE_HOME="$HOME/.local/state"
    export XDG_CACHE_HOME="$HOME/.cache"
    test ! -e "$XDG_CONFIG_HOME/dconf/user"
    test ! -e "$HOME/.fonts"
    test ! -e "$XDG_DATA_HOME/fonts"
    printf 'FONT WRITES GUARD PASS: temporary mounts and fresh private dconf; no user fonts\n'
fi
cleanup() {
    for file in /tmp/gnome-shell.log /tmp/hub.log /tmp/fixture-daemon.log; do
        if [ -s "$file" ]; then printf '\n==== %s ====\n' "$file"; tail -18 "$file"; fi
    done
}
trap cleanup EXIT
gnome-shell --headless --wayland --no-x11 --sm-disable --wayland-display fixture-display --virtual-monitor 1280x900 >/tmp/gnome-shell.log 2>&1 &
shell_pid=$!
for tries in $(seq 48); do
    kill -0 "$shell_pid" 2>/dev/null || exit 70
    if [ -S "$XDG_RUNTIME_DIR/fixture-display" ]; then break; fi
    sleep .25
done
test -S "$XDG_RUNTIME_DIR/fixture-display"
export WAYLAND_DISPLAY=fixture-display
gdbus call --session --dest org.a11y.Bus --object-path /org/a11y/bus --method org.a11y.Bus.GetAddress
gdbus call --session --dest org.a11y.Bus --object-path /org/a11y/bus --method org.freedesktop.DBus.Properties.Set org.a11y.Status IsEnabled "<true>"
gdbus call --session --dest org.a11y.Bus --object-path /org/a11y/bus --method org.freedesktop.DBus.Properties.Get org.a11y.Status IsEnabled
if { [ "$2" = clipboard ] || [ "$2" = image ]; }; then
    root="$HOME/portable"
    /fixture/ltk-daemon --portable "$root" run >/tmp/fixture-daemon.log 2>&1 &
    daemon_pid=$!
    socket="$root/runtime/daemon.sock"
    for tries in $(seq 48); do
        kill -0 "$daemon_pid" 2>/dev/null || { tail /tmp/fixture-daemon.log; exit 71; }
        if [ -S "$socket" ]; then break; fi
        sleep .25
    done
    test -S "$socket" || { tail /tmp/fixture-daemon.log; exit 72; }
    /fixture/ltk-daemon --portable "$root" start-module core.health
    /fixture/ltk-daemon --portable "$root" start-module clipboard.manager
    /fixture/ltk-clipboard --daemon-socket "$socket" record-text "fixture-hub-history-127"
    /fixture/ltk-clipboard --daemon-socket "$socket" list fixture-hub-history-127 >/tmp/fixture-clipboard.json
    grep -F fixture-hub-history-127 /tmp/fixture-clipboard.json
    if [ "$2" = image ]; then
        python3 -c 'import struct,zlib;chunk=lambda t,d: struct.pack(">I",len(d))+t+d+struct.pack(">I",zlib.crc32(t+d)); data=bytes([0,255,0,0,255,0,255,0,255,0,0,0,255,255,255,255,255,255]); open("/tmp/fixture.png","wb").write(b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",2,2,8,6,0,0,0))+chunk(b"IDAT",zlib.compress(data))+chunk(b"IEND",b""))'
        /fixture/ltk-clipboard --daemon-socket "$socket" record-image /tmp/fixture.png --mime image/png
    fi
fi
if [ "$2" = todo ]; then
    /fixture/ltk-daemon --portable "$HOME/portable" todo add "fixture-seeded-todo-381"
    /fixture/ltk-daemon --portable "$HOME/portable" todo add "fixture-recurring-todo-383" --due 2030-01-01T00:00:00+00:00 --repeat daily:1
    /fixture/ltk-daemon --portable "$HOME/portable" todo list >/tmp/fixture-todos.json
    grep -F fixture-seeded-todo-381 /tmp/fixture-todos.json
fi
if [ "$2" = fonts ]; then
    mkdir -p "$XDG_CONFIG_HOME/linuxtoolkit"
    printf 'schema_version = 3\n[fonts]\nenabled = true\n' > "$XDG_CONFIG_HOME/linuxtoolkit/config.toml"
    test "$(fc-match -f '%{family}' "DejaVu Sans")" = 'DejaVu Sans'
    gsettings set org.gnome.desktop.interface font-name "'DejaVu Sans 11'"
    gsettings get org.gnome.desktop.interface font-name
    /fixture/ltk-hub --tab 0 >/tmp/hub.log 2>&1 &
else
    /fixture/ltk-hub --portable "$HOME/portable" --tab 0 >/tmp/hub.log 2>&1 &
fi
hub_pid=$!
/usr/bin/python3 /fixture/hub-a11y.py "$hub_pid" "$2"
kill -0 "$hub_pid"
kill -0 "$shell_pid"
printf 'PRODUCT PROCESS AND PRIVATE COMPOSITOR ALIVE\n'
