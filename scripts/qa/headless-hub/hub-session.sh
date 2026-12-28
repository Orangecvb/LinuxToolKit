#!/bin/sh
set -eu
if [ "$1" = boot ]; then
    umask 077
    test "$(id -u)" != 0
    sha256sum /fixture/ltk-hub
    if [ "$2" = todo ]; then sha256sum /fixture/ltk-daemon; fi
    if [ "$2" = clipboard ]; then sha256sum /fixture/ltk-clipboard /fixture/ltk-daemon; fi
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
if [ "$2" = clipboard ]; then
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
fi
if [ "$2" = todo ]; then
    /fixture/ltk-daemon --portable "$HOME/portable" todo add "fixture-seeded-todo-381"
    /fixture/ltk-daemon --portable "$HOME/portable" todo add "fixture-recurring-todo-383" --due 2030-01-01T00:00:00+00:00 --repeat daily:1
    /fixture/ltk-daemon --portable "$HOME/portable" todo list >/tmp/fixture-todos.json
    grep -F fixture-seeded-todo-381 /tmp/fixture-todos.json
fi
/fixture/ltk-hub --portable "$HOME/portable" --tab 0 >/tmp/hub.log 2>&1 &
hub_pid=$!
/usr/bin/python3 /fixture/hub-a11y.py "$hub_pid" "$2"
kill -0 "$hub_pid"
kill -0 "$shell_pid"
printf 'PRODUCT PROCESS AND PRIVATE COMPOSITOR ALIVE\n'
