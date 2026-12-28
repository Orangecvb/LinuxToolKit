#!/bin/sh
set -eu
[ "$#" = 2 ] || [ "$#" = 3 ] || [ "$#" = 4 ] || { echo 'usage: sh hub-headless.sh /absolute/hub tree|assert|functions|fonts OR /absolute/hub clipboard|image /absolute/clipboard /absolute/daemon OR /absolute/hub todo /absolute/daemon' >&2; exit 64; }
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
hub=$(realpath -e -- "$1")
mode=$2
[ -x "$hub" ]
sha256sum "$hub"
case "$mode" in
    tree|assert|functions|fonts) [ "$#" = 2 ] || exit 64; set -- ;;
    todo)
        [ "$#" = 3 ] || exit 64
        daemon=$(realpath -e -- "$3")
        [ -x "$daemon" ]
        sha256sum "$daemon"
        set -- --ro-bind "$daemon" /fixture/ltk-daemon
        ;;
    clipboard|image)
        [ "$#" = 4 ] || exit 64
        clip=$(realpath -e -- "$3")
        daemon=$(realpath -e -- "$4")
        [ -x "$clip" ] && [ -x "$daemon" ]
        sha256sum "$clip" "$daemon"
        set -- --ro-bind "$clip" /fixture/ltk-clipboard --ro-bind "$daemon" /fixture/ltk-daemon
        ;;
    *) exit 64 ;;
esac
backend=memory
[ "$mode" != fonts ] || backend=dconf
timeout -k 5s 70s bwrap --unshare-all --die-with-parent --new-session --clearenv --tmpfs / --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev --tmpfs /run --tmpfs /home --tmpfs /tmp --dir /etc --dir /sys --dir /var/lib/dbus --dir /fixture --ro-bind "$hub" /fixture/ltk-hub --ro-bind "$here/hub-session.sh" /fixture/hub-session.sh --ro-bind "$here/hub-a11y.py" /fixture/hub-a11y.py --setenv PATH /usr/bin --setenv HOME /home/fixture --setenv XDG_RUNTIME_DIR /run/fixture --setenv XDG_DATA_DIRS /usr/share --setenv GSETTINGS_BACKEND "$backend" --setenv LANG C.UTF-8 --setenv LIBGL_ALWAYS_SOFTWARE 1 --setenv GALLIUM_DRIVER llvmpipe --setenv XDG_SESSION_TYPE wayland --setenv XDG_CURRENT_DESKTOP GNOME --setenv FONTCONFIG_FILE /etc/fixture-fonts.conf --setenv SLINT_BACKEND winit-software --setenv GTK_A11Y atspi "$@" -- /bin/sh /fixture/hub-session.sh boot "$mode"
