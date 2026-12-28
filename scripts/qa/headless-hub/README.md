# Real Hub smoke test in an isolated Wayland session

This developer fixture runs the actual LinuxToolKit Hub executable on a
software-rendered, headless GNOME virtual monitor. It invokes visible Slint
buttons over AT-SPI, rather than calling application callbacks or loading a
test-only window.

## Prerequisites

Use a normal non-root developer account on a Linux host providing Bubblewrap
with user namespace support, GNOME Shell with headless Wayland support, a Mesa
software renderer, D-Bus, AT-SPI, Python 3, and PyGObject with the Atspi
typelib. The script does not install anything, start a host compositor or
offer a fallback to the current desktop. Build your chosen candidate
before invoking the fixture.

## Usage

From this directory:

```sh
sh hub-headless.sh /absolute/path/to/ltk-hub tree
sh hub-headless.sh /absolute/path/to/ltk-hub assert
sh hub-headless.sh /absolute/path/to/ltk-hub functions
sh hub-headless.sh /absolute/path/to/ltk-hub fonts
sh hub-headless.sh /absolute/path/to/ltk-hub clipboard /absolute/path/to/ltk-clipboard /absolute/path/to/ltk-daemon
sh hub-headless.sh /absolute/path/to/ltk-hub image /absolute/path/to/ltk-clipboard /absolute/path/to/ltk-daemon
sh hub-headless.sh /absolute/path/to/ltk-hub todo /absolute/path/to/ltk-daemon
```

All executable paths should correspond to the same source revision. The
fixture prints their SHA-256 values. Save the command, exact code revision
and output together when using it as release evidence.

- `tree` prints the live window's accessible tree for diagnostic use.
- `assert` exercises nine navigation actions in one actual Hub window and
  checks that each distinct page marker appears and the preceding one is gone.
- `functions` saves private portable settings and creates a new parsable
  JSON backup manifest via visible controls.
- `fonts` opts into actual GNOME settings writes only within the fresh
  private tmpfs/dconf/session-bus fixture. It selects the public installed
  DejaVu Sans baseline in the private database, checks the Hub read,
  resizes from 11 to 13, verifies the real GSettings and refreshed UI,
  then undoes and compares complete related schemas with the baseline.
  It does not change the font family, touch the host session or import
  fonts. The guard rejects non-isolated execution.
- `clipboard` starts a private daemon, inserts and verifies one known text
  entry via the real CLI, then expects Hub Refresh to show that same entry.
  It then toggles favorites and private mode, and moves the entry to the
  recycle bin, verifying each change through the CLI. A missing entry or a
  failure setting up the private daemon fails the case.

- `image` tests the completely private headless GNOME configuration with
  a synthetic text item and four-color PNG. It verifies the daemon's
  bounded RGBA thumbnail pixels and the Hub's preview presence and expiry.
  Its copy cases expect an honest unavailable-backend response in this
  deliberately unsupported fixture; they do NOT validate actual system
  clipboard writes. It also checks privacy, sensitive-capture and recycle
  guards. Do not claim positive copy acceptance from this mode.
- `todo` creates a disposable ordinary and recurring item through the
  real daemon CLI, then uses the actual Hub to view, complete, enter a title,
  add, and complete a second ordinary item. CLI readback verifies state,
  the recurring item remains open, direct deletion is absent, and invalid
  input is rejected without changes. No reminder, systemd or workflow
  execution is requested.

The temporary mounts hold all test data. The fixture binds test scripts and
binaries read-only, gives the test private session and system D-Bus sockets,
hides host user directories and host display sockets, and requires an
isolated network namespace with loopback only. The isolated PID namespace
and timeout bound all test processes.

This does not cover physical input devices, production packaging or installs,
real user clipboard monitoring, clipboard data capture via Wayland/X11,
visual/pixel layout quality, F09 real host desktop font synchronization, the GNOME
tray extension, KDE, X11, or long-run stability.
