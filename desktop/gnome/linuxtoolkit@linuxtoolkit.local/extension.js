// SPDX-License-Identifier: GPL-3.0-only
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Meta from 'gi://Meta';
import Shell from 'gi://Shell';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import {DesktopIntegration} from './desktop.js';

const PATH = '/org/linuxtoolkit/Window';
const INTERFACE = `
<node>
  <interface name="org.linuxtoolkit.Window1">
    <method name="Status">
      <arg type="u" name="activeWorkspace" direction="out"/>
      <arg type="u" name="workspaceCount" direction="out"/>
    </method>
    <method name="Apply">
      <arg type="s" name="action" direction="in"/>
      <arg type="au" name="parameters" direction="in"/>
    </method>
    <method name="Bind">
      <arg type="s" name="accelerator" direction="in"/>
      <arg type="s" name="action" direction="in"/>
      <arg type="au" name="parameters" direction="in"/>
    </method>
    <method name="Unbind">
      <arg type="s" name="accelerator" direction="in"/>
    </method>
  </interface>
</node>`;

const MAX_SHORTCUTS = 32;
const ERROR_PREFIX = 'org.linuxtoolkit.Window1.Error';

class WindowError extends Error {
    constructor(code, message) {
        super(message);
        this.code = code;
    }
}

function guardSession() {
    if (Main.sessionMode.isLocked || Main.sessionMode.isGreeter)
        throw new WindowError('AccessDenied', 'Unlock the desktop before using window management.');
}

function validateAction(action, parameters) {
    if (action === 'tile') {
        const [left, top, right, bottom] = parameters;
        if (parameters.length === 4 && left < right && top < bottom && right <= 2 && bottom <= 2)
            return;
    } else if ((action === 'switch' || action === 'move') &&
               parameters.length === 1 && parameters[0] > 0) {
        return;
    }
    throw new WindowError('InvalidAction', 'Unknown action or invalid window parameters.');
}

function focusedWindow() {
    const window = global.display.get_focus_window();
    if (!window || window.get_window_type() !== Meta.WindowType.NORMAL)
        throw new WindowError('Unavailable', 'Focus a regular application window first.');
    return window;
}

function apply(action, parameters) {
    guardSession();
    if (Main.overview.visible)
        throw new WindowError('Unavailable', 'Exit the Activities overview first.');

    if (action === 'tile') {
        const window = focusedWindow();
        if (window.is_fullscreen() || !window.allows_move() || !window.allows_resize())
            throw new WindowError('Unavailable', 'The focused window cannot be tiled.');

        const [left, top, right, bottom] = parameters;
        const area = window.get_work_area_current_monitor();
        const x0 = Math.floor(area.width * left / 2);
        const x1 = Math.floor(area.width * right / 2);
        const y0 = Math.floor(area.height * top / 2);
        const y1 = Math.floor(area.height * bottom / 2);
        if (x1 <= x0 || y1 <= y0)
            throw new WindowError('Unavailable', 'The monitor has no usable work area.');

        const maximized = window.get_maximized();
        if (maximized)
            window.unmaximize(maximized);
        window.move_resize_frame(true, area.x + x0, area.y + y0, x1 - x0, y1 - y0);
        return;
    }

    const manager = global.workspace_manager;
    const [index] = parameters;
    if (index > manager.get_n_workspaces())
        throw new WindowError('InvalidWorkspace', 'The destination workspace does not exist.');
    const workspace = manager.get_workspace_by_index(index - 1);
    if (action === 'switch') {
        workspace.activate(global.get_current_time());
        return;
    }
    const window = focusedWindow();
    if (window.is_on_all_workspaces())
        throw new WindowError('Unavailable', 'The focused window is visible on every workspace.');
    window.change_workspace(workspace);
}

export default class LinuxToolKitBridge extends Extension {
    enable() {
        if (!Meta.is_wayland_compositor())
            throw new Error('LinuxToolKit requires GNOME Shell on Wayland.');

        this._shortcuts = new Map();
        this._actions = new Map();
        this._signal = global.display.connect('accelerator-activated', (_display, id) => {
            const shortcut = this._actions.get(id);
            if (!shortcut)
                return;
            try {
                apply(shortcut.action, shortcut.parameters);
            } catch (error) {
                if (error.code !== 'AccessDenied')
                    Main.notifyError('LinuxToolKit', error.message);
            }
        });
        try {
            this._export = Gio.DBusExportedObject.wrapJSObject(INTERFACE, this);
            this._export.export(Gio.DBus.session, PATH);
            this._desktop = new DesktopIntegration(apply);
        } catch (error) {
            this.disable();
            throw error;
        }
    }

    disable() {
        this._desktop?.destroy();
        this._desktop = null;
        this._export?.unexport();
        this._export = null;
        if (this._signal) {
            global.display.disconnect(this._signal);
            this._signal = 0;
        }
        for (const accelerator of this._shortcuts?.keys() ?? [])
            this._release(accelerator);
    }

    StatusAsync(_args, invocation) {
        this._respond(invocation, () => {
            const manager = global.workspace_manager;
            return new GLib.Variant('(uu)', [
                manager.get_active_workspace_index() + 1,
                manager.get_n_workspaces(),
            ]);
        });
    }

    ApplyAsync([action, parameters], invocation) {
        this._respond(invocation, () => {
            validateAction(action, parameters);
            apply(action, parameters);
        });
    }

    BindAsync([accelerator, action, parameters], invocation) {
        this._respond(invocation, () => {
            validateAction(action, parameters);
            const parts = accelerator.match(/^((?:<[A-Za-z]+>)+)([A-Za-z0-9_]+)$/);
            if (accelerator.length > 128 || !parts || !/<(?:super|alt|control|ctrl|primary)>/i.test(parts[1]))
                throw new WindowError('InvalidShortcut', 'Supply a modified GNOME accelerator.');
            const existing = this._shortcuts.get(accelerator);
            if (existing) {
                if (existing.action === action && existing.parameters.join() === parameters.join())
                    return;
                throw new WindowError('ShortcutConflict', 'Release this shortcut before changing its action.');
            }
            if (this._shortcuts.size >= MAX_SHORTCUTS)
                throw new WindowError('ShortcutLimit', 'Release a shortcut before adding another.');

            const id = global.display.grab_accelerator(accelerator, Meta.KeyBindingFlags.IGNORE_AUTOREPEAT);
            if (id === Meta.KeyBindingAction.NONE)
                throw new WindowError('ShortcutConflict', 'GNOME rejected this accelerator or it is already in use.');
            try {
                Main.wm.allowKeybinding(Meta.external_binding_name_for_action(id), Shell.ActionMode.NORMAL);
            } catch (error) {
                global.display.ungrab_accelerator(id);
                throw error;
            }
            const shortcut = {id, action, parameters};
            this._shortcuts.set(accelerator, shortcut);
            this._actions.set(id, shortcut);
        });
    }

    UnbindAsync([accelerator], invocation) {
        this._respond(invocation, () => this._release(accelerator));
    }

    _release(accelerator) {
        const shortcut = this._shortcuts.get(accelerator);
        if (!shortcut)
            return;
        const {id} = shortcut;
        Main.wm.allowKeybinding(Meta.external_binding_name_for_action(id), Shell.ActionMode.NONE);
        global.display.ungrab_accelerator(id);
        this._shortcuts.delete(accelerator);
        this._actions.delete(id);
    }

    _respond(invocation, callback) {
        try {
            guardSession();
            invocation.return_value(callback() ?? null);
        } catch (error) {
            if (!(error instanceof WindowError))
                logError(error, 'LinuxToolKit window bridge');
            const code = error instanceof WindowError ? error.code : 'Failed';
            const message = error instanceof WindowError ? error.message : 'Window bridge operation failed.';
            invocation.return_dbus_error(`${ERROR_PREFIX}.${code}`, message);
        }
    }
}
