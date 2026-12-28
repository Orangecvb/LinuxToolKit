// SPDX-License-Identifier: GPL-3.0-only
import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import St from 'gi://St';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

const ICON_LIMIT = 20 * 1024;
const ITEM_LIMIT = 64;
const MENU_LIMIT = 128 * 1024;
const FALLBACK = 'application-x-executable-symbolic';

function safeIcon(png) {
    if (png.length < 24 || png.length > ICON_LIMIT ||
        ![137, 80, 78, 71, 13, 10, 26, 10].every((byte, index) => png[index] === byte))
        return null;
    const edge = index => png[index] * 16777216 + png[index + 1] * 65536 +
        png[index + 2] * 256 + png[index + 3];
    const width = edge(16);
    const height = edge(20);
    return width > 0 && width <= 64 && height > 0 && height <= 64
        ? new GLib.Bytes(png) : null;
}

export class BoundedTray {
    constructor(call, detach) {
        this._call = call;
        this._detach = detach;
        this._records = new Map();
        this._alive = true;
        this._cursor = 0;
        this._attached = this._call('TrayAttach', '(b)', [true]);
        this._attached.then(() => this._refresh()).catch(error => {
            if (this._alive)
                Main.notifyError('LinuxToolKit tray', error.message);
        });
        this._timer = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 1300, () => {
            this._refresh();
            return GLib.SOURCE_CONTINUE;
        });
    }

    async _refresh() {
        if (!this._alive || this._refreshing)
            return;
        this._refreshing = true;
        try {
            const [items] = await this._call('TrayEntries');
            if (!this._alive)
                return;
            const entries = items.slice(0, ITEM_LIMIT);
            const active = new Map(entries);
            for (const [id, record] of this._records) {
                if (active.get(id) !== record.key[1])
                    this._remove(id, record);
            }

            // Refresh at most four items in parallel. Cycle through live items so
            // an unresponsive app cannot monopolize slots ahead of healthy apps.
            const pending = [];
            for (let i = 0; i < Math.min(entries.length, 4); i++) {
                const key = entries[(this._cursor + i) % entries.length];
                pending.push(this._refreshIcon(key));
            }
            this._cursor = entries.length ? (this._cursor + 4) % entries.length : 0;
            await Promise.all(pending);
        } catch (error) {
            if (this._alive && !this._failed) {
                this._failed = true;
                Main.notifyError('LinuxToolKit tray', error.message);
            }
        } finally {
            this._refreshing = false;
        }
    }

    async _refreshIcon(key) {
        let payload = ['', 'Tray application', '', [], false];
        try {
            const response = await this._call('TrayIcon', '((ss))', [key]);
            payload = Array.isArray(response[0]) ? response[0] : response;
        } catch {
            // Keep an accessible fallback if the app is slow or its icon is invalid.
        }
        if (!this._alive)
            return;
        const [appId, label, theme, png, passive] = payload;
        let record = this._records.get(key[0]);
        if (!record)
            record = this._add(key, appId, label);
        record.button.visible = !passive;
        if (record.label !== label) {
            record.button.set_accessible_name(label);
            record.label = label;
        }
        const name = /^[a-zA-Z0-9_.-]{1,128}$/.test(theme) ? theme : FALLBACK;
        const bytes = safeIcon(png);
        if (bytes && record.bytes?.equal(bytes))
            return;
        if (!bytes && !record.bytes && record.theme === name)
            return;
        record.bytes = bytes;
        record.theme = name;
        record.icon.gicon = bytes ? new Gio.BytesIcon({bytes}) : new Gio.ThemedIcon({name});
        // TrayLayer applies style overrides against the latest accepted icon.
        record.button.ltkOriginalIcon = record.icon.gicon;
        record.button.emit('menu-set');
    }

    _add(key, appId, label) {
        const button = new PanelMenu.Button(0.5, label);
        const icon = new St.Icon({icon_name: FALLBACK, icon_size: 16});
        button.add_child(icon);
        button.icon = icon;
        const identity = (appId || key[0]).trim();
        button.ltkTrayKey = new GLib.Variant('s', identity).get_size() <= 193
            ? identity : `sha256:${GLib.compute_checksum_for_string(GLib.ChecksumType.SHA256, identity, -1)}`;
        button.ltkOriginalIcon = icon.gicon;
        const record = {key, button, icon, epoch: 0, label, theme: FALLBACK, bytes: null};
        button.ltkTrayAction = (action, coords, detail = 0) => this._action(key, action, coords, detail);
        button.menu.addAction('Loading…', () => {}).setSensitive(false);
        button.menu.connect('open-state-changed', (_menu, open) => {
            if (open)
                this._menu(record);
            else
                record.epoch++;
        });
        button.connect('scroll-event', (_actor, event) => {
            const now = GLib.get_monotonic_time();
            if (record.scrollAt && now - record.scrollAt < 120_000)
                return Clutter.EVENT_STOP;
            record.scrollAt = now;
            const direction = event.get_scroll_direction();
            const values = {
                [Clutter.ScrollDirection.UP]: [0, 120],
                [Clutter.ScrollDirection.DOWN]: [0, -120],
                [Clutter.ScrollDirection.LEFT]: [1, -120],
                [Clutter.ScrollDirection.RIGHT]: [1, 120],
            };
            const [x, y] = direction === Clutter.ScrollDirection.SMOOTH ? event.get_scroll_delta() : [0, 0];
            const [axis, delta] = values[direction] ?? (Math.abs(x) > Math.abs(y)
                ? [1, Math.sign(x) * 120] : [0, -Math.sign(y) * 120]);
            if (delta)
                this._action(key, 'scroll', [axis, 0], delta).catch(() => {});
            return Clutter.EVENT_STOP;
        });
        button.connect('button-press-event', (_actor, event) => {
            if (event.get_button() !== 2)
                return Clutter.EVENT_PROPAGATE;
            this._action(key, 'secondary_activate', event.get_coords().map(Math.round))
                .catch(() => Main.notifyError('LinuxToolKit tray', 'This app does not support secondary activation.'));
            return Clutter.EVENT_STOP;
        });
        Main.panel.addToStatusArea(`linuxtoolkit-sni-${GLib.uuid_string_random()}`, button);
        this._records.set(key[0], record);
        return record;
    }

    _action(key, action, coords = [0, 0], detail = 0) {
        return this._call('TrayAction', '((ss)s(iii))', [key, action, [...coords, detail]]);
    }

    async _menu(record) {
        const serial = ++record.epoch;
        const menu = record.button.menu;
        menu.removeAll();
        menu.addAction('Loading…', () => {}).setSensitive(false);
        let entries = null;
        try {
            const [payload] = await this._call('TrayMenu', '((ss))', [record.key]);
            if (payload.length <= MENU_LIMIT)
                entries = JSON.parse(payload);
        } catch {
            // Menus can be absent or exceed a limit.
        }
        if (!this._alive || record.epoch !== serial || !menu.isOpen)
            return;
        menu.removeAll();
        if (Array.isArray(entries) && entries.length) {
            this._renderEntries(menu, entries, record.key, 1, {remaining: 95});
        }
        if (!menu.numMenuItems) {
            menu.addAction('Menu unavailable', () => {}).setSensitive(false);
            menu.addAction('Open application', () => this._action(record.key, 'activate').catch(() =>
                Main.notifyError('LinuxToolKit tray', 'This app does not support activation.')));
        }
    }

    _renderEntries(menu, entries, key, depth, budget) {
        if (depth > 2)
            return;
        for (const entry of entries) {
            if (budget.remaining-- <= 0)
                return;
            if (!entry.visible)
                continue;
            if (entry.label_type === 'separator') {
                menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
            } else if (Array.isArray(entry.children) && entry.children.length) {
                const submenu = new PopupMenu.PopupSubMenuMenuItem(String(entry.label ?? '').slice(0, 256));
                this._renderEntries(submenu.menu, entry.children, key, depth + 1, budget);
                menu.addMenuItem(submenu);
                submenu.setSensitive(entry.enabled);
            } else if (Number.isInteger(entry.id)) {
                const row = menu.addAction(String(entry.label ?? '').slice(0, 256), () =>
                    this._action(key, 'menu-click', [0, 0], entry.id).catch(() =>
                        Main.notifyError('LinuxToolKit tray', 'This menu item is no longer available.')));
                if (entry.toggle_state === 1)
                    row.setOrnament(PopupMenu.Ornament.CHECK);
                row.setSensitive(entry.enabled);
            }
        }
    }

    _remove(id, record) {
        this._records.delete(id);
        record.epoch++;
        record.button.destroy();
    }

    destroy() {
        this._alive = false;
        GLib.Source.remove(this._timer);
        for (const [id, record] of this._records)
            this._remove(id, record);
        this._attached.finally(() => this._detach()).catch(() => {});
    }
}
