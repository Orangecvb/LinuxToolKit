// SPDX-License-Identifier: GPL-3.0-only
import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Shell from 'gi://Shell';
import St from 'gi://St';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as MessageTray from 'resource:///org/gnome/shell/ui/messageTray.js';
import * as Dialog from 'resource:///org/gnome/shell/ui/dialog.js';
import * as ModalDialog from 'resource:///org/gnome/shell/ui/modalDialog.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

const MAX_ICONS = 64;
const REGIONS = {panel: 'Show in top bar', overflow: 'Move to overflow', hidden: 'Hide'};
const TRAY_GESTURES = {
    click: 'Click',
    double_click: 'Double click',
    long_press: 'Long press',
    middle_click: 'Middle click',
    scroll: 'Scroll',
};
const TRAY_ACTIONS = {
    '': 'Default',
    activate: 'Activate',
    menu: 'Open menu',
    secondary_activate: 'Secondary activation',
    context_menu: 'Context menu',
    ignore: 'Do nothing',
};

function unlocked() {
    return !Main.sessionMode.isLocked && !Main.sessionMode.isGreeter;
}

function reparent(actor, parent, index = -1) {
    const previous = actor.get_parent();
    if (previous === parent) {
        if (index !== -1 && parent.get_children()[index] !== actor)
            parent.set_child_at_index(actor, index);
        return;
    }
    previous?.remove_child(actor);
    if (index === -1)
        parent.add_child(actor);
    else
        parent.insert_child_at_index(actor, Math.min(index, parent.get_n_children()));
}

function stableId(role, actor) {
    const value = actor._indicator?.id;
    const id = typeof value === 'string' ? value.slice(0, 1024).trim().replace(/[\x00-\x1f\x7f-\x9f]/g, '') : '';
    const proxy = actor._indicator?._proxy;
    const bus = proxy?.g_name;
    if (id) {
        // A static well-known name can distinguish independently named instances.
        // Process/session names cannot be used to restore a particular instance.
        const stableBus = typeof bus === 'string' && /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/.test(bus)
            && !/(?:^|\.)StatusNotifierItem(?:[.-]|$)/i.test(bus);
        const path = proxy?.g_object_path;
        const distinctPath = typeof path === 'string' && path !== '/StatusNotifierItem'
            && path !== '/' && /^\/(?:[A-Za-z0-9_]+\/?)+$/.test(path);
        const key = stableBus ? `${id}@${bus}${distinctPath ? path : ''}` : id;
        return new GLib.Variant('s', key).get_size() <= 193
            ? key
            : `sha256:${GLib.compute_checksum_for_string(GLib.ChecksumType.SHA256, key, -1)}`;
    }
    return role.replace(/^appindicator-(:[\d.]+@)?/, '').slice(0, 48);
}

export class TrayLayer {
    constructor(settings, call, bounded = false) {
        this._settings = settings;
        this._call = call;
        this._prefix = bounded ? 'linuxtoolkit-sni-' : 'appindicator-';
        this._records = new Map();
        this._rows = [];
        this._panelBoxes = [Main.panel._leftBox, Main.panel._centerBox, Main.panel._rightBox];
        this._connections = [];
        this._alive = true;
        this._requests = new Set();

        this._button = new PanelMenu.Button(0.5, 'LinuxToolKit tray');
        this._overflowMenus = new PopupMenu.PopupMenuManager(this._button);
        this._button.add_child(new St.Icon({
            icon_name: 'view-more-symbolic', style_class: 'system-status-icon',
        }));
        const overflowSection = new PopupMenu.PopupMenuSection();
        this._overflow = new St.BoxLayout({vertical: true, reactive: true});
        this._hidden = new St.Widget({visible: false});
        overflowSection.actor.add_child(this._overflow);
        overflowSection.actor.add_child(this._hidden);
        this._button.menu.addMenuItem(overflowSection);
        this._launchers = [
            ['org.linuxtoolkit.Hub.desktop', 'Open LinuxToolKit', 'preferences-system-symbolic'],
            ['org.linuxtoolkit.FontSettings.desktop', '字体设置…', 'preferences-desktop-font-symbolic'],
        ].map(([id, label, icon]) => {
            const app = () => Shell.AppSystem.get_default().lookup_app(id);
            const item = this._button.menu.addAction(label, () => {
                if (!unlocked())
                    return;
                try {
                    app()?.activate();
                } catch (error) {
                    Main.notifyError('LinuxToolKit', error.message);
                }
            }, icon);
            item.visible = Boolean(app());
            return {app, item};
        });
        this._manage = new PopupMenu.PopupSubMenuMenuItem('Manage tray icons');
        this._button.menu.addMenuItem(this._manage);
        this._buildManagement();
        this._nearby = new PopupMenu.PopupSubMenuMenuItem('Nearby sharing');
        this._nearby.menu.addAction('Off · built-in phone sharing unavailable', null, null).setSensitive(false);
        this._button.menu.addMenuItem(this._nearby);
        this._connections.push([this._nearby.menu, this._nearby.menu.connect('open-state-changed',
            (_menu, open) => {
                if (open) {
                    this._stopNearbyTimer();
                    this._nearbyRendered = null;
                    this._updateNearby();
                    this._nearbyTimer = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 1000, () => {
                        this._updateNearby();
                        return GLib.SOURCE_CONTINUE;
                    });
                } else {
                    this._stopNearbyTimer();
                }
            })]);
        this._connections.push([Main.sessionMode, Main.sessionMode.connect('updated', () => {
            if (!unlocked()) {
                this._stopNearbyTimer();
                this._dismissNearbySelectionNotice();
                this._nearbyDialog?.close();
                this._finishDrag();
                for (const record of this._records.values())
                    this._cancelTimers(record);
            }
        })]);
        this._connections.push([this._manage.menu, this._manage.menu.connect('open-state-changed',
            (_menu, open) => { if (open) this._buildManagement(); })]);
        this._connections.push([this._button.menu, this._button.menu.connect('open-state-changed',
            (_menu, open) => {
                if (open) {
                    for (const {app, item} of this._launchers)
                        item.visible = Boolean(app());
                    this._reloadLayout();
                } else {
                    this._overflowMenus.activeMenu?.close();
                }
            })]);
        Main.panel.addToStatusArea('linuxtoolkit-tray', this._button);
        for (const box of this._panelBoxes) {
            this._connections.push([box, box.connect('child-added', (_box, child) => {
                for (const record of this._records.values()) {
                    if (record.actor.container === child && record.parent !== box) {
                        record.parent = box;
                        record.index = box.get_children().indexOf(child);
                        break;
                    }
                }
                this._schedule();
            })]);
            this._connections.push([box, box.connect('child-removed', () => this._schedule())]);
        }
        this._schedule();
    }

    _stopNearbyTimer() {
        if (this._nearbyTimer) {
            GLib.source_remove(this._nearbyTimer);
            this._nearbyTimer = 0;
        }
    }

    async _reloadLayout() {
        if (!this._alive || !unlocked() || this._saving || this._reloading)
            return;
        this._reloading = true;
        try {
            const [settings] = await this._call('Settings');
            this.refresh(settings);
        } catch (error) {
            if (this._alive && unlocked())
                Main.notifyError('LinuxToolKit tray', error.message);
        } finally {
            this._reloading = false;
        }
    }

    async _updateNearby() {
        if (this._nearbyReading)
            return;
        this._nearbyReading = true;
        try {
            this.updateNearby((await this._call('Nearby'))[0]);
        } catch {
            return;
        } finally {
            this._nearbyReading = false;
        }
    }

    updateNearby(serialized) {
        if (!this._alive || typeof serialized !== 'string' || serialized.length > 32768)
            return;
        let status;
        try {
            status = JSON.parse(serialized);
        } catch {
            return;
        }
        if (status.outbound) {
            this._updateOutbound(status, serialized);
            return;
        }
        const unlocked = !Main.sessionMode.isLocked && !Main.sessionMode.isGreeter;
        const requests = Array.isArray(status.requests) ? status.requests.slice(0, 16) : [];
        const activeIds = new Set(requests.map(request => request.id));
        if (this._nearbyDialog && this._nearbyDialogRequestId && !activeIds.has(this._nearbyDialogRequestId)) {
            this._nearbyDialog.close();
        }
        if (unlocked) {
            for (const request of requests) {
                if (!this._requests.has(request.id) && this._confirmNearbyReceive(request)) {
                    this._requests.add(request.id);
                    if (status.notifications) {
                        const sizeText = typeof request.bytes === 'number' ? GLib.format_size(request.bytes) : '';
                        const countText = request.count ? `${request.count} file(s)` : '';
                        Main.notify('Nearby sharing',
                            `Incoming request from ${String(request.device ?? '').slice(0, 64)} (${[countText, sizeText].filter(Boolean).join(', ')})`);
                    }
                }
            }
        }
        for (const oldId of [...this._requests]) {
            if (!activeIds.has(oldId))
                this._requests.delete(oldId);
        }
        const batch = status.batch;
        this._updateNearbySelectionNotice(status);
        if (unlocked && status.notifications && status.result && !this._nearbyResult)
            Main.notify('LinuxToolKit nearby sharing', status.result.message);
        this._nearbyResult = status.result;
        if (!this._nearby.menu.isOpen)
            return;
        if (this._nearbyRendered === serialized)
            return;
        this._nearbyRendered = serialized;
        this._nearby.menu.removeAll();
        const note = text => this._nearby.menu.addAction(text, null, null).setSensitive(false);
        const state = status.available
            ? (status.visible ? 'Visible to nearby devices' : 'Visibility off')
            : 'Off · built-in phone sharing unavailable';
        note(state);
        if (!status.available)
            return;
        const command = (action, id = '') => () => this._nearbyCommand('NearbyCommand', [action, id]);
        if (status.phase) {
            const speed = typeof status.speed_bps === 'number' && status.speed_bps > 0
                ? ` · ${GLib.format_size(status.speed_bps)}/s` : '';
            const eta = typeof status.eta_secs === 'number' && status.eta_secs > 0
                ? ` · ETA ${status.eta_secs}s` : '';
            const radio = status.radio;
            const bandInfo = radio && radio.frequency_mhz
                ? ` · ${radio.band ?? (radio.frequency_mhz >= 5000 ? '5 GHz' : '2.4 GHz')} Ch ${radio.channel ?? '?'}${radio.width_mhz ? ` (${radio.width_mhz}MHz)` : ''}`
                : '';
            const netKept = radio
                ? (radio.keep_network ? ' · Keep-network mode' : ' · Temporary Wi-Fi switch')
                : '';
            const label = status.phase === 'waiting_for_phone' && status.progress !== null
                ? `Sending · ${status.progress}%${speed}${eta}${bandInfo}${netKept}`
                : status.phase === 'receiving'
                    ? `Receiving${status.progress === null ? '' : ` · ${status.progress}%`}${speed}${eta}${bandInfo}${netKept}`
                    : status.phase === 'gatt_only'
                        ? 'Automatic phone discovery unavailable on this BlueZ version'
                        : status.phase === 'starting_advertising'
                            ? 'Starting Nearby visibility…'
                            : status.phase === 'waiting_for_sender'
                        ? 'Waiting for sender phone…'
                        : status.phase === 'awaiting_confirmation'
                            ? 'Confirm incoming transfer…'
                            : status.phase === 'cancelling'
                                ? 'Cancelling and restoring network…'
                                : `${status.phase}${bandInfo}${netKept}`;
            note(label);
            if (radio && radio.fallback_from_mhz) {
                note(`Fallback from ${radio.fallback_from_mhz} MHz: ${String(radio.fallback_reason ?? '').slice(0, 80)}`);
            }
            if (status.diagnostics) {
                const d = status.diagnostics;
                note(`Diag: ${d.role ?? '?'} · STA ${d.sta_frequency_mhz ?? '?'}MHz · P2P ${d.frequency_mhz ?? '?'}MHz · ${d.concurrency_kind ?? '?'} · isolated=${Boolean(d.route_isolated)}`);
            }
            if (status.phase !== 'cancelling')
                this._nearby.menu.addAction('Cancel', command('cancel'));
        } else if (status.visible) {
            this._nearby.menu.addAction('Hide this device', command('hide'));
        } else if (status.receive_allowed) {
            this._nearby.menu.addAction('Show this device', () => this._confirmNearbyReceiveEnable());
        } else {
            note('Enable Nearby sharing in settings to receive files');
        }
        for (const request of requests) {
            const detail = [
                request.count ? `${request.count} file(s)` : '',
                typeof request.bytes === 'number' ? GLib.format_size(request.bytes) : '',
                request.name ? String(request.name).slice(0, 48) : '',
            ].filter(Boolean).join(' · ');
            const item = new PopupMenu.PopupSubMenuMenuItem(
                `Incoming · ${String(request.device ?? '')} (${detail})`);
            item.menu.addAction('Accept', command('accept', request.id));
            item.menu.addAction('Reject', command('reject', request.id));
            this._nearby.menu.addMenuItem(item);
        }
        for (const transfer of (Array.isArray(status.transfers) ? status.transfers.slice(0, 16) : [])) {
            const speed = typeof transfer.speed_bps === 'number' && transfer.speed_bps > 0
                ? ` · ${GLib.format_size(transfer.speed_bps)}/s` : '';
            const item = new PopupMenu.PopupSubMenuMenuItem(
                `${String(transfer.device ?? '')} · ${transfer.progress}%${speed}`);
            if (transfer.cancellable)
                item.menu.addAction('Cancel transfer', command('cancel', ''));
            this._nearby.menu.addMenuItem(item);
        }
        if (status.result)
            note(status.result.message);
        if (status.last_received && status.last_received.name) {
            this._nearby.menu.addAction(
                `Open ${String(status.last_received.name).slice(0, 48)}`, command('open_last'));
        }
        if (status.save_dir)
            this._nearby.menu.addAction('Open downloads folder', command('open_dir'));
        if (!status.phase) {
            if (batch) {
                note(`${batch.count} file(s) selected · ${GLib.format_size(batch.bytes)}`);
                this._nearby.menu.addAction('Clear selection', command('clear'));
            } else {
                note('Select files using the Nautilus Nearby sharing script');
            }
            this._nearby.menu.addAction('Find nearby phones', command('scan'));
            if (batch && !status.send_allowed)
                note('Allow temporary Wi-Fi switching and native phone compatibility, or desktop keep-network, in Nearby settings');
            for (const device of (Array.isArray(status.devices) ? status.devices.slice(0, 16) : [])) {
                const selectable = Boolean(batch && status.send_allowed);
                const item = this._nearby.menu.addAction(selectable ? `Send to ${device.name}` : device.name,
                    selectable ? () => this._confirmNearbySend(batch, device, Boolean(status.keep_network)) : null);
                item.setSensitive(selectable);
            }
        }
    }

    _confirmNearbyReceiveEnable() {
        if (!this._alive || this._nearbyDialog || Main.sessionMode.isLocked || Main.sessionMode.isGreeter)
            return;
        const dialog = new ModalDialog.ModalDialog();
        this._nearbyDialog = dialog;
        this._nearbyDialogRequestId = null;
        dialog.contentLayout.add_child(new Dialog.MessageDialogContent({
            title: 'Make this computer visible?',
            description: 'Wait up to 3 minutes for a nearby phone to send files. ' +
                'LinuxToolKit prefers an independent Wi-Fi Direct P2P-client link so your current Wi-Fi stays connected (an administrator prompt may appear if not remembered).',
        }));
        dialog.setButtons([
            {label: 'Cancel', key: Clutter.KEY_Escape, action: () => dialog.close()},
            {label: 'Show this device', action: () => {
                dialog.close();
                this._nearbyCommand('NearbyCommand', ['show', '']);
            }},
        ]);
        dialog.connect('closed', () => { this._nearbyDialog = null; this._nearbyDialogRequestId = null; });
        if (!dialog.open()) {
            this._nearbyDialog = null;
            dialog.destroy();
        }
    }

    _confirmNearbyReceive(request) {
        if (!this._alive || this._nearbyDialog || Main.sessionMode.isLocked || Main.sessionMode.isGreeter)
            return false;
        const dialog = new ModalDialog.ModalDialog();
        this._nearbyDialog = dialog;
        this._nearbyDialogRequestId = request.id;
        const sizeText = typeof request.bytes === 'number' ? GLib.format_size(request.bytes) : 'unknown size';
        const saveDir = request.save_dir ? `Save to: ${request.save_dir}` : '';
        dialog.contentLayout.add_child(new Dialog.MessageDialogContent({
            title: `Receive from ${String(request.device ?? 'Nearby phone').slice(0, 64)}`,
            description: `${request.count ?? 1} file(s), ${sizeText}: ${String(request.name ?? '').slice(0, 120)}\n\n` +
                `${saveDir}\nExisting files will never be overwritten (duplicates get " (1)").`,
        }));
        dialog.setButtons([
            {label: 'Reject', key: Clutter.KEY_Escape, action: () => {
                dialog.close();
                this._nearbyCommand('NearbyCommand', ['reject', request.id]);
            }},
            {label: 'Accept', action: () => {
                dialog.close();
                this._nearbyCommand('NearbyCommand', ['accept', request.id]);
            }},
        ]);
        dialog.connect('closed', () => { this._nearbyDialog = null; this._nearbyDialogRequestId = null; });
        if (!dialog.open()) {
            this._nearbyDialog = null;
            this._nearbyDialogRequestId = null;
            dialog.destroy();
            return false;
        }
        return true;
    }

    async _nearbyCommand(method, values) {
        if (!this._alive || Main.sessionMode.isLocked || Main.sessionMode.isGreeter)
            return;
        try {
            await this._call(method, '(ss)', values);
            await this._updateNearby();
        } catch (error) {
            if (this._alive && !Main.sessionMode.isLocked)
                Main.notifyError('LinuxToolKit nearby sharing', error.message);
        }
    }

    _confirmNearbySend(batch, device, keepNetwork) {
        if (!this._alive || this._nearbyDialog || Main.sessionMode.isLocked || Main.sessionMode.isGreeter)
            return;
        const dialog = new ModalDialog.ModalDialog();
        this._nearbyDialog = dialog;
        const names = batch.names.join(', ');
        const extra = batch.count > batch.names.length ? ', …' : '';
        const networkNote = keepNetwork
            ? 'The current Wi-Fi connection is kept; an independent Wi-Fi Direct group is started instead (an administrator prompt may appear). '
            : 'Wi-Fi may disconnect temporarily. ';
        dialog.contentLayout.add_child(new Dialog.MessageDialogContent({
            title: `Send to ${device.name}`,
            description: `${batch.count} file(s), ${GLib.format_size(batch.bytes)}: ${names}${extra}

` + networkNote +
                'Confirm the phone name before continuing. ' +
                'The phone’s native sharing protocol cannot verify the phone’s identity.',
        }));
        dialog.setButtons([
            {label: 'Cancel', key: Clutter.KEY_Escape, action: () => dialog.close()},
            {label: 'Send', action: () => {
                dialog.close();
                this._nearbyCommand('NearbySend', [batch.id, device.id]);
            }},
        ]);
        dialog.connect('closed', () => { this._nearbyDialog = null; });
        if (!dialog.open()) {
            this._nearbyDialog = null;
            dialog.destroy();
        }
    }

    _dismissNearbySelectionNotice() {
        if (this._nearbySelectionOpen) {
            GLib.Source.remove(this._nearbySelectionOpen);
            this._nearbySelectionOpen = 0;
        }
        const notification = this._nearbySelectionNotice;
        this._nearbySelectionNotice = null;
        notification?.destroy();
    }

    _updateNearbySelectionNotice(status) {
        const batch = status.batch;
        const id = batch?.id;
        const changed = this._nearbyBatch !== id;
        const ready = Boolean(id && status.available && !status.phase && status.notifications);
        this._nearbyBatch = id;
        this._nearbySelectionReady = ready;

        if (changed || !ready || !unlocked())
            this._dismissNearbySelectionNotice();

        // StageNearbySend can originate from the file manager, CLI or a replayed
        // snapshot after reconnect. Never open a menu or scan on receipt alone.
        if (!changed || !ready || !this._alive || !unlocked())
            return;

        const source = MessageTray.getSystemSource();
        const notification = new MessageTray.Notification({
            source,
            title: 'LinuxToolKit 互传发送 / Nearby sharing',
            body: '已暂存文件；选择设备后再确认发送。 / Files selected. Choose a device to review the transfer.',
            privacyScope: MessageTray.PrivacyScope.USER,
            // Keep the action in the notification center until the selection
            // changes or the user dismisses it; the banner need not be visible.
            isTransient: false,
        });
        this._nearbySelectionNotice = notification;
        notification.connect('destroy', () => {
            if (this._nearbySelectionNotice === notification)
                this._nearbySelectionNotice = null;
        });
        notification.addAction('选择设备 / Choose device', () => {
            if (!this._alive || !unlocked() || this._nearbyBatch !== id ||
                !this._nearbySelectionReady || this._nearbySelectionNotice !== notification)
                return;

            // Let GNOME dismiss the notification before the menu takes focus.
            // A stale, replaced or locked selection cannot open it later.
            if (!this._nearbySelectionOpen) {
                this._nearbySelectionOpen = GLib.idle_add(GLib.PRIORITY_DEFAULT_IDLE, () => {
                    this._nearbySelectionOpen = 0;
                    if (this._alive && unlocked() && this._nearbyBatch === id &&
                        this._nearbySelectionReady) {
                        this._button.menu.open();
                        this._nearby.menu.open();
                    }
                    return GLib.SOURCE_REMOVE;
                });
            }
        });
        source.addNotification(notification);
    }

    _updateOutbound(status, serialized) {
        const unlocked = !Main.sessionMode.isLocked && !Main.sessionMode.isGreeter;
        const batch = status.batch;
        this._updateNearbySelectionNotice(status);
        if (unlocked && status.notifications && status.result && !this._nearbyResult)
            Main.notify('LinuxToolKit nearby sharing', status.result.message);
        this._nearbyResult = status.result;

        if (!this._nearby.menu.isOpen || this._nearbyRendered === serialized)
            return;
        this._nearbyRendered = serialized;
        const menu = this._nearby.menu;
        menu.removeAll();
        const note = text => menu.addAction(text, null, null).setSensitive(false);
        const command = action => () => this._nearbyCommand('NearbyCommand', [action, '']);
        if (!status.available) {
            note('Nearby sharing is disabled');
            return;
        }
        if (status.phase) {
            const phases = status.keep_network ? {
                scanning: 'Looking for nearby phones…',
                starting: 'Starting the independent Wi-Fi Direct group…',
                connecting: 'Connecting to the phone…',
                waiting_for_phone: 'Waiting for the phone or transferring files…',
                cancelling: 'Cancelling and cleaning up the Wi-Fi Direct group…',
            } : {
                scanning: 'Looking for nearby phones…',
                starting: 'Starting the temporary Wi-Fi hotspot…',
                connecting: 'Connecting to the phone…',
                waiting_for_phone: 'Waiting for the phone or transferring files…',
                cancelling: 'Cancelling and restoring Wi-Fi…',
            };
            note(status.phase === 'waiting_for_phone' && status.progress !== null
                ? `Sending · ${status.progress}%` : phases[status.phase]);
            if (status.phase !== 'cancelling')
                menu.addAction('Cancel', command('cancel'));
            return;
        }
        if (status.result)
            note(status.result.message);
        if (batch) {
            note(`${batch.count} file(s) selected · ${GLib.format_size(batch.bytes)}`);
            menu.addAction('Clear selection', command('clear'));
        } else {
            note('Select files using the Nautilus Nearby sharing script');
        }
        menu.addAction('Find nearby phones', command('scan'));
        if (batch && !status.send_allowed)
            note('Allow temporary Wi-Fi switching and native phone compatibility, or desktop keep-network, in Nearby settings');
        for (const device of (Array.isArray(status.devices) ? status.devices.slice(0, 16) : [])) {
            const selectable = Boolean(batch && status.send_allowed);
            const item = menu.addAction(selectable ? `Send to ${device.name}` : device.name,
                selectable ? () => this._confirmNearbySend(batch, device, Boolean(status.keep_network)) : null);
            item.setSensitive(selectable);
        }
    }

    _schedule() {
        if (!this._alive || this._update)
            return;
        this._update = GLib.idle_add(GLib.PRIORITY_DEFAULT_IDLE, () => {
            this._update = 0;
            if (this._alive)
                this._sync();
            return GLib.SOURCE_REMOVE;
        });
    }

    _collect() {
        for (const [role, actor] of Object.entries(Main.panel.statusArea)) {
            if (!role.startsWith(this._prefix) || !actor?.container || this._records.has(actor))
                continue;
            if (this._records.size >= MAX_ICONS)
                break;
            const parent = actor.container.get_parent();
            if (!this._panelBoxes.includes(parent))
                continue;
            const id = actor.ltkTrayKey ?? stableId(role, actor);
            if (!id)
                continue;
            const record = {
                actor, id, parent, index: parent.get_children().indexOf(actor.container),
                style: actor.get_style(), name: actor.get_accessible_name(),
                icon: null, appearance: null, region: 'panel',
            };
            this._records.set(actor, record);
            record.press = actor.connect('captured-event', (_actor, event) => this._event(record, event));
            record.menuSet = actor.connect('menu-set', () => {
                if (actor.ltkOriginalIcon) {
                    record.originalIcon = actor.ltkOriginalIcon;
                    record.appearance = null;
                }
                this._schedule();
            });
            record.destroy = actor.connect('destroy', () => {
                if (this._drag?.record === record || this._drag?.target?.actor === actor)
                    this._finishDrag();
                this._cancelTimers(record);
                this._records.delete(actor);
                this._schedule();
            });
        }
    }

    _sync() {
        this._collect();
        const order = new Map(this._settings.items.map((item, index) => [item.id, {item, index}]));
        const sorted = [...this._records.values()].sort((a, b) =>
            (order.get(a.id)?.index ?? Infinity) - (order.get(b.id)?.index ?? Infinity));
        const panel = new Map(this._panelBoxes.map(parent => [parent, []]));
        const overflow = [];
        for (const record of sorted) {
            const {item} = order.get(record.id) ?? {};
            record.region = item?.region ?? 'panel';
            record.actions = item?.actions;
            this._moveMenu(record);
            this._appearance(record, item);
            if (record.region === 'hidden') {
                reparent(record.actor.container, this._hidden);
            } else if (record.region === 'overflow') {
                overflow.push(record);
            } else {
                panel.get(record.parent).push(record);
            }
        }
        for (const [box, records] of panel) {
            for (const record of records)
                reparent(record.actor.container, box);
            const actors = new Set(records.map(record => record.actor.container));
            let next = 0;
            const desired = box.get_children().map(actor =>
                actors.has(actor) ? records[next++].actor.container : actor);
            for (let i = 0; i < desired.length; i++)
                reparent(desired[i], box, i);
        }
        const columns = this._settings.columns;
        for (let i = 0; i < overflow.length; i++) {
            const rowIndex = Math.floor(i / columns);
            if (!this._rows[rowIndex]) {
                const row = new St.BoxLayout({reactive: true, x_expand: true});
                this._overflow.add_child(row);
                this._rows.push(row);
            }
            reparent(overflow[i].actor.container, this._rows[rowIndex], i % columns);
        }
        while (this._rows.length > Math.ceil(overflow.length / columns))
            this._rows.pop().destroy();
        this._ordered = sorted;
    }

    _moveMenu(record, restore = false) {
        const menu = record.actor.menu;
        if (!(menu instanceof PopupMenu.PopupMenu))
            return;
        const panel = Main.panel.menuManager;
        const owned = this._overflowMenus._menus.includes(menu);
        if (!restore && record.region === 'overflow' && !owned) {
            menu.close();
            panel.removeMenu(menu);
            this._overflowMenus.addMenu(menu);
        } else if ((restore || record.region !== 'overflow') && owned) {
            menu.close();
            this._overflowMenus.removeMenu(menu);
            panel.addMenu(menu);
        }
    }

    _appearance(record, item) {
        const {actor} = record;
        const icon = actor.icon;
        if (icon !== record.icon) {
            record.icon = icon;
            record.iconSize = icon?.icon_size;
            record.iconStyle = icon instanceof St.Icon ? icon.get_style() : null;
            record.originalIcon = icon?.gicon;
            record.replacement = null;
            record.appearance = null;
        }
        const key = [item?.alias, item?.icon, item?.color, this._settings.icon_size, this._settings.spacing].join('|');
        if (key === record.appearance)
            return;
        record.appearance = key;
        actor.set_style([record.style, `padding: 0 ${this._settings.spacing}px`].filter(Boolean).join('; '));
        if (item?.alias || record.aliasApplied)
            actor.set_accessible_name(item?.alias ?? record.name);
        record.aliasApplied = Boolean(item?.alias);
        if (icon instanceof St.Icon) {
            icon.icon_size = this._settings.icon_size;
            icon.set_style([record.iconStyle, item?.color && `color: ${item.color}`].filter(Boolean).join('; '));
            if (item?.icon) {
                record.replacement = new Gio.ThemedIcon({name: item.icon});
                icon.gicon = record.replacement;
            } else if (record.replacement && icon.gicon === record.replacement) {
                icon.gicon = record.originalIcon;
                record.replacement = null;
            }
        }
    }

    _event(record, event) {
        if (!unlocked())
            return Clutter.EVENT_PROPAGATE;
        const type = event.type();
        const actions = record.actions;
        if (type === Clutter.EventType.BUTTON_PRESS && event.get_button() === 1 &&
            event.get_state() & Clutter.ModifierType.SHIFT_MASK)
            return this._press(record, event);
        if (!actions)
            return Clutter.EVENT_PROPAGATE;
        const data = () => ({coords: event.get_coords().map(Math.round), time: event.get_time()});
        if (type === Clutter.EventType.SCROLL && actions.scroll) {
            const now = GLib.get_monotonic_time();
            if (!record.scrollAt || now - record.scrollAt > 200_000) {
                this._invoke(record, actions.scroll, data());
                record.scrollAt = now;
            }
            return Clutter.EVENT_STOP;
        }
        if (type !== Clutter.EventType.BUTTON_PRESS && type !== Clutter.EventType.BUTTON_RELEASE)
            return Clutter.EVENT_PROPAGATE;
        const button = event.get_button();
        if (button === 2 && actions.middle_click) {
            if (type === Clutter.EventType.BUTTON_PRESS)
                this._invoke(record, actions.middle_click, data());
            return Clutter.EVENT_STOP;
        }
        if (button !== 1 || ![actions.click, actions.double_click, actions.long_press].some(Boolean))
            return Clutter.EVENT_PROPAGATE;
        if (type === Clutter.EventType.BUTTON_PRESS) {
            record.held = true;
            if (actions.long_press && !record.longTimer) {
                const pressed = data();
                record.longTimer = this._timer(550, () => {
                    record.longTimer = 0;
                    if (record.held) {
                        record.held = false;
                        this._cancelTimers(record);
                        this._invoke(record, actions.long_press, pressed);
                    }
                });
            }
            return Clutter.EVENT_STOP;
        }
        if (record.longTimer) {
            GLib.Source.remove(record.longTimer);
            record.longTimer = 0;
        }
        if (!record.held)
            return Clutter.EVENT_STOP;
        record.held = false;
        const released = data();
        if (!actions.double_click) {
            this._invoke(record, actions.click ?? 'menu', released);
        } else if (record.clickTimer) {
            GLib.Source.remove(record.clickTimer);
            record.clickTimer = 0;
            this._invoke(record, actions.double_click, released);
        } else {
            record.clickTimer = this._timer(320, () => {
                record.clickTimer = 0;
                this._invoke(record, actions.click ?? 'menu', released);
            });
        }
        return Clutter.EVENT_STOP;
    }

    _timer(delay, callback) {
        return GLib.timeout_add(GLib.PRIORITY_DEFAULT, delay, () => {
            callback();
            return GLib.SOURCE_REMOVE;
        });
    }

    _cancelTimers(record) {
        for (const key of ['clickTimer', 'longTimer']) {
            if (record[key])
                GLib.Source.remove(record[key]);
            record[key] = 0;
        }
        record.held = false;
    }

    async _invoke(record, action, {coords, time}) {
        if (!this._alive || !unlocked())
            return;
        try {
            const {actor} = record;
            const indicator = actor._indicator;
            if (actor.ltkTrayAction && action !== 'menu' && action !== 'ignore') {
                await actor.ltkTrayAction(action, coords);
                return;
            }
            switch (action) {
            case 'ignore':
                return;
            case 'menu':
                if (actor.menu?.numMenuItems > 0) {
                    actor.menu.toggle();
                    return;
                }
                break;
            case 'activate':
                if (indicator?.open && indicator.supportsActivation !== false) {
                    await indicator.open(...coords, time);
                    if (indicator.supportsActivation !== false)
                        return;
                }
                break;
            case 'secondary_activate':
                if (indicator?.secondaryActivate) {
                    await indicator.secondaryActivate(time, ...coords);
                    return;
                }
                break;
            case 'context_menu': {
                const proxy = indicator?._proxy;
                if (proxy?.g_name_owner) {
                    await new Promise((resolve, reject) => {
                        Gio.DBus.session.call(proxy.g_name_owner, proxy.g_object_path,
                            'org.kde.StatusNotifierItem', 'ContextMenu', new GLib.Variant('(ii)', coords),
                            null, Gio.DBusCallFlags.NO_AUTO_START, 1500, null, (source, result) => {
                                try { resolve(source.call_finish(result)); } catch (error) { reject(error); }
                            });
                    });
                    return;
                }
                break;
            }
            }
            throw new Error('This app does not provide the requested tray action.');
        } catch (error) {
            record.unavailable ??= new Set();
            if (this._alive && !record.unavailable.has(action)) {
                record.unavailable.add(action);
                Main.notifyError('LinuxToolKit tray', error.message);
            }
        }
    }

    _press(record, event) {
        if (this._drag || event.type() !== Clutter.EventType.BUTTON_PRESS ||
            event.get_button() !== 1 || !(event.get_state() & Clutter.ModifierType.SHIFT_MASK))
            return Clutter.EVENT_PROPAGATE;
        const clone = new Clutter.Clone({source: record.actor, reactive: false});
        const marker = new St.Widget({
            reactive: false, visible: false, style_class: 'focus-ring',
            style: 'background-color: white; border-radius: 2px;',
        });
        const [width, height] = record.actor.get_transformed_size();
        clone.set_size(width, height);
        clone.opacity = 180;
        Main.uiGroup.add_child(clone);
        Main.uiGroup.add_child(marker);
        const grab = global.stage.grab(record.actor);
        if (!grab) {
            clone.destroy();
            marker.destroy();
            return Clutter.EVENT_PROPAGATE;
        }
        this._drag = {
            record, clone, marker, grab, target: null,
            signal: record.actor.connect('event', (_actor, ev) => this._dragEvent(ev)),
        };
        this._dragEvent(event);
        return Clutter.EVENT_STOP;
    }

    _dragEvent(event) {
        const drag = this._drag;
        if (!drag)
            return Clutter.EVENT_PROPAGATE;
        if (event.type() === Clutter.EventType.KEY_PRESS && event.get_key_symbol() === Clutter.KEY_Escape) {
            this._finishDrag();
            return Clutter.EVENT_STOP;
        }
        if (event.type() === Clutter.EventType.BUTTON_RELEASE && event.get_button() === 1) {
            const target = this._dropTarget(...event.get_coords());
            this._finishDrag();
            if (target)
                this._arrange(drag.record.id, target.region, target.before);
            return Clutter.EVENT_STOP;
        }
        if (event.type() === Clutter.EventType.MOTION || event.type() === Clutter.EventType.BUTTON_PRESS) {
            const [x, y] = event.get_coords();
            drag.clone.set_position(x + 6, y + 6);
            const target = this._dropTarget(x, y);
            drag.target = target;
            drag.marker.visible = !!target;
            if (target) {
                const [tx, ty] = target.actor.get_transformed_position();
                const [, height] = target.actor.get_transformed_size();
                drag.marker.set_size(3, height);
                drag.marker.set_position(tx - 1, ty);
            }
            return Clutter.EVENT_STOP;
        }
        return Clutter.EVENT_PROPAGATE;
    }

    _dropTarget(x, y) {
        const contains = actor => {
            if (!actor.mapped)
                return false;
            const [ax, ay] = actor.get_transformed_position();
            const [width, height] = actor.get_transformed_size();
            return x >= ax && y >= ay && x < ax + width && y < ay + height;
        };
        for (const record of this._ordered ?? []) {
            if (record.id !== this._drag.record.id && contains(record.actor))
                return {region: record.region, before: record.id, actor: record.actor};
        }
        if (contains(this._button) || contains(this._overflow))
            return {region: 'overflow', before: '', actor: this._button};
        if (contains(this._drag.record.parent))
            return {region: 'panel', before: '', actor: this._button};
        return null;
    }

    _finishDrag() {
        const drag = this._drag;
        if (!drag)
            return;
        this._drag = null;
        drag.record.actor.disconnect(drag.signal);
        drag.grab.dismiss();
        drag.clone.destroy();
        drag.marker.destroy();
    }

    _arrange(id, region, before) {
        const live = [...new Set((this._ordered ?? []).map(record => record.id))];
        return this._saveLayout('Arrange', '((sss)as)', [[id, region, before], live]);
    }

    async _saveLayout(method, signature, args) {
        if (!this._alive || !unlocked() || this._saving)
            return;
        this._saving = true;
        try {
            const [settings] = await this._call(method, signature, args);
            this.refresh(settings);
        } catch (error) {
            if (this._alive && unlocked())
                Main.notifyError('LinuxToolKit tray', error.message);
        } finally {
            this._saving = false;
        }
    }

    refresh(settings) {
        if (!this._alive || typeof settings !== 'string' || settings.length > 262144 ||
            settings === this._serialized)
            return;
        let parsed;
        try {
            parsed = JSON.parse(settings);
        } catch {
            return;
        }
        this._serialized = settings;
        this._settings = parsed;
        this._sync();
        if (this._manage.menu.isOpen)
            this._buildManagement();
    }

    _buildManagement() {
        const menu = this._manage.menu;
        menu.removeAll();
        for (const [setting, label, values] of [
            ['icon_size', 'Icon size (px)', [12, 14, 16, 18, 20, 24, 28, 32]],
            ['spacing', 'Icon spacing (px)', [0, 2, 4, 6, 8, 12, 16, 20, 24]],
            ['columns', 'Overflow columns', [1, 2, 3, 4, 5, 6, 7, 8]],
        ]) {
            const current = this._settings[setting];
            const choices = [...new Set([...values, current])].sort((a, b) => a - b);
            this._navigation(`${label} · ${current}`, () => this._showChoices(
                label, choices.map(value => [value, String(value)]), current,
                value => this._saveLayout('SetTrayMetric', '(su)', [setting, value]),
                () => this._buildManagement()));
        }
        const groups = new Map();
        for (const record of this._ordered ?? []) {
            if (groups.has(record.id))
                groups.get(record.id).count++;
            else
                groups.set(record.id, {record, count: 1});
        }
        const records = [...groups.values()].map(group => group.record);
        if (!records.length)
            menu.addAction('No AppIndicator icons available', null, null).setSensitive(false);
        for (const record of records) {
            const label = record.actor.get_accessible_name() || record.id;
            const count = groups.get(record.id).count;
            this._navigation(count > 1 ? `${label} (${count})` : label,
                () => this._showItemManagement(record, records));
        }
    }

    _showItemManagement(record, records) {
        const menu = this._manage.menu;
        menu.removeAll();
        this._navigation('Back to tray icons', () => this._buildManagement(), true);
        for (const [region, label] of Object.entries(REGIONS)) {
            if (region !== record.region)
                menu.addAction(label, () => this._arrange(record.id, region, ''));
        }
        const peers = records.filter(other => other.region === record.region);
        const index = peers.indexOf(record);
        if (index > 0)
            menu.addAction('Move earlier', () => this._arrange(record.id, record.region, peers[index - 1].id));
        if (index + 1 < peers.length)
            menu.addAction('Move later', () => this._arrange(record.id, record.region, peers[index + 2]?.id ?? ''));
        for (const [gesture, label] of Object.entries(TRAY_GESTURES)) {
            const current = record.actions?.[gesture] ?? '';
            this._navigation(`${label} · ${TRAY_ACTIONS[current]}`, () => this._showChoices(
                label, Object.entries(TRAY_ACTIONS), current,
                value => this._saveLayout('SetTrayAction', '(sss)', [record.id, gesture, value]),
                () => this._showItemManagement(record, records)));
        }
    }

    _showChoices(title, choices, current, select, back) {
        const menu = this._manage.menu;
        menu.removeAll();
        this._navigation(`Back · ${title}`, back, true);
        for (const [value, label] of choices) {
            const item = menu.addAction(label, () => select(value));
            if (value === current)
                item.setOrnament(PopupMenu.Ornament.CHECK);
        }
    }

    _navigation(label, select, focus = false) {
        // The Shell allows one open submenu. Navigate within that submenu so selecting
        // an icon or an appearance setting doesn't close its parent.
        const row = new PopupMenu.PopupBaseMenuItem({reactive: false, can_focus: false, activate: false});
        const button = new St.Button({label, can_focus: true, style_class: 'button', x_expand: true});
        button.connect('clicked', select);
        row.add_child(button);
        this._manage.menu.addMenuItem(row);
        if (focus)
            button.grab_key_focus();
    }

    showInputStop(stop) {
        this._inputStop = this._button.menu.addAction('Stop input mappings', stop);
    }

    hideInputStop() {
        this._inputStop?.destroy();
        this._inputStop = null;
    }

    destroy() {
        this._alive = false;
        this._dismissNearbySelectionNotice();
        this._stopNearbyTimer();
        this._nearbyDialog?.close();
        if (this._update)
            GLib.Source.remove(this._update);
        for (const [actor, signal] of this._connections)
            actor.disconnect(signal);
        this._finishDrag();
        for (const record of [...this._records.values()].sort((a, b) => a.index - b.index)) {
            const {actor, icon} = record;
            actor.disconnect(record.press);
            actor.disconnect(record.menuSet);
            actor.disconnect(record.destroy);
            this._cancelTimers(record);
            this._moveMenu(record, true);
            actor.set_style(record.style);
            actor.set_accessible_name(record.name);
            if (icon instanceof St.Icon && icon === actor.icon) {
                icon.icon_size = record.iconSize;
                icon.set_style(record.iconStyle);
                if (record.replacement && icon.gicon === record.replacement)
                    icon.gicon = record.originalIcon;
            }
            reparent(actor.container, record.parent, record.index);
        }
        this._records.clear();
        this._button.destroy();
    }
}
