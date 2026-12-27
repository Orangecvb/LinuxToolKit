// SPDX-License-Identifier: GPL-3.0-only
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import {InputLayer} from './input.js';
import {TrayLayer} from './tray.js';
import {BoundedTray} from './boundedTray.js';

const SERVICE = 'org.linuxtoolkit.Desktop1';
const PATH = '/org/linuxtoolkit/Desktop';

export class DesktopIntegration {
    constructor(applyWindow) {
        this._applyWindow = applyWindow;
        this._watch = Gio.bus_watch_name(Gio.BusType.SESSION, SERVICE, Gio.BusNameWatcherFlags.NONE,
            (connection, _name, owner) => this._connect(connection, owner),
            () => this._disconnect());
    }

    async _connect(connection, owner) {
        this._disconnect();
        // Use the unique owner so a restarted service can't receive queued requests.
        const cancellable = new Gio.Cancellable();
        this._cancellable = cancellable;
        const call = (method, signature = '()', values = []) => new Promise((resolve, reject) => {
            connection.call(owner, PATH, SERVICE, method, new GLib.Variant(signature, values),
                null, Gio.DBusCallFlags.NO_AUTO_START, 2000, cancellable, (source, result) => {
                    try {
                        resolve(source.call_finish(result).deep_unpack());
                    } catch (error) {
                        reject(error);
                    }
                });
        });

        try {
            let inputStopped = false;
            this._connection = connection;
            this._signals = [
                connection.signal_subscribe(owner, SERVICE, 'InputStopped', PATH, null,
                    Gio.DBusSignalFlags.NONE, () => {
                        inputStopped = true;
                        this._stopInput();
                    }),
            ];
            const [[config, inputEnabled], [bounded]] = await Promise.all([
                call('Settings'),
                call('BoundedTray').catch(() => [false]),
            ]);
            if (cancellable.is_cancelled())
                return;
            const settings = JSON.parse(config);
            const stop = () => {
                this._stopInput();
                call('StopInput').catch(error => {
                    if (!cancellable.is_cancelled())
                        Main.notifyError('LinuxToolKit input', error.message);
                });
            };
            this._tray = new TrayLayer(settings, call, bounded);
            if (bounded) {
                const detach = () => connection.call(owner, PATH, SERVICE, 'TrayAttach',
                    new GLib.Variant('(b)', [false]), null, Gio.DBusCallFlags.NO_AUTO_START,
                    1000, null, null);
                this._bounded = new BoundedTray(call, detach);
            }
            this._signals.push(
                connection.signal_subscribe(owner, SERVICE, 'LayoutChanged', PATH, null,
                    Gio.DBusSignalFlags.NONE, (_connection, _name, _path, _interface, _signal, parameters) => {
                        this._tray?.refresh(parameters.deep_unpack()[0]);
                    }),
                connection.signal_subscribe(owner, SERVICE, 'NearbyChanged', PATH, null,
                    Gio.DBusSignalFlags.NONE, (_connection, _name, _path, _interface, _signal, parameters) => {
                        this._tray?.updateNearby(parameters.deep_unpack()[0]);
                    }),
            );
            if (inputEnabled && !inputStopped && settings.rules.length > 0) {
                const input = new InputLayer(settings.rules, call, this._applyWindow, stop);
                if (input.active) {
                    this._input = input;
                    this._tray.showInputStop(stop);
                } else {
                    stop();
                }
            }
        } catch (error) {
            if (!cancellable.is_cancelled()) {
                this._disconnect();
                logError(error, 'LinuxToolKit desktop integration');
            }
        }
    }

    _stopInput() {
        this._input?.destroy();
        this._input = null;
        this._tray?.hideInputStop();
    }

    _disconnect() {
        this._cancellable?.cancel();
        this._cancellable = null;
        for (const signal of this._signals ?? [])
            this._connection.signal_unsubscribe(signal);
        this._signals = [];
        this._connection = null;
        this._stopInput();
        this._tray?.destroy();
        this._tray = null;
        this._bounded?.destroy();
        this._bounded = null;
    }

    destroy() {
        Gio.bus_unwatch_name(this._watch);
        this._disconnect();
    }
}
