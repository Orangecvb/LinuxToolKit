// SPDX-License-Identifier: GPL-3.0-only
import Clutter from 'gi://Clutter';
import GLib from 'gi://GLib';
import Meta from 'gi://Meta';
import Shell from 'gi://Shell';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';

const EMERGENCY = '<Super><Shift>F12';
const SYNTHETIC_WINDOW_US = 750_000;

function currentWindow() {
    const window = global.display.get_focus_window();
    const app = window ? Shell.WindowTracker.get_default().get_window_app(window) : null;
    return [window, app?.get_id() ?? window?.get_wm_class() ?? ''];
}

function available() {
    return !Main.sessionMode.isLocked && !Main.sessionMode.isGreeter &&
        !Main.overview.visible && Main.actionMode === Shell.ActionMode.NORMAL;
}

function pointerTargets(window, originX, originY) {
    const [x, y] = global.get_pointer();
    if (x !== originX || y !== originY)
        return false;
    const surface = window.get_compositor_private();
    if (!surface)
        return false;
    let actor = global.stage.get_actor_at_pos(Clutter.PickMode.REACTIVE, x, y);
    while (actor) {
        if (actor === surface)
            return true;
        actor = actor.get_parent();
    }
    return false;
}

export class InputLayer {
    constructor(rules, call, apply, stop) {
        this._rules = rules;
        this._call = call;
        this._apply = apply;
        this._alive = true;
        this._keys = new Map();
        this._buttons = new Map();
        this._stageSignals = [];
        this._displaySignal = 0;
        this._gesture = null;

        try {
            if (!this._bind(EMERGENCY)) {
                Main.notifyError('LinuxToolKit input', 'Input mappings require the emergency shortcut Super+Shift+F12.');
                this.destroy();
                return;
            }
            for (const accelerator of new Set(rules
                .filter(rule => rule.trigger.kind === 'shortcut').map(rule => rule.trigger.accelerator))) {
                if (accelerator !== EMERGENCY && !this._bind(accelerator))
                    Main.notifyError('LinuxToolKit input', `Shortcut unavailable: ${accelerator}`);
            }
            this._displaySignal = global.display.connect('accelerator-activated', (_display, id) => {
                const accelerator = this._keys.get(id);
                if (accelerator === EMERGENCY)
                    stop();
                else if (accelerator && available())
                    this._resolve(accelerator, ...currentWindow());
            });
            if (rules.some(rule => rule.trigger.kind === 'swipe'))
                this._stageSignals.push(global.stage.connect('captured-event::touchpad',
                    (_stage, event) => this._swipe(event)));
            if (rules.some(rule => rule.trigger.kind === 'button'))
                this._stageSignals.push(global.stage.connect('captured-event',
                    (_stage, event) => this._button(event)));
        } catch (error) {
            this.destroy();
            throw error;
        }
    }

    _bind(accelerator) {
        const id = global.display.grab_accelerator(accelerator, Meta.KeyBindingFlags.IGNORE_AUTOREPEAT);
        if (id === Meta.KeyBindingAction.NONE)
            return false;
        this._keys.set(id, accelerator);
        Main.wm.allowKeybinding(Meta.external_binding_name_for_action(id), Shell.ActionMode.NORMAL);
        return true;
    }

    _matches(application, kind, key, value) {
        return this._rules.some(rule => (!rule.application || rule.application === application) &&
            rule.trigger.kind === kind && rule.trigger[key] === value);
    }

    _swipe(event) {
        if (event.type() !== Clutter.EventType.TOUCHPAD_SWIPE)
            return Clutter.EVENT_PROPAGATE;
        const phase = event.get_gesture_phase();
        if (phase === Clutter.TouchpadGesturePhase.BEGIN) {
            this._gesture = null;
            const [window, application] = currentWindow();
            const fingers = event.get_touchpad_gesture_finger_count();
            if (!available() || !window || !this._matches(application, 'swipe', 'fingers', fingers))
                return Clutter.EVENT_PROPAGATE;
            this._gesture = {window, application, fingers, dx: 0, dy: 0};
        }
        const gesture = this._gesture;
        if (!gesture)
            return Clutter.EVENT_PROPAGATE;
        if (phase === Clutter.TouchpadGesturePhase.UPDATE) {
            const [dx, dy] = event.get_gesture_motion_delta_unaccelerated();
            gesture.dx += dx;
            gesture.dy += dy;
        } else if (phase === Clutter.TouchpadGesturePhase.END || phase === Clutter.TouchpadGesturePhase.CANCEL) {
            this._gesture = null;
            if (phase === Clutter.TouchpadGesturePhase.END)
                this._resolve('swipe', gesture.window, gesture.application, gesture.fingers, gesture.dx, gesture.dy);
        }
        return Clutter.EVENT_STOP;
    }

    _button(event) {
        const type = event.type();
        if (type !== Clutter.EventType.BUTTON_PRESS && type !== Clutter.EventType.BUTTON_RELEASE)
            return Clutter.EVENT_PROPAGATE;
        const button = event.get_button();
        if (button !== 8 && button !== 9)
            return Clutter.EVENT_PROPAGATE;
        if (type === Clutter.EventType.BUTTON_RELEASE) {
            const held = this._buttons.get(button);
            this._buttons.delete(button);
            if (!held)
                return Clutter.EVENT_PROPAGATE;
            this._resolve(`button${button}`, ...held);
            return Clutter.EVENT_STOP;
        }
        const [window, application] = currentWindow();
        if (!available() || !window || !this._matches(application, 'button', 'button', button))
            return Clutter.EVENT_PROPAGATE;
        this._buttons.set(button, [window, application]);
        return Clutter.EVENT_STOP;
    }

    async _resolve(trigger, window, application, fingers = 0, dx = 0, dy = 0) {
        if (!window || !this._alive || !available() || currentWindow()[0] !== window || this._pending)
            return;
        this._pending = true;
        const started = GLib.get_monotonic_time();
        const [pointerX, pointerY] = global.get_pointer();
        try {
            const [action] = await this._call('ResolveInput', '(ss(ydd))', [application, trigger, [fingers, dx, dy]]);
            if (action && this._alive && available() && currentWindow()[0] === window &&
                GLib.get_monotonic_time() - started < SYNTHETIC_WINDOW_US)
                this._perform(action, window, pointerX, pointerY);
        } catch (error) {
            if (this._alive)
                Main.notifyError('LinuxToolKit input', error.message);
        } finally {
            this._pending = false;
        }
    }

    _perform(action, window, pointerX, pointerY) {
        switch (action) {
        case 'tile_left':
            this._apply('tile', [0, 0, 1, 2]);
            break;
        case 'tile_right':
            this._apply('tile', [1, 0, 2, 2]);
            break;
        case 'previous_workspace':
        case 'next_workspace': {
            const manager = global.workspace_manager;
            const index = manager.get_active_workspace_index() + (action === 'next_workspace' ? 1 : -1);
            if (index >= 0 && index < manager.get_n_workspaces())
                this._apply('switch', [index + 1]);
            break;
        }
        case 'primary_click':
        case 'middle_click': {
            if (!pointerTargets(window, pointerX, pointerY))
                return;
            const seat = Clutter.get_default_backend().get_default_seat();
            this._pointer ??= seat.create_virtual_device(Clutter.InputDeviceType.POINTER_DEVICE);
            const button = action === 'primary_click' ? 1 : 2;
            this._pointer.notify_button(Clutter.CURRENT_TIME, button, Clutter.ButtonState.PRESSED);
            this._pointer.notify_button(Clutter.CURRENT_TIME, button, Clutter.ButtonState.RELEASED);
            break;
        }
        case 'media_play_pause': {
            const seat = Clutter.get_default_backend().get_default_seat();
            this._keyboard ??= seat.create_virtual_device(Clutter.InputDeviceType.KEYBOARD_DEVICE);
            this._keyboard.notify_keyval(Clutter.CURRENT_TIME, Clutter.KEY_AudioPlay, Clutter.KeyState.PRESSED);
            this._keyboard.notify_keyval(Clutter.CURRENT_TIME, Clutter.KEY_AudioPlay, Clutter.KeyState.RELEASED);
            break;
        }
        }
    }

    get active() {
        return this._alive;
    }

    destroy() {
        this._alive = false;
        for (const signal of this._stageSignals)
            global.stage.disconnect(signal);
        this._stageSignals = [];
        if (this._displaySignal) {
            global.display.disconnect(this._displaySignal);
            this._displaySignal = 0;
        }
        for (const id of this._keys.keys()) {
            Main.wm.allowKeybinding(Meta.external_binding_name_for_action(id), Shell.ActionMode.NONE);
            global.display.ungrab_accelerator(id);
        }
        this._keys.clear();
        this._buttons.clear();
        this._gesture = null;
        this._pointer = null;
        this._keyboard = null;
    }
}
