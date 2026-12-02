import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as MessageTray from 'resource:///org/gnome/shell/ui/messageTray.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';

const INBOX = '/var/lib/fedora-system-monitor/desktop-inbox';
const TIMEOUT = 5000;

export default class FSMDesktopNotifications extends Extension {
    enable() {
        this._tracked = new Map();
        this._timer = 0;
        this._lastError = 0;
        const source = MessageTray.Source.prototype;
        const tray = MessageTray.MessageTray.prototype;
        this._originalAdd = source.addNotification;
        this._originalShow = tray._showNotificationCompleted;
        this._originalHide = tray._hideNotification;
        const extension = this;

        this._add = function(notification) {
            if (!this.notifications.includes(notification)) {
                try {
                    extension._track(notification, true);
                } catch (_error) {
                    extension._reportError();
                }
            }
            return extension._originalAdd.call(this, notification);
        };
        this._show = function() {
            extension._originalShow.call(this);
            // Preserve urgency and GNOME's normal notification center lifecycle.
            this._updateNotificationTimeout(TIMEOUT);
            extension._arm(this);
        };
        this._hide = function(animate) {
            extension._cancel();
            return extension._originalHide.call(this, animate);
        };
        source.addNotification = this._add;
        tray._showNotificationCompleted = this._show;
        tray._hideNotification = this._hide;
        // Observe future revisions without pretending to recover past notifications.
        for (const existing of Main.messageTray.getSources()) {
            for (const notification of existing.notifications) {
                try {
                    this._track(notification, false);
                } catch (_error) {
                    this._reportError();
                }
            }
        }
    }

    _cancel() {
        if (this._timer) {
            GLib.source_remove(this._timer);
            this._timer = 0;
        }
    }

    _arm(tray) {
        this._cancel();
        const notification = tray._notification;
        this._timer = GLib.timeout_add_once(GLib.PRIORITY_DEFAULT, TIMEOUT, () => {
            this._timer = 0;
            if (tray._notification !== notification || !notification)
                return;
            tray._updateNotificationTimeout(0);
            tray._notificationExpired = true;
            tray._updateState();
        });
    }

    _snapshot(notification) {
        const source = notification.source;
        const values = [
            [source.title, 1024],
            [source.app?.get_id?.() ?? source._appId, 1024],
            [notification.title, 4096],
            [notification.body, 50000],
        ];
        const raw = values.map(([value]) => String(value ?? ''));
        const bounded = values.map(([, limit], i) => raw[i].slice(0, limit).replace(/[\uD800-\uDBFF]$/, ''));
        return {
            application: bounded[0], app_id: bounded[1],
            title: bounded[2], body: bounded[3],
            urgency: notification.urgency,
            transient: Boolean(notification.isTransient),
            resident: Boolean(notification.resident),
            truncated: raw.some((value, i) => value !== bounded[i]),
        };
    }

    _track(notification, received) {
        if (this._tracked.has(notification))
            return;
        const state = {
            id: GLib.uuid_string_random(),
            fingerprint: null,
            signals: [],
        };
        this._tracked.set(notification, state);
        const snapshot = this._snapshot(notification);
        state.fingerprint = JSON.stringify(snapshot);
        if (received)
            this._write(state.id, 'received', snapshot);
        state.signals.push(notification.connect('notify::datetime', () => {
            try {
                const current = this._snapshot(notification);
                const fingerprint = JSON.stringify(current);
                if (state.fingerprint !== fingerprint) {
                    state.fingerprint = fingerprint;
                    this._write(state.id, 'updated', current);
                }
            } catch (_error) {
                this._reportError();
            }
        }));
        state.signals.push(notification.connect('destroy', (_notification, reason) => {
            try {
                const current = this._snapshot(notification);
                this._write(state.id, 'dismissed', current, reason);
            } catch (_error) {
                this._reportError();
            } finally {
                this._tracked?.delete(notification);
            }
        }));
    }

    _write(notificationId, eventType, snapshot, reason = null) {
        const eventId = GLib.uuid_string_random();
        const timestamp = Date.now();
        const record = {
            event_id: eventId, notification_id: notificationId,
            event_type: eventType, timestamp_ms: timestamp,
            ...snapshot, dismiss_reason: reason,
        };
        const path = INBOX + '/' + String(timestamp).padStart(13, '0') + '-' + eventId + '.json';
        const bytes = new GLib.Bytes(new TextEncoder().encode(JSON.stringify(record)));
        const file = Gio.File.new_for_path(path);
        // Asynchronous atomic file replacement; no database IO on Shell's main thread.
        file.replace_contents_bytes_async(bytes, null, false, Gio.FileCreateFlags.PRIVATE, null,
            (object, result) => {
                try {
                    object.replace_contents_finish(result);
                } catch (_error) {
                    this._reportError();
                }
            });
    }

    _reportError() {
        const now = GLib.get_monotonic_time();
        if (!this._lastError || now - this._lastError > 60 * GLib.USEC_PER_SEC) {
            this._lastError = now;
            console.warn('FSM Desktop Notifications: local archive write/capture failed');
        }
    }

    disable() {
        this._cancel();
        const source = MessageTray.Source.prototype;
        const tray = MessageTray.MessageTray.prototype;
        if (source.addNotification === this._add)
            source.addNotification = this._originalAdd;
        if (tray._showNotificationCompleted === this._show)
            tray._showNotificationCompleted = this._originalShow;
        if (tray._hideNotification === this._hide)
            tray._hideNotification = this._originalHide;
        for (const [notification, state] of this._tracked)
            for (const signal of state.signals)
                notification.disconnect(signal);
        this._tracked.clear();
    }
}
