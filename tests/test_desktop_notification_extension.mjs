/* GJS integration test using the real Gio/GLib runtime, with only Shell objects mocked. */
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

function assert(condition, message) {
    if (!condition)
        throw new Error(message);
}
function pause(ms) {
    return new Promise(resolve => GLib.timeout_add_once(GLib.PRIORITY_DEFAULT, ms, resolve));
}

const tmp = GLib.dir_make_tmp('fsm-extension-test-XXXXXX');
const inbox = tmp + '/inbox';
GLib.mkdir_with_parents(inbox, 0o700);
const read = path => new TextDecoder().decode(Gio.File.new_for_path(path).load_contents(null)[1]);
const write = (path, text) => GLib.file_set_contents(path, text);

try {
    write(tmp + '/mock.mjs', `
export class Extension {}
export class Source {
    constructor() { this.notifications = []; this.title = 'Test'; }
    addNotification(notification) { this.notifications.push(notification); }
}
export class MessageTray {
    _showNotificationCompleted() { this.nativeShow = true; }
    _hideNotification() { this.nativeHide = true; }
    _updateNotificationTimeout(ms) { this.nativeTimeout = ms; }
    _updateState() { this.expired = this._notificationExpired; }
}
export const messageTray = {getSources: () => []};
`);
    const mock = await import('file://' + tmp + '/mock.mjs');
    let source = read('gnome/fsm-desktop-notifications/extension.js');
    source = source.replaceAll(/resource:\/\/\/org\/gnome\/shell\/[^']+\.js/g, 'file://' + tmp + '/mock.mjs');
    source = source.replace('/var/lib/fedora-system-monitor/desktop-inbox', inbox);
    write(tmp + '/extension.mjs', source);
    const {default: Ext} = await import('file://' + tmp + '/extension.mjs');
    const ext = new Ext();
    const originalAdd = mock.Source.prototype.addNotification;
    ext.enable();

    const sender = new mock.Source();
    const signals = new Map();
    let next = 0;
    const notification = {
        source: sender, title: 'Test title', body: 'Test body', urgency: 3,
        resident: true, isTransient: false,
        connect(name, callback) { signals.set(++next, {name, callback}); return next; },
        disconnect(id) { signals.delete(id); },
        emit(name, ...args) {
            for (const signal of signals.values())
                if (signal.name === name)
                    signal.callback(this, ...args);
        },
    };
    sender.addNotification(notification);
    notification.body = 'Test update';
    notification.emit('notify::datetime');
    const tray = new mock.MessageTray();
    tray._notification = notification;
    const start = GLib.get_monotonic_time();
    tray._showNotificationCompleted();
    assert(tray.nativeShow && tray.nativeTimeout === 5000, 'native banner timer');
    await pause(5100);
    const elapsed = (GLib.get_monotonic_time() - start) / 1000;
    assert(tray.expired && tray.nativeTimeout === 0, 'critical banner expiration');
    assert(notification.urgency === 3, 'urgency must remain unchanged');
    notification.emit('destroy', 2);
    await pause(200);
    const files = Gio.File.new_for_path(inbox).enumerate_children(
        'standard::name,unix::mode', Gio.FileQueryInfoFlags.NOFOLLOW_SYMLINKS, null);
    const rows = [];
    let info;
    while ((info = files.next_file(null))) {
        assert((info.get_attribute_uint32('unix::mode') & 0o077) === 0, 'private spool file');
        rows.push(JSON.parse(read(inbox + '/' + info.get_name())));
    }
    files.close(null);
    assert(rows.length === 3, 'capture received/updated/dismissed');
    assert(rows.every(row => row.notification_id === rows[0].notification_id && row.urgency === 3), 'stable notification ID and priority');
    assert(rows.some(row => row.event_type === 'updated' && row.body === 'Test update'), 'capture updates');
    assert(rows.some(row => row.event_type === 'dismissed' && row.dismiss_reason === 2), 'capture dismissal');
    ext.disable();
    assert(mock.Source.prototype.addNotification === originalAdd, 'restore source hook');
    print('GJS archive and five-second timeout PASS (mock Shell, real Gio/GLib); elapsed ' + Math.round(elapsed) + ' ms');
} finally {
    const dir = Gio.File.new_for_path(inbox);
    const files = dir.enumerate_children('standard::name', Gio.FileQueryInfoFlags.NOFOLLOW_SYMLINKS, null);
    let info;
    while ((info = files.next_file(null)))
        dir.get_child(info.get_name()).delete(null);
    files.close(null);
    dir.delete(null);
    for (const name of ['extension.mjs', 'mock.mjs'])
        Gio.File.new_for_path(tmp + '/' + name).delete(null);
    Gio.File.new_for_path(tmp).delete(null);
}
