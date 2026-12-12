// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nilocnt (GNOME Shell extension)
// Ported from AdGuard UI for Linux (https://github.com/dominik-najberg/AdGuard-UI-Linux),
// whose logic and wording this file reimplements; that code is Copyright (C) its
// authors and is GPL-3.0-or-later. See LICENSE.

import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import St from 'gi://St';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as ModalDialog from 'resource:///org/gnome/shell/ui/modalDialog.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

import {createCliRunner, daemonAlive, daemonSignature, listDaemons, readAppLogTail, readConfigText, signalTerm, timers} from './cli.js';
import {stripAnsi} from './cli_core.js';
import {boolAt, parseScalars, stringAt} from './config.js';
import {lastFailedLicenceCheck} from './licence.js';
import {StatusMonitor} from './monitor.js';
import {clearAll, clearedNote, couldntClear, positivelyStopped, strandedSummary} from './orphan.js';
import {autoStartEnabled, userscriptAutoUpdate} from './state.js';
import {certificateName, handoffPath, systemTrust} from './trust.js';
import {unsafeUserscripts} from './update_guard.js';

const STRAND_GRACE = 10000;

const CONFIG_TOGGLES = [
    {key: 'ad_blocking_enabled', label: 'Ad blocking'},
    {key: 'https_filtering.enabled', label: 'HTTPS filtering'},
    {key: 'stealthmode.enabled', label: 'Stealth mode'},
    {key: 'dns_filtering.enabled', label: 'DNS filtering'},
    {key: 'safebrowsing.enabled', label: 'Safe Browsing'},
    {key: 'crlite.enabled', label: 'Certificate revocation checks'},
];

function parseStatus(output) {
    let status = {
        running: null,
        http: 'Unavailable',
        socks5: 'Unavailable',
        manualDns: false,
        systemFiltering: false,
        systemDns: false,
    };

    for (let line of stripAnsi(output).split('\n').map(line => line.trim())) {
        if (line.includes('proxy server is'))
            status.running = !line.includes('is not running');
        else if (line.startsWith('HTTP proxy is listening on '))
            status.http = line.slice('HTTP proxy is listening on '.length).trim();
        else if (line.startsWith('SOCKS5 proxy is listening on '))
            status.socks5 = line.slice('SOCKS5 proxy is listening on '.length).trim();
        else if (line.startsWith('Manual DNS proxy is'))
            status.manualDns = line.includes('listening on') || line.endsWith('enabled');
        else if (line.startsWith('System-wide automatic filtering is'))
            status.systemFiltering = line.endsWith('enabled');
        else if (line.startsWith('System-wide DNS filtering is'))
            status.systemDns = line.endsWith('enabled');
    }

    return status;
}

function parseLicense(output) {
    let license = {owner: 'Unavailable', key: 'Unavailable', status: 'Unavailable'};
    for (let line of stripAnsi(output).split('\n').map(line => line.trim())) {
        if (line.startsWith('License owner:'))
            license.owner = line.slice('License owner:'.length).trim();
        else if (line.startsWith('License key:')) {
            let key = line.slice('License key:'.length).trim();
            license.key = key.length > 4 ? `****${key.slice(-4)}` : '****';
        } else if (line.startsWith('License status:'))
            license.status = line.slice('License status:'.length).trim();
    }
    return license;
}

export default class AdGuardCliUiExtension extends Extension {
    // One command at a time, with the CLI's own deadlines; see cli_core.js.
    _run(args, callback) {
        this._runner?.run(args, result => {
            if (this._indicator)
                callback(result);
        });
    }

    enable() {
        this._runner = createCliRunner();
        this._menuOpen = false;
        this._configValues = null;
        this._indicator = new PanelMenu.Button(0.5, 'AdGuard Assistant', false);
        let iconBox = new St.BoxLayout({style_class: 'panel-status-indicators-box'});
        this._icon = new St.Icon({
            icon_name: 'security-low-symbolic',
            style_class: 'system-status-icon',
        });
        iconBox.add_child(this._icon);
        this._indicator.add_child(iconBox);

        this._statusItem = new PopupMenu.PopupBaseMenuItem({reactive: false, can_focus: false});
        this._statusIcon = new St.Icon({icon_name: 'security-low-symbolic', icon_size: 22});
        this._statusLabel = new St.Label({text: 'Checking AdGuard status...'});
        this._statusLabel.y_align = Clutter.ActorAlign.CENTER;
        this._statusLabel.style = 'font-weight: bold;';
        this._statusItem.add_child(this._statusIcon);
        this._statusItem.add_child(this._statusLabel);
        this._indicator.menu.addMenuItem(this._statusItem);
        this._detailsItem = new PopupMenu.PopupMenuItem('', {reactive: false, can_focus: false});
        this._detailsItem.label.style = 'font-size: 90%;';
        this._detailsItem.hide();
        this._indicator.menu.addMenuItem(this._detailsItem);
        this._indicator.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        let openItem = new PopupMenu.PopupImageMenuItem('Open AdGuard UI', 'preferences-system-symbolic');
        openItem.connect('activate', () => this.openPreferences());
        this._indicator.menu.addMenuItem(openItem);
        this._indicator.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        this._running = false;
        this._powerItem = new PopupMenu.PopupImageMenuItem('Start proxy', 'media-playback-start-symbolic');
        this._restartItem = new PopupMenu.PopupImageMenuItem('Restart proxy', 'view-refresh-symbolic');
        this._powerItem.connect('activate', () => this._runLifecycle(this._running ? 'stop' : 'start'));
        this._restartItem.connect('activate', () => this._runLifecycle('restart'));
        this._stranded = [];
        this._clearItem = new PopupMenu.PopupImageMenuItem('Clear leftover process…', 'process-stop-symbolic');
        this._clearItem.connect('activate', () => this._confirmClear());
        this._clearItem.hide();
        this._certItem = new PopupMenu.PopupImageMenuItem('Fix certificate…', 'dialog-password-symbolic');
        this._certItem.connect('activate', () => this._fixCertificate());
        this._certItem.hide();
        this._indicator.menu.addMenuItem(this._powerItem);
        this._indicator.menu.addMenuItem(this._restartItem);
        this._indicator.menu.addMenuItem(this._clearItem);
        this._indicator.menu.addMenuItem(this._certItem);

        this._indicator.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        this._buildProtectionMenu();
        this._indicator.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        let browserItem = new PopupMenu.PopupImageMenuItem('Install browser integration', 'web-browser-symbolic');
        browserItem.connect('activate', () => this._runCommand(['install-browser-integration'], 'Browser integration installed'));
        this._indicator.menu.addMenuItem(browserItem);

        let updateItem = new PopupMenu.PopupImageMenuItem('Refresh AdGuard data', 'software-update-available-symbolic');
        updateItem.connect('activate', () => this._runDataUpdate('AdGuard data refresh finished'));
        this._indicator.menu.addMenuItem(updateItem);

        let licenseItem = new PopupMenu.PopupImageMenuItem('License information', 'contact-new-symbolic');
        licenseItem.connect('activate', () => this._showLicense());
        this._indicator.menu.addMenuItem(licenseItem);

        this._indicator.menu.connect('open-state-changed', (_menu, open) => {
            this._menuOpen = open;
            if (open) {
                this._applyConfig(readConfigText());
                this._monitor?.tick(true);
            }
        });

        Main.panel.addToStatusArea(this.uuid, this._indicator, 3, 'right');
        this._applyConfig(readConfigText());

        // Start protection automatically when enabled, unless the preference
        // explicitly disables this extension-owned action.
        if (autoStartEnabled()) {
            this._run(['start'], result => {
                if (result.ok) {
                    console.log(result.alreadyRunning
                        ? '[AdGuard CLI] The proxy was already running.'
                        : '[AdGuard CLI] Proxy started automatically.');
                } else {
                    console.warn('[AdGuard CLI] Automatic start failed:', result.message || result.stderr || result.stdout);
                }
                this._monitor?.settle();
            });
        }

        // `status` rewrites AdGuard's own files each time it runs, so it is
        // not run on a timer: the tick is local (proxy.yaml and the daemons
        // in /proc) and asks only when something moved or the last answer is
        // old. See monitor.js.
        this._monitor = new StatusMonitor({
            timers,
            readConfigText,
            daemons: daemonSignature,
            runStatus: done => this._refreshStatus(done),
            onConfig: text => this._applyConfig(text),
            menuOpen: () => this._menuOpen,
        });
        this._monitor.start();
        this._scheduleUserscriptUpdates();
    }

    disable() {
        for (let id of this._autoUpdateIds || [])
            GLib.Source.remove(id);
        this._autoUpdateIds = [];
        this._monitor?.stop();
        this._monitor = null;
        timers.clear(this._strandGraceId);
        this._strandGraceId = null;
        // A command already running is left to finish: killing one can empty
        // AdGuard's licence file.
        this._runner?.shutdown();
        this._runner = null;
        this._indicator?.destroy();
        this._indicator = null;
        this._toggleItems = null;
        this._powerItem = null;
        this._restartItem = null;
        this._certItem = null;
        this._clearItem = null;
        this._stranded = [];
        this._strandedSignature = '';
        this._strandedSince = null;
        this._trust = null;
        this._configValues = null;
    }

    _scheduleUserscriptUpdates() {
        if (!userscriptAutoUpdate())
            return;
        this._autoUpdateIds = [];
        let run = () => {
            this._runDataUpdate(null, result => {
                if (!result.ok)
                    console.warn('[AdGuard CLI] Automatic data update failed:', result.message || result.stderr || result.stdout);
            });
        };
        let first = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 60, () => {
            run();
            return GLib.SOURCE_REMOVE;
        });
        let repeat = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 86400, () => {
            run();
            return GLib.SOURCE_CONTINUE;
        });
        this._autoUpdateIds.push(first, repeat);
    }

    _runDataUpdate(successText = null, callback = null) {
        this._run(['status'], statusResult => {
            let status = parseStatus(statusResult.stdout);
            if (!statusResult.ok || status.running === null) {
                let result = {
                    ok: false,
                    message: 'Automatic update stopped because AdGuard protection status could not be determined.',
                    stdout: statusResult.stdout,
                    stderr: statusResult.stderr,
                };
                callback?.(result);
                if (!callback)
                    Main.notify('AdGuard CLI', result.message);
                return;
            }

            let restart = status.running;
            let finish = result => {
                if (restart) {
                    this._run(['start'], startResult => {
                        if (!startResult.ok) {
                            result = {
                                ...result,
                                ok: false,
                                message: `${result.message || result.stderr.trim() || 'The data update failed'}\n` +
                                    `AdGuard could not be started again: ${startResult.message || startResult.stderr.trim() || 'unknown error'}`,
                                stderr: `${result.stderr}\n${startResult.stderr}`,
                            };
                        }
                        if (result.ok && successText)
                            Main.notify('AdGuard CLI', successText);
                        callback?.(result);
                    });
                    return;
                }
                if (result.ok && successText)
                    Main.notify('AdGuard CLI', successText);
                callback?.(result);
            };

            let checkUserscripts = () => this._run(['userscripts', 'list'], list => {
                if (list.ok) {
                    let unsafe = unsafeUserscripts(list.stdout);
                    if (unsafe.length > 0) {
                        finish({
                            ok: false,
                            message: `Update stopped because these enabled userscripts have no @updateURL or @downloadURL: ${unsafe.join(', ')}`,
                            stdout: '',
                            stderr: '',
                        });
                        return;
                    }
                }
                this._run(['check-update'], finish);
            });

            if (!restart) {
                checkUserscripts();
                return;
            }
            this._run(['stop'], stopResult => {
                if (!stopResult.ok) {
                    let result = {
                        ok: false,
                        message: `Automatic update stopped because AdGuard could not be stopped: ${stopResult.message || stopResult.stderr.trim()}`,
                        stdout: stopResult.stdout,
                        stderr: stopResult.stderr,
                    };
                    callback?.(result);
                    if (!callback)
                        Main.notify('AdGuard CLI', result.message);
                    return;
                }
                checkUserscripts();
            });
        });
    }

    _buildProtectionMenu() {
        this._toggleItems = new Map();

        for (let spec of CONFIG_TOGGLES) {
            let item = new PopupMenu.PopupSwitchMenuItem(spec.label, false);
            item.connect('toggled', (_source, enabled) => {
                if (this._syncingToggles)
                    return;
                this._run(['config', 'set', '--', spec.key, enabled ? 'true' : 'false'], result => {
                    if (!result.ok)
                        Main.notify('AdGuard CLI', result.message || result.stderr || 'The setting could not be changed.');
                    this._applyConfig(readConfigText());
                    this._monitor?.settle();
                });
            });
            this._indicator.menu.addMenuItem(item);
            this._toggleItems.set(spec.key, item);
        }
    }

    // The switches and the certificate check read proxy.yaml directly:
    // `config get` costs a process per key and rewrites AdGuard's files.
    _applyConfig(text) {
        let values = parseScalars(text);
        if (values === null || !this._toggleItems)
            return;
        this._configValues = values;
        for (let spec of CONFIG_TOGGLES) {
            let item = this._toggleItems.get(spec.key);
            let on = boolAt(values, spec.key);
            if (item && on !== null && item.state !== on) {
                this._syncingToggles = true;
                item.setToggleState(on);
                this._syncingToggles = false;
            }
        }
        this._refreshCertificate();
    }

    // Shown only while HTTPS filtering is on and the system does not trust
    // AdGuard's certificate, as in the app's tray menu.
    _refreshCertificate() {
        if (boolAt(this._configValues, 'https_filtering.enabled') !== true) {
            this._trust = null;
            this._certItem?.hide();
            return;
        }
        this._trust = systemTrust(certificateName(stringAt(this._configValues, 'https_filtering.root_certificate_name')));
        if (this._trust.unmet)
            this._certItem?.show();
        else
            this._certItem?.hide();
    }

    // Asked first, always: this ends a process. Cancel is the default.
    _confirmClear() {
        let daemons = this._stranded;
        if (!daemons?.length)
            return;
        let dialog = new ModalDialog.ModalDialog({destroyOnClose: true, styleClass: 'prompt-dialog'});
        let box = new St.BoxLayout({orientation: Clutter.Orientation.VERTICAL, x_expand: true});
        let title = new St.Label({text: 'End the leftover AdGuard process?', style_class: 'message-dialog-title'});
        let body = new St.Label({
            text: `${strandedSummary(daemons)}. AdGuard itself reports the proxy as stopped, so ${daemons.length === 1 ? 'this is a process' : 'these are processes'} it has lost track of. This sends ${daemons.length === 1 ? 'it' : 'them'} a termination request (SIGTERM, no privileges needed) and nothing else: no other adguard-cli process is touched, and nothing is started afterwards.`,
            style_class: 'message-dialog-description',
        });
        body.clutter_text.line_wrap = true;
        box.add_child(title);
        box.add_child(body);
        dialog.contentLayout.add_child(box);
        dialog.setButtons([
            {label: 'Cancel', action: () => dialog.close(), key: Clutter.KEY_Escape, default: true},
            {label: 'End process', action: () => {
                dialog.close();
                this._endLeftover(daemons);
            }},
        ]);
        dialog.open();
    }

    // Immediately before signalling, `status` is read again and the processes
    // are checked to still be the ones that were listed: a pid that is gone,
    // or that has been given to something else, is never signalled.
    _endLeftover(daemons) {
        this._clearItem?.setSensitive(false);
        let done = message => {
            Main.notify('AdGuard CLI', message);
            this._clearItem?.setSensitive(true);
            this._monitor?.settle();
        };
        this._run(['status'], result => {
            if (!positivelyStopped(result, parseStatus(result.stdout))) {
                done(result.ok
                    ? 'Nothing was ended: AdGuard no longer reports the proxy as stopped.'
                    : `Nothing was ended: AdGuard CLI did not answer (${result.message || 'no reply'}).`);
                return;
            }
            let still = daemons.filter(daemonAlive);
            if (still.length === 0) {
                done('The leftover process had already exited.');
                return;
            }
            clearAll(still, {alive: daemonAlive, kill: signalTerm}, timers, pids =>
                done(pids ? clearedNote(pids) : couldntClear(still)));
        });
    }

    // Opens the control center on the certificate group, where what is wrong
    // and the command that fixes it are shown to copy. This extension never
    // runs that command itself.
    _fixCertificate() {
        try {
            GLib.file_set_contents(handoffPath(), 'certificate');
        } catch (error) {
            console.error(`[AdGuard CLI] Could not leave a note for the control center: ${error}`);
        }
        this.openPreferences();
    }

    _runLifecycle(action) {
        this._powerItem.setSensitive(false);
        this._restartItem.setSensitive(false);
        this._run([action], result => {
            if (!result.ok)
                Main.notify('AdGuard CLI', result.message || result.stderr.trim() || result.stdout.trim() || 'The lifecycle command failed.');
            this._monitor?.settle();
        });
    }

    _showLicense() {
        this._run(['license'], result => {
            if (!result.ok) {
                Main.notify('AdGuard CLI', result.message || 'License is not active or is unavailable.');
                return;
            }
            let license = parseLicense(result.stdout);
            Main.notify('AdGuard CLI', `${license.status} - ${license.owner} - ${license.key}`);
        });
    }

    _runCommand(args, successTitle) {
        this._run(args, result => {
            if (result.ok)
                Main.notify('AdGuard CLI', successTitle);
            else
                Main.notify('AdGuard CLI', result.message || result.stderr || 'The command failed.');
        });
    }

    // What the panel says for each way `status` can fail. A command that was
    // not run (busy) is not an answer at all.
    _failureText(result) {
        switch (result.kind) {
        case 'not-found':
            return ['AdGuard CLI not found', 'Install adguard-cli, or set $ADGUARD_CLI to its path'];
        case 'unlicensed': {
            // Every command is refused with this sentence after a failed
            // licence check too. The CLI's own log tells the two apart.
            let reason = lastFailedLicenceCheck(readAppLogTail());
            return reason
                ? ['Cannot reach AdGuard to check the licence', `Last check logged: ${reason}`]
                : ['AdGuard licence is not active', result.message];
        }
        case 'licence-check-failed':
            return ['Cannot reach AdGuard to check the licence', result.message];
        case 'timed-out':
            return ['AdGuard CLI is not answering', result.message];
        case 'spawn':
            return ['AdGuard CLI could not be started', result.message];
        default:
            return ['AdGuard status unavailable', result.message || ''];
        }
    }

    // `done(ok)` tells the monitor how it went: true, false, or null when
    // nothing was learned (the command was not run).
    _refreshStatus(done) {
        this._run(['status'], result => {
            if (result.kind === 'busy') {
                // Only reached after waiting out the whole deadline behind
                // another command: say so, rather than leave a stale answer.
                this._statusLabel.text = 'AdGuard CLI is busy';
                this._detailsItem.label.text = 'An earlier command is still running';
                this._detailsItem.visible = true;
                done(null);
                return;
            }
            let status = parseStatus(result.stdout);
            // A daemon is a leftover only when `status` POSITIVELY says the
            // proxy is stopped. A refused `status` says nothing about the
            // process, and is never a reason to offer ending one.
            let candidates = positivelyStopped(result, status) ? listDaemons() : [];
            let signature = candidates.map(daemon => `${daemon.pid}:${daemon.started}`).join(',');
            if (signature === '') {
                this._strandedSignature = '';
                this._strandedSince = null;
            } else if (signature !== this._strandedSignature) {
                // A daemon a start has only just forked looks exactly like a
                // leftover. One still there, with `status` still saying
                // stopped, STRAND_GRACE later is not starting up.
                this._strandedSignature = signature;
                this._strandedSince = timers.now();
                timers.clear(this._strandGraceId);
                this._strandGraceId = timers.set(STRAND_GRACE + 500, () => this._monitor?.settle());
            }
            this._stranded = signature !== '' && timers.now() - this._strandedSince >= STRAND_GRACE ? candidates : [];
            if (this._stranded.length > 0)
                this._clearItem?.show();
            else
                this._clearItem?.hide();
            let running = result.ok && status.running === true;
            let unknown = status.running === null || !result.ok;
            let [failure, why] = unknown ? this._failureText(result) : ['', ''];
            let label = unknown ? failure : running ? 'Protection is on' : 'Protection is off';
            let icon = unknown ? 'dialog-question-symbolic' : running ? 'security-high-symbolic' : 'security-low-symbolic';
            this._statusLabel.text = label;
            this._statusIcon.icon_name = icon;
            this._icon.icon_name = icon;
            this._running = running;
            this._powerItem.label.text = running ? 'Stop proxy' : 'Start proxy';
            this._powerItem.setIcon(running ? 'media-playback-stop-symbolic' : 'media-playback-start-symbolic');
            this._powerItem.setSensitive(true);
            this._restartItem.setSensitive(running);
            let details = [];
            if (unknown && why)
                details.push(why.length > 110 ? `${why.slice(0, 107)}…` : why);
            if (this._stranded.length > 0)
                details.push(strandedSummary(this._stranded));
            if (running) {
                if (status.http !== 'Unavailable')
                    details.push(`HTTP ${status.http}`);
                if (status.socks5 !== 'Unavailable')
                    details.push(`SOCKS5 ${status.socks5}`);
            }
            this._detailsItem.label.text = details.join('  •  ');
            this._detailsItem.visible = details.length > 0;
            done(!unknown);
        });
    }
}
