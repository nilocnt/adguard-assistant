// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nilocnt (GNOME Shell extension)
// Ported from AdGuard UI for Linux (https://github.com/dominik-najberg/AdGuard-UI-Linux),
// whose logic and wording this file reimplements; that code is Copyright (C) its
// authors and is GPL-3.0-or-later. See LICENSE.

import Adw from 'gi://Adw';
import Gdk from 'gi://Gdk';
import GLib from 'gi://GLib';
import Gtk from 'gi://Gtk';

import {addToStores, certutil, detectStores, readStates} from './nss.js';
import {
    FIREFOX_HELP, TEXT, explainStores, explainTrust, remedyFor, whyNoCommand,
} from './remedy.js';
import {certInstaller, cliBinary, normalise, refreshCommand, systemTrust} from './trust.js';

// The "AdGuard's certificate" group of the Protection page, as AdGuard UI
// draws it: hidden while the system and every browser store trust AdGuard's
// certificate; otherwise what is missing, where, and the one command that
// fixes it, to copy. This extension never runs that command.

function abbreviate(path) {
    let home = GLib.get_home_dir();
    return home && path.startsWith(`${home}/`) ? `~${path.slice(home.length)}` : path;
}

function derHex(pem) {
    try {
        let bytes = GLib.base64_decode(normalise(pem));
        return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
    } catch (_error) {
        return null;
    }
}

export class CertificateView {
    // `host` supplies: toast(text), after(ms, fn), recheck().
    constructor(host) {
        this._host = host;
        this._token = 0;
        this._painted = null;
        this._last = null;
        this._pending = null;
        this._adding = false;
        this._wantAttention = false;
        this._watching = false;

        this.group = new Adw.PreferencesGroup({title: 'AdGuard\'s certificate', visible: false});

        this._status = new Adw.ActionRow({title: 'Certificate', use_markup: false, subtitle_lines: 4, visible: false});
        this._status.add_prefix(new Gtk.Image({icon_name: 'dialog-warning-symbolic'}));
        this.group.add(this._status);

        this._browsers = new Adw.ActionRow({title: 'Browsers', use_markup: false, subtitle_lines: 8, visible: false});
        this._browsers.add_prefix(new Gtk.Image({icon_name: 'dialog-warning-symbolic'}));
        this._add = new Gtk.Button({
            label: 'Add to Browsers',
            valign: Gtk.Align.CENTER,
            visible: false,
            tooltip_text: 'Add AdGuard\'s certificate to these browsers\' own stores, as AdGuard\'s installer does. No administrator password is needed, but a browser store may require its own password. For Firefox, see the manual instructions below.',
        });
        this._add.add_css_class('suggested-action');
        this._add.connect('clicked', () => this._addToBrowsers());
        this._browsers.add_suffix(this._add);
        this.group.add(this._browsers);

        this._command = new Adw.ActionRow({title: 'Run this in a terminal', use_markup: false, subtitle_lines: 6, visible: false});
        this._copy = new Gtk.Button({icon_name: 'edit-copy-symbolic', valign: Gtk.Align.CENTER, tooltip_text: 'Copy the command'});
        this._copy.add_css_class('flat');
        this._copy.connect('clicked', () => this._copyCommand());
        this._command.add_suffix(this._copy);
        this.group.add(this._command);

        this._firefoxHelp = new Adw.ExpanderRow({
            title: 'Trust the certificate manually in Firefox',
            subtitle: 'If NSS requires a password or adding the certificate fails',
            visible: false,
        });
        try {
            this._firefoxHelp.use_markup = false;
            this._firefoxHelp.title_lines = 0;
            this._firefoxHelp.subtitle_lines = 0;
        } catch (_error) {
            // Older libadwaita: the defaults will do.
        }
        this._instructions = new Gtk.Label({
            use_markup: false, selectable: true, wrap: true, xalign: 0,
            margin_top: 12, margin_bottom: 12, margin_start: 12, margin_end: 12,
        });
        this._firefoxHelp.add_row(this._instructions);
        this.group.add(this._firefoxHelp);
    }

    // Look again at the system and the browsers. `enabled` is HTTPS filtering:
    // true, false (nothing to check) or null (could not be read: check anyway).
    paint(enabled, certName) {
        this._last = {enabled, certName};
        let token = ++this._token;
        if (enabled === false) {
            this._hide();
            return;
        }
        let trust = systemTrust(certName);
        if (!trust.generated) {
            this._render(enabled, trust, []);
            return;
        }
        let stores = detectStores();
        let der = derHex(trust.pem);
        if (stores.length === 0 || der === null) {
            this._render(enabled, trust, stores);
            return;
        }
        readStates(stores, certName, der, read => {
            if (token === this._token)
                this._render(enabled, trust, read);
        });
    }

    // Take the user to this group and ask for the one thing to do.
    attend() {
        if (!this.group.visible) {
            this._wantAttention = true;
            return;
        }
        this._wantAttention = false;
        this.group.add_css_class('adguard-needs-action');
        this._copy.add_css_class('suggested-action');
        this._copy.remove_css_class('flat');
        this.group.add_css_class('adguard-attention');
        this._host.after(1500, () => this.group.remove_css_class('adguard-attention'));
        this._copy.grab_focus();
    }

    _settle() {
        this._wantAttention = false;
        this.group.remove_css_class('adguard-needs-action');
        this.group.remove_css_class('adguard-attention');
        this._calmCopy();
    }

    _calmCopy() {
        this._copy.remove_css_class('suggested-action');
        this._copy.add_css_class('flat');
    }

    _hide() {
        this._painted = null;
        this.group.visible = false;
        this._pending = null;
        this._settle();
    }

    _render(enabled, trust, stores) {
        let unmet = stores.filter(store => store.state === 'missing' || store.state === 'untrusted');
        let tool = certutil();
        let installer = certInstaller();
        let remedy = remedyFor({installer, cli: cliBinary(), trust, unmet, refreshCommand: refreshCommand()});
        let snapshot = JSON.stringify([enabled, trust.unmet, trust.pemPath, trust.anchor, trust.bundle, stores.map(s => [s.database, s.state, s.stale, s.why]), remedy, tool]);
        if (snapshot === this._painted)
            return;
        this._painted = snapshot;

        if (trust.bundled && unmet.length === 0) {
            this.group.visible = false;
            this._pending = null;
            this._settle();
            return;
        }

        this.group.visible = true;
        this._status.visible = !trust.bundled;
        this._status.subtitle = explainTrust(trust, enabled, abbreviate);
        this._browsers.visible = unmet.length > 0;
        if (stores.length > 0)
            this._browsers.subtitle = explainStores(stores, trust.bundled, abbreviate);

        let button = unmet.length > 0 && tool !== null;
        this._add.visible = button;
        this._pending = button ? {stores: unmet, tool, pemPath: trust.pemPath, name: trust.name} : null;

        let firefoxUnmet = unmet.some(store => store.profile !== null);
        this._firefoxHelp.visible = firefoxUnmet;
        if (firefoxUnmet)
            this._instructions.label = FIREFOX_HELP(trust.name, trust.pemPath);
        else
            this._firefoxHelp.expanded = false;

        if (remedy) {
            this._command.visible = remedy.command !== '';
            this._command.subtitle = remedy.command;
            this.group.description = button ? `${remedy.description} ${TEXT.BUTTON}` : remedy.description;
        } else {
            this._command.visible = false;
            this.group.description = whyNoCommand({installer, trust, unmet});
        }

        if (this._wantAttention)
            this.attend();
    }

    _copyCommand() {
        let text = this._command.subtitle ?? '';
        if (text === '')
            return;
        let clipboard = Gdk.Display.get_default().get_clipboard();
        try {
            clipboard.set(text);
        } catch (_error) {
            clipboard.set_text?.(text);
        }
        let asking = this._copy.has_css_class('suggested-action');
        this._host.toast(asking
            ? 'Command copied. Run it in a terminal; this page updates when it has worked'
            : 'Command copied');
        if (asking) {
            this._calmCopy();
            this.group.remove_css_class('adguard-needs-action');
        }
        this._watch();
    }

    // The user is about to run the command somewhere else: look again every
    // few seconds, for a couple of minutes, so this page notices it worked.
    _watch() {
        if (this._watching)
            return;
        this._watching = true;
        let look = remaining => this._host.after(3000, () => {
            this._host.recheck();
            if (remaining > 0 && this.group.visible)
                look(remaining - 1);
            else
                this._watching = false;
        });
        look(40);
    }

    _addToBrowsers() {
        let pending = this._pending;
        if (!pending || this._adding)
            return;
        this._adding = true;
        this._add.sensitive = false;
        this._add.label = 'Adding…';
        addToStores(pending.stores, pending.tool, pending.pemPath, pending.name, results => {
            this._adding = false;
            this._add.sensitive = true;
            this._add.label = 'Add to Browsers';
            let failed = results.filter(result => result.error !== null);
            let firefoxFailed = failed.some(result => result.store.profile !== null);
            let message;
            if (failed.length === 0)
                message = results.length === 1
                    ? 'Added to 1 browser store. An open browser may need restarting'
                    : `Added to ${results.length} browser stores. An open browser may need restarting`;
            else
                message = `Could not add it to ${failed[0].store.profile ? `${failed[0].store.browser} profile “${failed[0].store.profile.name}”` : failed[0].store.browser}: ${failed[0].error}`;
            this._host.toast(message);
            this._painted = null;
            if (this._last)
                this.paint(this._last.enabled, this._last.certName);
            if (firefoxFailed && this._firefoxHelp.visible)
                this._firefoxHelp.expanded = true;
        });
    }
}
