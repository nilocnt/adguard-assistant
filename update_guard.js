// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nilocnt (GNOME Shell extension)
// Ported from AdGuard UI for Linux (https://github.com/dominik-najberg/AdGuard-UI-Linux),
// whose logic and wording this file reimplements; that code is Copyright (C) its
// authors and is GPL-3.0-or-later. See LICENSE.

import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

function dataDir() {
    let xdg = GLib.getenv('XDG_DATA_HOME');
    let base = xdg && xdg.startsWith('/') ? xdg : GLib.build_filenamev([GLib.get_home_dir(), '.local', 'share']);
    return GLib.build_filenamev([base, 'adguard-cli']);
}

function hasUpdateAddress(text) {
    let block = String(text).match(/\/\/\s*==UserScript==([\s\S]*?)\/\/\s*==\/UserScript==/i)?.[1] || '';
    return /@(?:updateURL|downloadURL)\s+\S+/i.test(block);
}

function scriptIds(output) {
    let found = [];
    let current = null;
    for (let raw of String(output ?? '').split('\n')) {
        let parts = raw.trim().split('|').map(part => part.trim());
        if (parts.length < 2)
            continue;
        if (parts[1].startsWith('Title:')) {
            if (current)
                found.push(current);
            current = {
                title: parts[1].slice(6).replace(/\s{2,}\d{4}-\d\d-\d\d.*$/, '').trim(),
                enabled: parts[0] === '[x]' || parts[0] === '[X]',
                id: '',
            };
        } else if (current && parts[1].startsWith('ID:')) {
            current.id = parts[1].slice(3).trim();
        }
    }
    if (current)
        found.push(current);
    return found;
}

export function unsafeUserscripts(output) {
    let unsafe = [];
    for (let script of scriptIds(output)) {
        if (!script.enabled || !script.id)
            continue;
        try {
            let file = Gio.File.new_for_path(GLib.build_filenamev([dataDir(), 'userscripts', `${script.id}.user.js`]));
            let [ok, bytes] = file.load_contents(null);
            if (ok && !hasUpdateAddress(new TextDecoder().decode(bytes)))
                unsafe.push(script.title || script.id);
        } catch (_error) {
            // An unreadable script cannot be identified as the measured crash.
        }
    }
    return unsafe;
}
