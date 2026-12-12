// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nilocnt (GNOME Shell extension)
// Ported from AdGuard UI for Linux (https://github.com/dominik-najberg/AdGuard-UI-Linux),
// whose logic and wording this file reimplements; that code is Copyright (C) its
// authors and is GPL-3.0-or-later. See LICENSE.

import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

function path() {
    return GLib.build_filenamev([GLib.get_user_state_dir(), 'adguard-settings', 'preferences.json']);
}

function userscriptPreferencesPath() {
    return GLib.build_filenamev([GLib.get_user_config_dir(), 'adguard-ui', 'userscripts']);
}

function read() {
    try {
        let file = Gio.File.new_for_path(path());
        let [ok, bytes] = file.load_contents(null);
        return ok ? JSON.parse(new TextDecoder().decode(bytes)) : {};
    } catch (_error) {
        return {};
    }
}

function write(values) {
    let file = Gio.File.new_for_path(path());
    let parent = file.get_parent();
    try {
        parent?.make_directory_with_parents(null);
    } catch (error) {
        if (!error.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.EXISTS))
            throw error;
    }
    file.replace_contents(
        new TextEncoder().encode(`${JSON.stringify(values)}\n`),
        null,
        false,
        Gio.FileCreateFlags.REPLACE_DESTINATION,
        null,
    );
}

export function userscriptAutoUpdate() {
    try {
        let file = Gio.File.new_for_path(userscriptPreferencesPath());
        let [ok, bytes] = file.load_contents(null);
        if (!ok)
            return false;
        return new TextDecoder().decode(bytes).split('\n')
            .some(line => line.trim() === 'update-automatically=true');
    } catch (_error) {
        return false;
    }
}

export function setUserscriptAutoUpdate(enabled) {
    let file = Gio.File.new_for_path(userscriptPreferencesPath());
    let parent = file.get_parent();
    try {
        parent?.make_directory_with_parents(null);
    } catch (error) {
        if (!error.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.EXISTS))
            throw error;
    }
    file.replace_contents(
        new TextEncoder().encode(`update-automatically=${!!enabled}\n`),
        null,
        false,
        Gio.FileCreateFlags.REPLACE_DESTINATION,
        null,
    );
}

export function autoStartEnabled() {
    return read().autoStart !== false;
}

export function setAutoStart(enabled) {
    let values = read();
    values.autoStart = !!enabled;
    write(values);
}
