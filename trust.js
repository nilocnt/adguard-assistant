// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nilocnt (GNOME Shell extension)
// Ported from AdGuard UI for Linux (https://github.com/dominik-najberg/AdGuard-UI-Linux),
// whose logic and wording this file reimplements; that code is Copyright (C) its
// authors and is GPL-3.0-or-later. See LICENSE.

import GLib from 'gi://GLib';

// Shared by the panel menu (extension.js) and the control center (prefs.js).
// It only reads files and finds programs. Nothing here runs a command that
// changes the system, and nothing here escalates.

const BUNDLES = ['/etc/ssl/certs/ca-certificates.crt', '/etc/pki/tls/certs/ca-bundle.crt', '/etc/ssl/ca-bundle.pem', '/etc/ssl/cert.pem'];
const ANCHORS = ['/usr/local/share/ca-certificates', '/usr/share/pki/trust/anchors', '/etc/pki/ca-trust/source/anchors', '/etc/ca-certificates/trust-source/anchors'];
const REFRESH_COMMANDS = ['update-ca-certificates', 'update-ca-trust'];
const SBIN_DIRS = ['/usr/sbin', '/sbin'];
const DEFAULT_CERT_NAME = 'AdGuard CLI CA';

function readText(path) {
    try {
        let [ok, bytes] = GLib.file_get_contents(path);
        return ok ? new TextDecoder().decode(bytes) : null;
    } catch (_error) {
        return null;
    }
}

export function normalise(text) {
    return text.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, '');
}

export function dataDir() {
    return GLib.build_filenamev([GLib.get_user_data_dir(), 'adguard-cli']);
}

// Where the panel leaves a note for the control center, which reads and
// removes it: "the user asked to be shown the certificate group".
export function handoffPath() {
    return GLib.build_filenamev([GLib.get_user_runtime_dir(), 'adguard-settings-goto']);
}

// The name becomes a file name in the trust store, so a value with a path in it
// (or a dot-dot) falls back to the default rather than pointing somewhere else.
export function certificateName(value) {
    let name = String(value ?? '').trim().replace(/^['"]|['"]$/g, '');
    if (name === '' || /[\/\\\u0000-\u001f]/.test(name) || name.includes('..') || name.startsWith('.'))
        return DEFAULT_CERT_NAME;
    return name;
}

// A system program by absolute path, so that a same-named file earlier on $PATH
// (in a directory the user can write to) is never the one that runs.
export function systemProgram(name) {
    return ['/usr/bin', '/bin'].map(dir => GLib.build_filenamev([dir, name]))
        .find(path => GLib.file_test(path, GLib.FileTest.IS_REGULAR | GLib.FileTest.IS_EXECUTABLE)) ?? null;
}

function resolveLink(path) {
    let current = path;
    for (let i = 0; i < 8; i++) {
        let target;
        try {
            target = GLib.file_read_link(current);
        } catch (_error) {
            break;
        }
        current = GLib.path_is_absolute(target)
            ? target
            : GLib.build_filenamev([GLib.path_get_dirname(current), target]);
    }
    return GLib.canonicalize_filename(current, null);
}

// Same order AdGuard UI uses: $ADGUARD_CLI, $PATH, then the known install sites.
export function cliBinary() {
    let candidates = [];
    let explicit = GLib.getenv('ADGUARD_CLI');
    if (explicit)
        candidates.push(explicit);
    let onPath = GLib.find_program_in_path('adguard-cli');
    if (onPath)
        candidates.push(onPath);
    let home = GLib.get_home_dir();
    if (home) {
        candidates.push(GLib.build_filenamev([home, '.local/bin/adguard-cli']));
        candidates.push(GLib.build_filenamev([home, '.local/opt/adguard-cli/adguard-cli']));
    }
    candidates.push('/opt/adguard-cli/adguard-cli');
    return candidates.find(path => GLib.file_test(path, GLib.FileTest.IS_REGULAR)) ?? null;
}

// AdGuard's installer script sits beside the *resolved* binary, not beside a
// symlink to it. $ADGUARD_CERT_INSTALLER overrides it, as in AdGuard UI.
export function certInstaller() {
    let explicit = GLib.getenv('ADGUARD_CERT_INSTALLER');
    if (explicit)
        return GLib.file_test(explicit, GLib.FileTest.IS_REGULAR) ? explicit : null;
    let binary = cliBinary();
    if (!binary)
        return null;
    let installer = GLib.build_filenamev([GLib.path_get_dirname(resolveLink(binary)), 'install_cert.sh']);
    return GLib.file_test(installer, GLib.FileTest.IS_REGULAR) ? installer : null;
}

export function refreshCommand() {
    let found = REFRESH_COMMANDS.find(name =>
        GLib.find_program_in_path(name) !== null ||
        SBIN_DIRS.some(dir => GLib.file_test(GLib.build_filenamev([dir, name]), GLib.FileTest.IS_REGULAR)));
    return `sudo ${found ?? REFRESH_COMMANDS[0]}`;
}

// What is known about AdGuard's CA on this machine, read from files only.
// `bundled` is what counts as "trusted by the system"; `unmet` says in a
// phrase why it is not (null when it is).
export function systemTrust(name = DEFAULT_CERT_NAME) {
    let pemPath = GLib.build_filenamev([dataDir(), `${name}.pem`]);
    let pem = readText(pemPath);
    let generated = pem !== null && normalise(pem) !== '';
    let bundle = BUNDLES.find(path => GLib.file_test(path, GLib.FileTest.IS_REGULAR)) ?? null;
    let anchorDir = ANCHORS.find(path => GLib.file_test(path, GLib.FileTest.IS_DIR)) ?? null;
    let anchor = anchorDir ? GLib.build_filenamev([anchorDir, `${name}.crt`]) : null;
    let bundled = generated && bundle
        ? (readText(bundle) ?? '').replace(/\s+/g, '').includes(normalise(pem))
        : false;
    let anchorText = anchor ? readText(anchor) : null;
    let anchored = generated && anchorText !== null && normalise(anchorText) === normalise(pem);
    let stale = generated && anchorText !== null && !anchored;

    let unmet = null;
    if (!bundled) {
        unmet = !generated ? 'No certificate has been generated'
            : stale ? 'A different certificate of the same name is already installed'
                : !anchored ? 'It has not been installed into the system trust store'
                    : 'The trust store has not been rebuilt since it was installed';
    }
    return {name, pemPath, pem, generated, bundle, anchor, bundled, anchored, stale, unmet};
}
