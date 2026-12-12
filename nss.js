// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nilocnt (GNOME Shell extension)
// Ported from AdGuard UI for Linux (https://github.com/dominik-najberg/AdGuard-UI-Linux),
// whose logic and wording this file reimplements; that code is Copyright (C) its
// authors and is GPL-3.0-or-later. See LICENSE.

import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

import {certInstaller, systemProgram} from './trust.js';

// Browsers keep certificate stores of their own (NSS, cert9.db). This reads
// them, read-only, and adds AdGuard's certificate to them with certutil, the
// same two things AdGuard UI does. It changes only files in the user's home.

const DATABASE = 'cert9.db';
const INSTALLER_TRUST = 'TC,C,T';
const RENEW_LIMIT = 64;

const CHROMIUM = [
    ['Chromium-based browsers', '.pki/nssdb', true],
    ['Chromium (snap)', 'snap/chromium/current/.pki/nssdb', true],
    ['Chrome (Flatpak)', '.var/app/com.google.Chrome/.pki/nssdb', false],
    ['Brave (Flatpak)', '.var/app/com.brave.Browser/.pki/nssdb', false],
    ['Edge (Flatpak)', '.var/app/com.microsoft.Edge/.pki/nssdb', false],
    ['Vivaldi (Flatpak)', '.var/app/com.vivaldi.Vivaldi/.pki/nssdb', false],
    ['Ungoogled Chromium (Flatpak)', '.var/app/io.github.ungoogled_software.ungoogled_chromium/.pki/nssdb', false],
];

const FIREFOX_UNSCANNED = [
    ['Firefox', '.config/mozilla/firefox'],
    ['Firefox (Flatpak)', '.var/app/org.mozilla.firefox/.mozilla/firefox'],
    ['Firefox (Flatpak)', '.var/app/org.mozilla.firefox/config/mozilla/firefox'],
];

// Reads one store: is the certificate there, and is it trusted to identify
// websites? Counts earlier certificates of the same name as `stale`.
export const NSS_SCRIPT = String.raw`
import json, sqlite3, sys

CERTIFICATE = "X'00000001'"
TRUST = "X'CE534353'"
TRUSTED = bytes.fromhex('CE534352')

def read(path, der, nickname):
    try:
        connection = sqlite3.connect('file:' + path + '?mode=ro', uri=True, timeout=0.2)
        certificates = connection.execute(
            'SELECT a3, a11, a81, a82 FROM nssPublic WHERE a0 = ' + CERTIFICATE).fetchall()
        trust = {}
        for issuer, serial, value in connection.execute(
                'SELECT a81, a82, ace536358 FROM nssPublic WHERE a0 = ' + TRUST):
            trust[(bytes(issuer), bytes(serial))] = bytes(value)
        connection.close()
    except Exception as error:
        return {'state': 'unreadable', 'why': str(error)}

    found, trusted, stale = False, False, 0
    for label, value, issuer, serial in certificates:
        if isinstance(label, str):
            label = label.encode()
        if bytes(value) == der:
            found = True
            if trust.get((bytes(issuer), bytes(serial))) == TRUSTED:
                trusted = True
        elif bytes(label or b'') == nickname.encode():
            stale += 1
    if not found:
        return {'state': 'missing', 'stale': stale}
    return {'state': 'trusted' if trusted else 'untrusted', 'stale': stale}

try:
    spec = json.loads(sys.argv[1])
    print(json.dumps([read(store['path'], bytes.fromhex(spec['der']), spec['nickname'])
                      for store in spec['stores']]))
except Exception as error:
    print(error, file=sys.stderr)
    sys.exit(1)
`;

function readText(path) {
    try {
        let [ok, bytes] = GLib.file_get_contents(path);
        return ok ? new TextDecoder().decode(bytes) : null;
    } catch (_error) {
        return null;
    }
}

function children(dir) {
    let names = [];
    try {
        let enumerator = Gio.File.new_for_path(dir).enumerate_children('standard::name', Gio.FileQueryInfoFlags.NONE, null);
        let info;
        while ((info = enumerator.next_file(null)) !== null)
            names.push(info.get_name());
    } catch (_error) {
        // No such directory.
    }
    return names.sort();
}

function isFile(path) {
    return GLib.file_test(path, GLib.FileTest.IS_REGULAR);
}

// profiles.ini: the [ProfileN] sections, with Name, Path, IsRelative, Default.
function parseProfiles(ini) {
    let found = [];
    let current = null;
    for (let raw of ini.split('\n')) {
        let line = raw.trim();
        if (/^\[Profile\d+\]$/.test(line)) {
            current = {name: '', path: '', relative: true, default: false};
            found.push(current);
        } else if (line.startsWith('[') && line.endsWith(']')) {
            current = null;
        } else if (current) {
            if (line.startsWith('Name='))
                current.name = line.slice(5);
            else if (line.startsWith('Path='))
                current.path = line.slice(5);
            else if (line.startsWith('IsRelative='))
                current.relative = line.slice(11) !== '0';
            else if (line.startsWith('Default='))
                current.default = line.slice(8) === '1';
        }
    }
    return found;
}

// Every browser certificate store on this machine that AdGuard's installer,
// or Add to Browsers, could reach. `state` and `stale` are filled in by
// readStates().
export function detectStores() {
    let home = GLib.get_home_dir();
    let stores = [];

    let roots = [['Firefox', GLib.build_filenamev([home, '.mozilla/firefox']), true]];
    for (let snap of children(GLib.build_filenamev([home, 'snap'])).filter(name => name.startsWith('firefox')))
        roots.push(['Firefox (snap)', GLib.build_filenamev([home, 'snap', snap, 'common/.mozilla/firefox']), true]);
    for (let [browser, dir] of FIREFOX_UNSCANNED)
        roots.push([browser, GLib.build_filenamev([home, dir]), false]);

    for (let [browser, root, scanned] of roots) {
        if (!GLib.file_test(root, GLib.FileTest.IS_DIR))
            continue;
        let ini = readText(GLib.build_filenamev([root, 'profiles.ini']));
        if (ini === null)
            continue;
        parseProfiles(ini).forEach((listed, index) => {
            let dir = listed.relative ? GLib.build_filenamev([root, listed.path]) : listed.path;
            let database = GLib.build_filenamev([dir, DATABASE]);
            if (!isFile(database))
                return;
            stores.push({
                browser, scanned, database, state: null, stale: 0, why: '',
                profile: {name: listed.name, number: index + 1, default: listed.default, dir},
            });
        });
    }

    for (let [browser, dir, scanned] of CHROMIUM) {
        let database = GLib.build_filenamev([home, dir, DATABASE]);
        if (isFile(database))
            stores.push({browser, scanned, database, profile: null, state: null, stale: 0, why: ''});
    }
    return stores;
}

function run(argv, callback) {
    try {
        let process = Gio.Subprocess.new(argv,
            Gio.SubprocessFlags.STDIN_PIPE | Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE);
        // No stdin text: closes it at once, so certutil can never wait for a
        // password that nobody can type.
        process.communicate_utf8_async(null, null, (_process, result) => {
            try {
                let [, stdout, stderr] = process.communicate_utf8_finish(result);
                callback({ok: process.get_successful(), stdout: stdout ?? '', stderr: stderr ?? ''});
            } catch (error) {
                callback({ok: false, stdout: '', stderr: String(error)});
            }
        });
    } catch (error) {
        callback({ok: false, stdout: '', stderr: String(error)});
    }
}

// Fills `state` ('trusted' | 'missing' | 'untrusted' | 'unreadable'), `stale`
// and `why` on every store, then calls back.
export function readStates(stores, nickname, derHex, callback) {
    if (stores.length === 0) {
        callback(stores);
        return;
    }
    let spec = JSON.stringify({nickname, der: derHex, stores: stores.map(store => ({path: store.database}))});
    run([systemProgram('python3') ?? 'python3', '-c', NSS_SCRIPT, spec], result => {
        let states = null;
        if (result.ok) {
            try {
                states = JSON.parse(result.stdout.trim());
            } catch (_error) {
                states = null;
            }
        }
        stores.forEach((store, index) => {
            let state = states?.[index];
            if (!state) {
                store.state = 'unreadable';
                store.why = result.stderr.trim() || 'no reading came back';
                return;
            }
            store.state = state.state;
            store.stale = state.stale ?? 0;
            store.why = state.why ?? '';
        });
        callback(stores);
    });
}

export function certutil() {
    let explicit = GLib.getenv('ADGUARD_CERTUTIL');
    if (explicit)
        return isFile(explicit) ? explicit : null;
    let installer = certInstaller();
    if (installer) {
        let beside = GLib.build_filenamev([GLib.path_get_dirname(installer), 'certutil']);
        if (isFile(beside))
            return beside;
    }
    return GLib.find_program_in_path('certutil');
}

function target(store) {
    return `sql:${GLib.path_get_dirname(store.database)}`;
}

function lastLine(text) {
    let lines = text.trim().split('\n');
    return lines[lines.length - 1] || '';
}

function addTo(store, tool, pemPath, nickname, callback) {
    run([tool, '-A', '-n', nickname, '-t', INSTALLER_TRUST, '-i', pemPath, '-d', target(store)], result => {
        callback(result.ok ? null : (lastLine(result.stderr) || 'certutil failed'));
    });
}

// A store that holds earlier certificates of the same name has them removed
// first, then the current one added.
function renewIn(store, tool, pemPath, nickname, callback) {
    let remove = remaining => {
        if (remaining === 0) {
            addTo(store, tool, pemPath, nickname, callback);
            return;
        }
        run([tool, '-D', '-n', nickname, '-d', target(store)], result => {
            if (result.ok)
                remove(remaining - 1);
            else
                addTo(store, tool, pemPath, nickname, callback);
        });
    };
    remove(RENEW_LIMIT);
}

// One store after another. `done` gets [{store, error}] with error null on
// success.
export function addToStores(stores, tool, pemPath, nickname, done) {
    let results = [];
    let next = index => {
        if (index >= stores.length) {
            done(results);
            return;
        }
        let store = stores[index];
        let finish = error => {
            results.push({store, error});
            next(index + 1);
        };
        if (store.stale > 0)
            renewIn(store, tool, pemPath, nickname, finish);
        else
            addTo(store, tool, pemPath, nickname, finish);
    };
    next(0);
}
