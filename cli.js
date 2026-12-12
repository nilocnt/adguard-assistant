// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nilocnt (GNOME Shell extension)
// Ported from AdGuard UI for Linux (https://github.com/dominik-najberg/AdGuard-UI-Linux),
// whose logic and wording this file reimplements; that code is Copyright (C) its
// authors and is GPL-3.0-or-later. See LICENSE.

import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

import {Runner, Utf8Collector} from './cli_core.js';
import {LOG_TAIL} from './licence.js';
import {isDaemon} from './orphan.js';
import {cliBinary, dataDir, systemProgram} from './trust.js';

// The GLib/Gio side of cli_core.js: starting processes, timers, and the two
// cheap local reads the status monitor needs (proxy.yaml, and the AdGuard
// daemons in /proc).

export const configPath = () => GLib.build_filenamev([dataDir(), 'proxy.yaml']);

// Source ids that are still pending: removing one that already fired makes
// GLib complain, and the runner clears its deadline timers whether or not
// they went off.
const pending = new Set();

export const timers = {
    now: () => GLib.get_monotonic_time() / 1000,
    set(ms, fn) {
        let id = GLib.timeout_add(GLib.PRIORITY_DEFAULT, Math.max(1, Math.round(ms)), () => {
            pending.delete(id);
            fn();
            return GLib.SOURCE_REMOVE;
        });
        pending.add(id);
        return id;
    },
    repeat(ms, fn) {
        let id = GLib.timeout_add(GLib.PRIORITY_DEFAULT, Math.round(ms), () => {
            fn();
            return GLib.SOURCE_CONTINUE;
        });
        pending.add(id);
        return id;
    },
    clear(id) {
        if (id && pending.delete(id))
            GLib.Source.remove(id);
    },
};

function readStream(stream, onText, onDone) {
    let collector = new Utf8Collector();
    let finish = () => {
        let rest = collector.flush();
        if (rest !== '')
            onText(rest);
        onDone();
    };
    let loop = () => stream.read_bytes_async(4096, GLib.PRIORITY_DEFAULT, null, (source, result) => {
        let bytes;
        try {
            bytes = source.read_bytes_finish(result);
        } catch (_error) {
            finish();
            return;
        }
        if (bytes.get_size() === 0) {
            finish();
            return;
        }
        let text = collector.push(bytes.toArray());
        if (text !== '')
            onText(text);
        loop();
    });
    loop();
}

const launcher = {
    spawn(argv, handlers) {
        let process = new Gio.Subprocess({
            argv,
            flags: Gio.SubprocessFlags.STDIN_PIPE | Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE,
        });
        process.init(null);

        // stdin is closed at once, or written once and closed: the CLI must
        // never be left waiting for a password nobody can type.
        let input = process.get_stdin_pipe();
        try {
            if (handlers.stdin)
                input.write_all(new TextEncoder().encode(handlers.stdin), null);
            input.close(null);
        } catch (_error) {
            // The process already ended.
        }

        let open = 2;
        let done = () => {
            if (--open === 0)
                handlers.eof();
        };
        let out = process.get_stdout_pipe();
        let err = process.get_stderr_pipe();
        readStream(out, handlers.stdout, done);
        readStream(err, handlers.stderr, done);
        let exited = false;
        let watch = null;
        process.wait_async(null, (source, result) => {
            try {
                source.wait_finish(result);
            } catch (_error) {
                // Reported through the exit status below.
            }
            if (exited)
                return;
            exited = true;
            if (watch !== null)
                timers.clear(watch);
            handlers.exit(source.get_if_exited() ? source.get_exit_status() : -1);
        });

        // A second way to notice the process is gone, in case its exit
        // notification never arrives: a queue that waits for an exit that has
        // already happened would stay blocked for good. /proc/<pid> is gone
        // once the process has been reaped.
        let pid = process.get_identifier();
        let gone = 0;
        watch = timers.repeat(1000, () => {
            if (exited) {
                timers.clear(watch);
                return;
            }
            gone = GLib.file_test(`/proc/${pid}`, GLib.FileTest.EXISTS) ? 0 : gone + 1;
            if (gone >= 2) {
                exited = true;
                timers.clear(watch);
                console.warn(`[AdGuard CLI] Process ${pid} is gone but its exit was never reported; carrying on`);
                handlers.exit(0);
            }
        });
        return {
            abandon() {
                for (let stream of [out, err]) {
                    try {
                        stream.close_async(GLib.PRIORITY_DEFAULT, null, () => {});
                    } catch (_error) {
                        // Already closed.
                    }
                }
            },
        };
    },
};

// A runner that finds adguard-cli the way AdGuard UI does, and looks again
// whenever the last place it found it has gone.
export function createCliRunner() {
    let cached = null;
    return new Runner({
        launcher,
        timers,
        resolveBinary: () => {
            if (cached && GLib.file_test(cached, GLib.FileTest.IS_REGULAR))
                return cached;
            cached = cliBinary();
            return cached;
        },
    });
}

export function readConfigText() {
    try {
        let [ok, bytes] = GLib.file_get_contents(configPath());
        return ok ? new TextDecoder().decode(bytes) : null;
    } catch (_error) {
        return null;
    }
}

function resolvedBinary() {
    let binary = cliBinary();
    if (!binary)
        return null;
    let real;
    try {
        real = GLib.canonicalize_filename(binary, null);
        let link = GLib.file_read_link(real);
        real = GLib.path_is_absolute(link) ? link : GLib.build_filenamev([GLib.path_get_dirname(real), link]);
    } catch (_error) {
        // Not a symlink.
    }
    return real;
}

// The two things /proc/<pid>/stat gives that matter here: whether the process
// is a zombie, and when it started. The start time, in clock ticks since boot,
// is what tells a process from a later one that was given the same pid.
function procStat(pid) {
    try {
        let [, stat] = GLib.file_get_contents(`/proc/${pid}/stat`);
        let text = new TextDecoder().decode(stat);
        let rest = text.slice(text.lastIndexOf(')') + 2).split(' ');
        return {state: rest[0], started: rest[19]};
    } catch (_error) {
        return null;
    }
}

// The running AdGuard daemons: [{pid, started}]. A daemon is the resolved
// adguard-cli binary running `start --no-fork`; the `start` that forks it is
// not one, and a daemon that has already exited is not holding anything.
export function listDaemons() {
    let real = resolvedBinary();
    if (!real)
        return [];
    let names = [];
    try {
        let enumerator = Gio.File.new_for_path('/proc').enumerate_children('standard::name', Gio.FileQueryInfoFlags.NONE, null);
        let info;
        while ((info = enumerator.next_file(null)) !== null) {
            let name = info.get_name();
            if (/^\d+$/.test(name))
                names.push(name);
        }
    } catch (_error) {
        return [];
    }
    let found = [];
    for (let name of names) {
        try {
            if (GLib.file_read_link(`/proc/${name}/exe`) !== real)
                continue;
            let [, cmdline] = GLib.file_get_contents(`/proc/${name}/cmdline`);
            let args = new TextDecoder().decode(cmdline).split('\0').filter(arg => arg !== '');
            if (!isDaemon(args))
                continue;
            let stat = procStat(name);
            if (stat && stat.state !== 'Z')
                found.push({pid: Number(name), started: stat.started});
        } catch (_error) {
            // Not ours, or already gone.
        }
    }
    return found.sort((a, b) => a.pid - b.pid);
}

// Still the same process: not exited, and not a later one with the same pid.
export function daemonAlive(daemon) {
    let stat = procStat(daemon.pid);
    return stat !== null && stat.state !== 'Z' && stat.started === daemon.started;
}

// SIGTERM to one pid, and nothing else. Needs no privilege. The caller has
// just checked that the pid is the process it listed.
export function signalTerm(pid) {
    if (!Number.isInteger(pid) || pid <= 1)
        return;
    let kill = systemProgram('kill');
    if (kill === null) {
        console.error('[AdGuard CLI] kill was not found in /usr/bin or /bin; nothing was signalled');
        return;
    }
    try {
        Gio.Subprocess.new([kill, '-TERM', String(pid)],
            Gio.SubprocessFlags.STDOUT_SILENCE | Gio.SubprocessFlags.STDERR_SILENCE);
    } catch (error) {
        console.error(`[AdGuard CLI] Could not signal ${pid}: ${error}`);
    }
}

// A string that changes when a daemon starts, stops or is replaced, for the
// status monitor.
export function daemonSignature() {
    return listDaemons().map(daemon => `${daemon.pid}:${daemon.started}`).join(',');
}

// The last 256 KiB of AdGuard CLI's own log, read only after a refusal. A
// missing or unreadable log is an empty string: the answer for anything this
// code cannot see.
export function readAppLogTail() {
    try {
        let file = Gio.File.new_for_path(GLib.build_filenamev([dataDir(), 'logs', 'app.log']));
        let size = file.query_info('standard::size', Gio.FileQueryInfoFlags.NONE, null).get_size();
        let offset = Math.max(0, size - LOG_TAIL);
        let stream = file.read(null);
        try {
            stream.seek(offset, GLib.SeekType.SET, null);
            let text = new TextDecoder().decode(stream.read_bytes(LOG_TAIL, null).toArray());
            // Started mid-line: drop the part of the line that was cut.
            return offset > 0 ? text.slice(text.indexOf('\n') + 1) : text;
        } finally {
            stream.close(null);
        }
    } catch (_error) {
        return '';
    }
}
