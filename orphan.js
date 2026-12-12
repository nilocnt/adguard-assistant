// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nilocnt (GNOME Shell extension)
// Ported from AdGuard UI for Linux (https://github.com/dominik-najberg/AdGuard-UI-Linux),
// whose logic and wording this file reimplements; that code is Copyright (C) its
// authors and is GPL-3.0-or-later. See LICENSE.

// A leftover AdGuard daemon, and the one thing that may be done about it.
//
// AdGuard UI measured this failure: a proxy process outlives what the CLI
// knows about, `status` reports "stopped", and every `start` then takes 60 s
// to fail on ports the leftover still holds. This is the decision logic and
// wording for clearing it, with no GLib in it, so that the rules that keep it
// safe can be tested. They are AdGuard UI's own:
//
//  - A daemon is only a leftover when `status` POSITIVELY says stopped. A
//    refused `status` (a lost licence, a network outage) says nothing about
//    the process; AdGuard UI once took a refusal for "stopped" and ended its
//    user's working proxy seven seconds later.
//  - Only the daemons that were listed, and only while they are still the
//    same process: a pid that is gone, or has been reused, is never signalled.
//  - SIGTERM, to those processes and nothing else; it needs no privilege.
//  - All or nothing in what is reported: they hold the same ports, so one
//    survivor is enough to keep the next start failing.

export const REAPED_WITHIN = 5000;
export const POLL = 50;
export const DAEMON_ARGS = ['start', '--no-fork'];

// The daemon is the CLI running `start --no-fork`. The `start` that forks it
// has no such argument, and a URL that merely contains "start" is not an
// argument of its own.
export function isDaemon(args) {
    return DAEMON_ARGS.every(wanted => args.includes(wanted));
}

// `status` answered, and said the proxy is not running: the only reading that
// may lead to signalling anything. `status` is the parsed output.
export function positivelyStopped(result, status) {
    return result?.ok === true && status?.running === false;
}

export const plural = (count, one, many) => count === 1 ? one : many;

export function pidList(pids) {
    return `${plural(pids.length, 'pid', 'pids')} ${pids.join(', ')}`;
}

export function clearedNote(pids) {
    return `Cleared ${plural(pids.length, 'a stopped proxy process', 'stopped proxy processes')} that AdGuard had lost track of (${pidList(pids)}). Protection can be started now.`;
}

export function couldntClear(daemons) {
    let pids = daemons.map(daemon => daemon.pid);
    return `${plural(pids.length, 'A stopped AdGuard process is', 'Stopped AdGuard processes are')} still holding the proxy ports and did not exit when asked (${pidList(pids)})`;
}

export function strandedSummary(daemons) {
    let pids = daemons.map(daemon => daemon.pid);
    return `${plural(pids.length, 'A stopped AdGuard process is', 'Stopped AdGuard processes are')} still holding the proxy ports (${pidList(pids)}), so starting it fails`;
}

// `deps` is {alive(daemon), kill(pid)}, `timers` is {set(ms, fn)}. Calls
// done(true) once the process is gone.
export function terminate(daemon, deps, timers, done) {
    // Already gone, or the pid now belongs to something else. Signalling here
    // would be the one genuinely dangerous thing this module could do.
    if (!deps.alive(daemon)) {
        done(true);
        return;
    }
    deps.kill(daemon.pid);
    let waited = 0;
    let look = () => timers.set(POLL, () => {
        if (!deps.alive(daemon)) {
            done(true);
            return;
        }
        waited += POLL;
        if (waited >= REAPED_WITHIN) {
            done(!deps.alive(daemon));
            return;
        }
        look();
    });
    look();
}

// Every daemon is asked, then the results are judged together: done(pids) if
// they all ended, done(null) if any would not.
export function clearAll(daemons, deps, timers, done) {
    if (daemons.length === 0) {
        done([]);
        return;
    }
    let results = new Array(daemons.length).fill(null);
    daemons.forEach((daemon, index) => {
        terminate(daemon, deps, timers, ended => {
            results[index] = ended;
            if (results.every(result => result !== null))
                done(results.every(Boolean) ? daemons.map(d => d.pid) : null);
        });
    });
}
