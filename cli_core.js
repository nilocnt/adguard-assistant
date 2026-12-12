// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nilocnt (GNOME Shell extension)
// Ported from AdGuard UI for Linux (https://github.com/dominik-najberg/AdGuard-UI-Linux),
// whose logic and wording this file reimplements; that code is Copyright (C) its
// authors and is GPL-3.0-or-later. See LICENSE.

// How AdGuard CLI is run, without any GLib or Gio in it so that it can be read
// and tested on its own. The rules come from AdGuard UI's own runner, which
// learned each of them the hard way:
//
//  - One command at a time. Every invocation rewrites adguard.conf, where the
//    licence lives, and proxy.yaml; two at once can leave either half-written.
//  - A command that outlives its deadline is reported, never killed. A kill
//    between the CLI's truncate and its write of adguard.conf leaves the
//    licence file empty. The next command waits until it has really exited.
//  - The deadline depends on the command: start can take a minute when it has
//    to recover, and a network command longer still.
//  - Output is collected for a couple of seconds after the process exits and no
//    longer: `start` leaves the proxy daemon behind holding the same pipes, so
//    waiting for end-of-file there could wait forever.
//  - A refusal is not a malformed command line: an inactive licence and a
//    network that is down both exit 1, and say so in words.

export const TIMEOUTS = {LOCAL: 15000, START: 90000, NETWORK: 120000, EXPORT: 300000};
export const COLLECT_GRACE = 2000;
export const NOT_FOUND = 'AdGuard CLI not found — install adguard-cli, or set $ADGUARD_CLI to its path';

const ANSI = /[\u001B\u009B][[\]()#;?]*(?:(?:(?:[a-zA-Z\d]*(?:;[-a-zA-Z\d/#&.:=?%@~_]+)*)?\u0007)|(?:(?:\d{1,4}(?:;\d{0,4})*)?[\dA-PR-TZcf-nq-uy=><~]))/g;

// Turns the chunks of a pipe into text without splitting a character that
// arrives in two pieces. GJS's TextDecoder does not implement the `stream`
// option (it throws), so the incomplete tail of a chunk is held back here and
// completed by the next one.
export class Utf8Collector {
    constructor() {
        this._pending = new Uint8Array(0);
    }

    push(bytes) {
        let all = new Uint8Array(this._pending.length + bytes.length);
        all.set(this._pending, 0);
        all.set(bytes, this._pending.length);
        let end = all.length;
        for (let back = 1; back <= Math.min(3, all.length); back++) {
            let byte = all[all.length - back];
            if ((byte & 0xC0) === 0x80)
                continue;
            let need = byte >= 0xF0 ? 4 : byte >= 0xE0 ? 3 : byte >= 0xC0 ? 2 : 1;
            if (need > back)
                end = all.length - back;
            break;
        }
        this._pending = all.slice(end);
        return end === 0 ? '' : new TextDecoder().decode(all.subarray(0, end));
    }

    // Whatever is left when the pipe closes: a truncated character, decoded
    // as the replacement character rather than lost or thrown on.
    flush() {
        let rest = this._pending;
        this._pending = new Uint8Array(0);
        return rest.length === 0 ? '' : new TextDecoder().decode(rest);
    }
}

export function stripAnsi(value) {
    return String(value ?? '').replace(ANSI, '');
}

export function timeoutFor(args) {
    let [first, second] = args;
    if (first === 'start' || first === 'restart')
        return TIMEOUTS.START;
    if (first === 'export-settings' || first === 'import-settings')
        return TIMEOUTS.EXPORT;
    if (first === 'activate' || first === 'check-update' || first === 'update' || (first === 'filters' && second === 'update'))
        return TIMEOUTS.NETWORK;
    return TIMEOUTS.LOCAL;
}

// The part of a command line that is safe to put in a message: never a value,
// which may be a password, a licence key or a URL with credentials in it.
export function commandName(args) {
    let [first, second] = args;
    let verbs = ['get', 'set', 'list', 'update', 'install', 'enable', 'disable', 'remove', 'import', 'export'];
    if (['config', 'filters', 'userscripts', 'userscript'].includes(first) && verbs.includes(second))
        return `${first} ${second}`;
    return String(first ?? '');
}

function lines(text) {
    return String(text ?? '').split('\n').map(line => line.trim());
}

function firstLine(text) {
    return lines(text).find(line => line !== '') ?? null;
}

function lastLine(text) {
    return lines(text).filter(line => line !== '').pop() ?? null;
}

// stderr's first line names a licence that needs activating.
export function licenceComplaint(stderr) {
    let complaint = firstLine(stderr);
    if (complaint === null)
        return null;
    let haystack = complaint.toLowerCase();
    if (!(haystack.includes('licen') && haystack.includes('activat')))
        return null;
    let advice = lines(stderr).find(line => {
        let lowered = line.toLowerCase();
        return lowered.startsWith('you can') && lowered.includes('activat');
    });
    return advice && advice !== complaint ? `${complaint} — ${advice}` : complaint;
}

// "Error while checking license status: Unable to connect…": the CLI could not
// reach AdGuard, so it refused without knowing the answer. Not a lapsed
// licence, and nothing to activate.
export function licenceCheckFailure(stdout, stderr) {
    for (let text of [stdout, stderr]) {
        let found = lines(text).find(line => line.toLowerCase().startsWith('error while checking licen'));
        if (found)
            return found;
    }
    return null;
}

// `start` exits 0 and says on stdout that it did not start, for instance when
// there is no certificate.
export function startRefusal(stdout) {
    return lines(stdout).find(line =>
        line.startsWith('Failed to start proxy server') ||
        line.startsWith('Failed to start the AdGuard proxy server:')) ?? null;
}

export function classify({args, code, stdout, stderr}) {
    let base = {args, code, stdout, stderr};
    if (code !== 0) {
        let complaint = licenceComplaint(stderr);
        if (complaint !== null)
            return {...base, ok: false, kind: 'unlicensed', message: complaint};
        let check = licenceCheckFailure(stdout, stderr);
        if (check !== null)
            return {...base, ok: false, kind: 'licence-check-failed', message: check};
        if (firstLine(stderr) === null) {
            let said = lastLine(stdout);
            if (said !== null)
                return {...base, ok: false, kind: 'refused', message: said};
        }
        let why = firstLine(stderr);
        return {...base, ok: false, kind: 'bad-invocation',
            message: `adguard-cli rejected \`${commandName(args)}\` (exit ${code})${why ? `: ${why}` : ''}`};
    }
    if (args[0] === 'start' || args[0] === 'restart') {
        let refusal = startRefusal(stdout);
        if (refusal !== null) {
            // `start` against a proxy that is already up answers in the same
            // words as a real failure, at exit 0 ("Failed to start the AdGuard
            // proxy server: It is already running"). The proxy is running,
            // which is all a start is for, so that is not a failure.
            if (args[0] === 'start' && /already running/i.test(refusal))
                return {...base, ok: true, kind: 'ok', message: refusal, alreadyRunning: true};
            return {...base, ok: false, kind: 'start-failed', message: refusal};
        }
    }
    return {...base, ok: true, kind: 'ok', message: ''};
}

function failure(kind, args, message) {
    return {ok: false, kind, args, code: null, stdout: '', stderr: '', message};
}

// `timers` is {set(ms, fn) -> id, clear(id), now() -> ms}. `launcher.spawn`
// starts a process and reports back through {stdout(text), stderr(text),
// eof(), exit(code)}; it may throw if the process cannot start, and returns a
// handle whose abandon() lets go of the pipes. `resolveBinary()` returns the
// path of adguard-cli, or null.
export class Runner {
    constructor({launcher, timers, resolveBinary}) {
        this._launcher = launcher;
        this._timers = timers;
        this._resolveBinary = resolveBinary;
        this._queue = [];
        this._current = null;
        this._down = false;
    }

    run(args, callback, {timeout = timeoutFor(args), stdin = null} = {}) {
        if (this._down)
            return;
        let item = {args, callback, timeout, stdin, waiting: null};
        // Past its own deadline in the queue, a command is not run at all.
        item.waiting = this._timers.set(timeout, () => {
            let at = this._queue.indexOf(item);
            if (at < 0)
                return;
            this._queue.splice(at, 1);
            this._deliver(item, failure('busy', args,
                `\`adguard-cli ${commandName(args)}\` was not run: an earlier AdGuard CLI command is still running`));
        });
        this._queue.push(item);
        this._pump();
    }

    // Nothing more is delivered. A command already running is left to finish:
    // killing one can empty the licence file.
    shutdown() {
        this._down = true;
        for (let item of this._queue)
            this._timers.clear(item.waiting);
        this._queue = [];
        if (this._current)
            this._current.reported = true;
    }

    _deliver(item, result) {
        try {
            item.callback(result);
        } catch (error) {
            globalThis.console?.error?.(`[AdGuard CLI] A command callback failed: ${error}`);
        }
    }

    _pump() {
        if (this._current || this._queue.length === 0 || this._down)
            return;
        let item = this._queue.shift();
        this._timers.clear(item.waiting);

        let binary = this._resolveBinary();
        if (binary === null) {
            this._deliver(item, failure('not-found', item.args, NOT_FOUND));
            this._pump();
            return;
        }

        let cur = {item, out: '', err: '', code: null, exited: false, eof: false, reported: false, grace: null, deadline: null, handle: null};
        this._current = cur;
        cur.deadline = this._timers.set(item.timeout, () => {
            if (cur.reported)
                return;
            cur.reported = true;
            this._deliver(item, failure('timed-out', item.args,
                `\`adguard-cli ${commandName(item.args)}\` did not finish within ${Math.round(item.timeout / 1000)}s; it was left to finish on its own`));
        });
        try {
            cur.handle = this._launcher.spawn([binary, ...item.args], {
                stdin: item.stdin,
                stdout: text => { cur.out += text; },
                stderr: text => { cur.err += text; },
                eof: () => { cur.eof = true; this._settle(cur); },
                exit: code => { cur.exited = true; cur.code = code; this._settle(cur); },
            });
        } catch (error) {
            this._timers.clear(cur.deadline);
            this._current = null;
            this._deliver(item, failure('spawn', item.args, `could not execute ${binary}: ${error}`));
            this._pump();
        }
    }

    // The process has exited and its output has either ended or been given the
    // grace period to: this is the moment the command is over.
    _settle(cur) {
        if (cur !== this._current || !cur.exited)
            return;
        if (cur.eof) {
            this._finish(cur);
        } else if (cur.grace === null) {
            cur.grace = this._timers.set(COLLECT_GRACE, () => this._finish(cur));
        }
    }

    _finish(cur) {
        if (cur !== this._current)
            return;
        this._timers.clear(cur.deadline);
        if (cur.grace !== null)
            this._timers.clear(cur.grace);
        this._current = null;
        try {
            cur.handle?.abandon?.();
        } catch (_error) {
            // Already closed.
        }
        if (!cur.reported) {
            cur.reported = true;
            this._deliver(cur.item, classify({
                args: cur.item.args,
                code: cur.code,
                stdout: stripAnsi(cur.out),
                stderr: stripAnsi(cur.err),
            }));
        }
        this._pump();
    }
}
