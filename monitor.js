// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nilocnt (GNOME Shell extension)
// Ported from AdGuard UI for Linux (https://github.com/dominik-najberg/AdGuard-UI-Linux),
// whose logic and wording this file reimplements; that code is Copyright (C) its
// authors and is GPL-3.0-or-later. See LICENSE.

import {parseScalars} from './config.js';

// Decides when `adguard-cli status` is worth running. Every invocation
// rewrites adguard.conf and proxy.yaml, so asking every few seconds is not
// free: AdGuard UI measured 26,698 of those in a day and suspects them for
// licences it saw lost. The tick here is local: it looks at proxy.yaml's
// content and at the AdGuard daemons in /proc, and runs `status` only when
// they moved, when the last answer is old, or while a start is settling.

export const POLL = 2000;
export const HEARTBEAT = 60000;     // a good answer is reused this long
export const FAILING_EVERY = 10000; // a refusal is looked at again sooner
export const SETTLE = 10000;        // after something moved, ask every tick
export const CONFIRM = 25;          // a changed proxy.yaml is read twice
export const HIDDEN_ONE_IN = 5;     // menu closed: one tick in five

// `timers` is {repeat(ms, fn) -> id, set(ms, fn) -> id, clear(id), now() -> ms}.
export class StatusMonitor {
    constructor({timers, readConfigText, daemons, runStatus, onConfig, menuOpen}) {
        this._timers = timers;
        this._readConfigText = readConfigText;
        this._daemons = daemons;
        this._runStatus = runStatus;
        this._onConfig = onConfig;
        this._menuOpen = menuOpen;

        this._tickId = null;
        this._skipped = 0;
        this._configSeen = null;
        this._candidate = null;
        this._procs = null;
        this._movedAt = null;
        this._lastStatusAt = null;
        this._failing = false;
        this._asking = false;
        this._forced = false;
        this._stopped = false;
    }

    start() {
        this.tick(true);
        this._tickId = this._timers.repeat(POLL, () => this.tick());
    }

    stop() {
        this._stopped = true;
        if (this._tickId !== null)
            this._timers.clear(this._tickId);
        this._tickId = null;
        this._timers.clear(this._confirmId);
        this._confirmId = null;
    }

    // Something we did (start, stop, a setting) is about to change the answer.
    settle() {
        this._movedAt = this._timers.now();
        this._forced = true;
        this._maybeAsk();
    }

    tick(first = false) {
        if (this._stopped)
            return;
        if (!first && !this._menuOpen()) {
            this._skipped = (this._skipped + 1) % HIDDEN_ONE_IN;
            if (this._skipped !== 0)
                return;
        }
        let now = this._timers.now();

        let raw = this._readConfigText();
        if (raw !== null && raw !== this._configSeen && raw !== this._candidate && parseScalars(raw) !== null) {
            this._candidate = raw;
            this._timers.clear(this._confirmId);
            this._confirmId = this._timers.set(CONFIRM, () => this._confirm(raw));
        }

        let procs = this._daemons();
        if (this._procs !== null && procs !== this._procs)
            this._movedAt = now;
        this._procs = procs;
        this._maybeAsk();
    }

    // proxy.yaml read twice, 25 ms apart, with the same content both times:
    // anything else was caught mid-write.
    _confirm(raw) {
        if (this._stopped)
            return;
        if (this._readConfigText() !== raw) {
            this._candidate = null;
            return;
        }
        let first = this._configSeen === null;
        this._configSeen = raw;
        this._candidate = null;
        this._onConfig(raw);
        if (!first) {
            this._movedAt = this._timers.now();
            this._maybeAsk();
        }
    }

    _maybeAsk() {
        if (this._asking || this._stopped)
            return;
        let now = this._timers.now();
        let settling = this._movedAt !== null && now - this._movedAt < SETTLE;
        let stale = this._lastStatusAt === null ||
            now - this._lastStatusAt >= (this._failing ? FAILING_EVERY : HEARTBEAT);
        if (!(this._forced || settling || stale))
            return;
        this._forced = false;
        this._asking = true;
        this._runStatus(ok => {
            this._asking = false;
            this._lastStatusAt = this._timers.now();
            if (ok !== null)
                this._failing = !ok;
        });
    }
}
