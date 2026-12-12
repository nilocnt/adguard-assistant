// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nilocnt (GNOME Shell extension)
// Ported from AdGuard UI for Linux (https://github.com/dominik-najberg/AdGuard-UI-Linux),
// whose logic and wording this file reimplements; that code is Copyright (C) its
// authors and is GPL-3.0-or-later. See LICENSE.

// Why a refused `status` was refused, read from AdGuard CLI's own log.
//
// Measured by AdGuard UI on v1.4.13: when the CLI cannot reach AdGuard to
// check the licence it logs the failure and from then on refuses EVERY
// command with the sentence it uses for a missing licence, for hours, until
// `activate` is run. The refusal is real, but it is not a lapsed licence, and
// activating has sometimes been followed by `start` failing with "No
// certificate" and a new CA that no browser trusted. The log is how to tell
// the two apart.

export const LOG_TAIL = 256 * 1024;

// The line that carries the reason as a sentence written for a person:
//   ... ERROR [8977] AdGuardCli get_app_state: Failed to get application
//   status: Unable to connect, please check your internet connection
const FAILED_CHECK = 'get_app_state: Failed to get application status: ';

// The reason in the last failed licence check `log` records, unless the CLI
// has run a licensed command since. Every command it dispatches logs a
// `<name>_command: ` line, and a refused one logs nothing of the kind, so such
// a line after the failure means a check has passed and the failure explains
// nothing any more. `activate_command` is the exception: `activate` runs on an
// unlicensed install, so it says nothing about whether a check passed.
export function lastFailedLicenceCheck(log) {
    let last = null;
    for (let line of String(log ?? '').split('\n')) {
        let at = line.indexOf(FAILED_CHECK);
        if (at >= 0) {
            let reason = line.slice(at + FAILED_CHECK.length).trim();
            last = reason === '' ? null : reason;
        } else if (line.includes('_command: ') && !line.includes('activate_command: ')) {
            last = null;
        }
    }
    return last;
}

// What the person is told, and what is true of it.
export function offlineAdvice(reason) {
    return `AdGuard CLI could not reach AdGuard to check the licence (${reason}), so it refuses every command. This is not a lapsed licence. Only activating brings it back, and after an outage like this it has sometimes been followed by a new certificate that browsers did not trust yet — so check the connection first.`;
}
