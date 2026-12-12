// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nilocnt (GNOME Shell extension)
// Ported from AdGuard UI for Linux (https://github.com/dominik-najberg/AdGuard-UI-Linux),
// whose logic and wording this file reimplements; that code is Copyright (C) its
// authors and is GPL-3.0-or-later. See LICENSE.

// proxy.yaml, read directly. `adguard-cli config get` costs a process per key
// and rewrites proxy.yaml and adguard.conf each time; the file is a few KB of
// plain block YAML and can simply be read.

// Scalars only, as a Map of dotted keys ("https_filtering.enabled") to values.
// List items and anything inside them are skipped. Returns null for text that
// holds no mapping at all, which is what an interrupted write looks like.
export function parseScalars(text) {
    if (typeof text !== 'string')
        return null;
    let values = new Map();
    let stack = [];
    let skipDeeperThan = -1;
    for (let raw of text.split('\n')) {
        let line = raw.replace(/\r$/, '');
        if (/^\s*(#.*)?$/.test(line) || /^(---|\.\.\.)\s*$/.test(line))
            continue;
        let indent = line.length - line.trimStart().length;
        let body = line.trimStart();
        if (indent <= skipDeeperThan)
            skipDeeperThan = -1;
        if (skipDeeperThan >= 0)
            continue;
        if (body.startsWith('- ') || body === '-') {
            skipDeeperThan = indent;
            continue;
        }
        let match = /^([A-Za-z0-9_.-]+):(?:\s+(.*))?$/.exec(body);
        if (!match)
            continue;
        while (stack.length > 0 && indent <= stack[stack.length - 1].indent)
            stack.pop();
        let value = stripComment(match[2] ?? '').trim();
        if (value === '') {
            stack.push({indent, key: match[1]});
            continue;
        }
        values.set([...stack.map(entry => entry.key), match[1]].join('.'), scalar(value));
    }
    return values.size > 0 ? values : null;
}

function stripComment(value) {
    let quote = null;
    for (let i = 0; i < value.length; i++) {
        let c = value[i];
        if (quote) {
            if (c === quote)
                quote = null;
        } else if (c === '\'' || c === '"') {
            quote = c;
        } else if (c === '#' && (i === 0 || /\s/.test(value[i - 1]))) {
            return value.slice(0, i);
        }
    }
    return value;
}

function scalar(value) {
    if (value.length >= 2 && value.startsWith('\'') && value.endsWith('\''))
        return value.slice(1, -1).replace(/''/g, '\'');
    if (value.length >= 2 && value.startsWith('"') && value.endsWith('"'))
        return value.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
    if (value === 'true')
        return true;
    if (value === 'false')
        return false;
    if (/^-?\d+$/.test(value))
        return Number(value);
    return value;
}

// As AdGuard UI reads it: a real boolean, 1 or 0, or one of the usual words.
export function boolAt(values, key) {
    let value = values?.get(key);
    if (typeof value === 'boolean')
        return value;
    if (value === 1)
        return true;
    if (value === 0)
        return false;
    if (typeof value === 'string') {
        let word = value.trim().toLowerCase();
        if (['true', 'yes', 'on', '1'].includes(word))
            return true;
        if (['false', 'no', 'off', '0'].includes(word))
            return false;
    }
    return null;
}

export function stringAt(values, key) {
    let value = values?.get(key);
    return typeof value === 'string' ? value : null;
}
