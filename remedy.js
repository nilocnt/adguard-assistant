// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nilocnt (GNOME Shell extension)
// Ported from AdGuard UI for Linux (https://github.com/dominik-najberg/AdGuard-UI-Linux),
// whose logic and wording this file reimplements; that code is Copyright (C) its
// authors and is GPL-3.0-or-later. See LICENSE.

// Pure text and decision logic for the certificate group: no GTK, no GLib, so
// it can be read, and tested, on its own. It ports AdGuard UI's own wording
// and the order in which it decides which command to show.

export const TEXT = {
    INSTALL: 'Filtered connections are signed by a certificate this machine has to trust. The command below is AdGuard\'s own installer; it asks for your password itself, and it adds the certificate to Firefox and Chrome as well as to the system store. This extension never runs it for you.',
    REPLACE: 'A certificate of this name is already installed, but it is a different one — from an earlier AdGuard install, or from before this certificate was regenerated. AdGuard\'s installer stops when it finds a file of that name and leaves the old one in place, so the command below removes it first and then runs the installer. This extension never runs it for you.',
    GENERATE: 'AdGuard generates this certificate itself, and there is none here. The command below is AdGuard\'s own; it generates one and then offers to install it, asking for your password. This extension never runs it for you.',
    BROWSERS: 'Filtered connections are signed by a certificate every browser has to trust, and Firefox and Chrome keep their own list rather than reading the system\'s. The command below is AdGuard\'s own installer: it finds the certificate already installed for the system and adds it to the browsers without needing your administrator password. A browser store may still ask for its own password (Firefox\'s Primary Password, if set). A browser that is open may need restarting to notice. This extension never runs it for you.',
    REBUILD_AND_BROWSERS: 'The certificate is already in the system\'s certificate directory, but the trust store has not been rebuilt from it, and the browsers listed above do not have it either. The command below rebuilds the trust store, which asks for your password, and then runs AdGuard\'s own installer, which adds the certificate to the browsers. This extension never runs it for you.',
    BUTTON: 'Or press Add to Browsers, which runs the installer\'s own step for each browser here and changes only your own files. No administrator password is needed, but a browser store may require its own password. If Firefox requires one, use the manual instructions below.',
    FLATPAK: 'AdGuard\'s installer does not know about Flatpak browsers, so only Add to Browsers reaches those.',
    FLATPAK_ONLY: 'Filtered connections are signed by a certificate every browser has to trust, and Flatpak browsers keep their own list. AdGuard\'s own installer does not know about them, so there is no command for this; Add to Browsers adds it.',
    PROFILES: 'AdGuard\'s installer finds only the profile Firefox starts by default, so it is run once more for each other profile, named with its -f option.',
    REBUILD: 'The certificate is already in the system\'s certificate directory, but the trust store has not been rebuilt from it — so nothing is reading it yet. The command below is the step AdGuard\'s installer runs last. This extension never runs it for you.',
    NO_INSTALLER: 'Filtered connections are signed by a certificate this machine has to trust. AdGuard\'s own installer, install_cert.sh, is not beside the adguard-cli binary on this machine, so there is no command to show you — reinstalling AdGuard CLI restores it.',
    UNSHOWABLE: 'Filtered connections are signed by a certificate this machine has to trust, and the installer for it is here — but a path the command would carry contains characters that cannot be written into a shell command safely, such as a quotation mark, a backtick, a dollar sign or a line break. Rather than show you a command that might not do what it says, this extension shows none. The certificate\'s name comes from https_filtering.root_certificate_name, and a Firefox profile\'s from Firefox\'s profile manager.',
};

// A path that can be written inside double quotes in a shell command line.
export function quotable(path) {
    return typeof path === 'string' && path !== '' && !/["`$\\!\n\r]/.test(path);
}

export function installCommand(installer, certificate) {
    return quotable(installer) && quotable(certificate) ? `"${installer}" -c "${certificate}"` : null;
}

export function installCommandForProfile(installer, certificate, profileDir) {
    let install = installCommand(installer, certificate);
    return install !== null && quotable(profileDir) ? `${install} -f "${profileDir}"` : null;
}

export function storeName(store) {
    return store.profile ? `${store.browser} profile “${store.profile.name}”` : store.browser;
}

// The directory to name with -f, or null when the installer finds the store
// without being told (the default profile of a scanned location).
export function profileFlag(store) {
    return store.profile && !(store.profile.default && store.scanned) ? store.profile.dir : null;
}

// Whether AdGuard's own installer can reach this store at all.
export function installerReaches(store) {
    return store.scanned || store.profile !== null;
}

export function joinWithAnd(names) {
    if (names.length <= 1)
        return names.join('');
    return `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
}

const storeOrStores = count => count === 1 ? 'store' : 'stores';

export function explainTrust(trust, enabled, abbreviate) {
    let missing = trust.unmet ? trust.unmet.charAt(0).toLowerCase() + trust.unmet.slice(1) : 'it is not trusted';
    let why = enabled === null ? 'Whether HTTPS filtering is on could not be read, and' : 'HTTPS filtering is on, but';
    if (!trust.generated)
        return `${why} ${missing} — nothing is at ${abbreviate(trust.pemPath)}. Filtered pages will fail to load until there is.`;
    let where;
    if (trust.stale)
        where = trust.anchor ? ` ${abbreviate(trust.anchor)} holds another one.` : '';
    else if (trust.anchored)
        where = trust.anchor ? ` It is at ${abbreviate(trust.anchor)}.` : '';
    else if (trust.bundle)
        where = ` Checked ${abbreviate(trust.bundle)}.`;
    else if (trust.anchor)
        where = ` Checked ${abbreviate(trust.anchor)}.`;
    else
        where = ' This machine has none of the trust-store locations AdGuard\'s installer knows about.';
    return `${why} ${missing}.${where}`;
}

export function explainStores(stores, systemTrusted, abbreviate) {
    let named = state => stores.filter(store => store.state === state).map(storeName);
    let clauses = [systemTrusted
        ? 'This machine trusts AdGuard\'s certificate, but browsers keep certificate stores of their own.'
        : 'Browsers keep certificate stores of their own too.'];

    let missing = named('missing');
    if (missing.length > 0) {
        let first = stores.find(store => store.state === 'missing');
        clauses.push(`AdGuard's certificate is missing from the ${storeOrStores(missing.length)} of ${joinWithAnd(missing)}, so filtered pages will fail to load there. Checked ${abbreviate(first.database)}.`);
    }
    let untrusted = named('untrusted');
    if (untrusted.length > 0)
        clauses.push(`The ${storeOrStores(untrusted.length)} of ${joinWithAnd(untrusted)} ${untrusted.length === 1 ? 'holds' : 'hold'} it, but not trusted to identify websites — its trust was removed in the browser's settings, or it was added without any.`);
    for (let store of stores) {
        if (store.state === 'unreadable')
            clauses.push(`The store of ${storeName(store)} could not be read — ${store.why || 'the store could not be opened'}.`);
    }
    return clauses.join(' ');
}

// The one command to show, and the sentence that goes with it; null when
// there is nothing safe to show. `unmet` holds the stores that lack the
// certificate or do not trust it.
export function remedyFor({installer, cli, trust, unmet, refreshCommand}) {
    if (trust.bundled && unmet.length === 0)
        return null;
    if (!trust.generated) {
        if (!cli || !quotable(cli))
            return null;
        return {command: `"${cli}" cert`, description: TEXT.GENERATE};
    }

    let rebuild = trust.anchored && !trust.bundled;
    if (rebuild && unmet.length === 0)
        return {command: refreshCommand, description: TEXT.REBUILD};

    if (!installer)
        return null;
    let install = installCommand(installer, trust.pemPath);
    if (install === null)
        return null;

    let steps = [];
    let description;
    if (trust.stale && trust.anchor) {
        if (!quotable(trust.anchor))
            return null;
        steps.push(`sudo rm "${trust.anchor}"`, install);
        description = TEXT.REPLACE;
    } else if (rebuild) {
        steps.push(refreshCommand, install);
        description = TEXT.REBUILD_AND_BROWSERS;
    } else if (!trust.bundled) {
        steps.push(install);
        description = TEXT.INSTALL;
    } else {
        if (unmet.some(store => profileFlag(store) === null && installerReaches(store)))
            steps.push(install);
        if (unmet.every(store => !installerReaches(store)))
            return {command: '', description: TEXT.FLATPAK_ONLY};
        description = TEXT.BROWSERS;
    }

    let named = unmet.map(profileFlag).filter(dir => dir !== null);
    if (named.length > 0) {
        for (let dir of named) {
            let command = installCommandForProfile(installer, trust.pemPath, dir);
            if (command === null)
                return null;
            steps.push(command);
        }
        description += ` ${TEXT.PROFILES}`;
    }
    if (unmet.some(store => !installerReaches(store)))
        description += ` ${TEXT.FLATPAK}`;
    return {command: steps.join(' && '), description};
}

// Why no command could be shown: a path that cannot be quoted, or no installer.
export function whyNoCommand({installer, trust, unmet}) {
    let unshowable = !quotable(trust.pemPath) ||
        (installer && !quotable(installer)) ||
        unmet.map(profileFlag).filter(dir => dir !== null).some(dir => !quotable(dir));
    return unshowable ? TEXT.UNSHOWABLE : TEXT.NO_INSTALLER;
}

export const FIREFOX_HELP = (certificateName, pemPath) =>
    `If the terminal asks for a password or PIN for “NSS Certificate DB”, it means the browser profile's password, usually Firefox's Primary Password if set. This is not your administrator (sudo) password. Add to Browsers cannot answer that prompt. You can set trust in Firefox instead:\n\n1. Open the Firefox profile named in the Browsers row above.\n\n2. Open Settings → Privacy & Security → Certificates → Manage Certificates (or View Certificates) → Authorities. Some versions put Certificates under Advanced settings.\n\n3. Select “${certificateName}” and choose Edit Trust. If it is missing or belongs to an earlier AdGuard certificate, choose Import and select the current certificate file:\n${pemPath}\n\n4. Select “Trust this CA to identify websites” and click OK. Trust for identifying mail users is not needed for HTTPS filtering. Firefox may ask for its Primary Password.\n\n5. Reload a page. If needed, restart Firefox. Repeat for each affected profile. This page checks the trust again automatically.`;
