// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nilocnt (GNOME Shell extension)
// Ported from AdGuard UI for Linux (https://github.com/dominik-najberg/AdGuard-UI-Linux),
// whose logic and wording this file reimplements; that code is Copyright (C) its
// authors and is GPL-3.0-or-later. See LICENSE.

import Adw from 'gi://Adw';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Gdk from 'gi://Gdk';
import Gtk from 'gi://Gtk';

import {ExtensionPreferences} from 'resource:///org/gnome/Shell/Extensions/js/extensions/prefs.js';

import {CertificateView} from './certificate.js';
import {createCliRunner, daemonAlive, listDaemons, readAppLogTail, readConfigText, signalTerm, timers as cliTimers} from './cli.js';
import {parseScalars} from './config.js';
import {lastFailedLicenceCheck, offlineAdvice} from './licence.js';
import {NSS_SCRIPT} from './nss.js';
import {clearAll, clearedNote, couldntClear, positivelyStopped, strandedSummary} from './orphan.js';
import {autoStartEnabled, setAutoStart, setUserscriptAutoUpdate, userscriptAutoUpdate} from './state.js';
import {certificateName, cliBinary, handoffPath, systemProgram, systemTrust} from './trust.js';
import {unsafeUserscripts} from './update_guard.js';

// A daemon a start has only just forked looks exactly like a leftover. One
// still there, with `status` still saying stopped, this long later is not
// starting up.
const STRAND_GRACE = 10000;

const PROTECTION = [
    {key: 'ad_blocking_enabled', title: 'Ad blocking', subtitle: 'Apply ad-blocking filters to requests'},
    {key: 'https_filtering.enabled', title: 'HTTPS filtering', subtitle: 'Decrypt HTTPS so filters can see inside it. Requires the AdGuard certificate to be installed'},
    {key: 'stealthmode.enabled', title: 'Stealth mode', subtitle: 'Tracking protection: cookies, referrers, User-Agent and more'},
    {key: 'dns_filtering.enabled', title: 'DNS filtering', subtitle: 'Filter DNS queries through the local DNS proxy'},
    {key: 'safebrowsing.enabled', title: 'Safe Browsing', subtitle: 'Warn about malicious and phishing websites'},
    {key: 'crlite.enabled', title: 'Certificate revocation checks', subtitle: 'Check certificates against CRLite revocation lists'},
];

const PRIVACY_SETTING = {
    key: 'safebrowsing.send_anonymous_statistics',
    title: 'Send anonymous statistics to AdGuard',
    subtitle: 'Off. What it would send is not documented in proxy.yaml or the CLI',
};

const RECOMMENDED_USERSCRIPTS = [
    {
        id: 'popupblocker',
        title: 'AdGuard Popup Blocker',
        subtitle: 'Blocks pop-up ads on web pages',
        url: 'https://userscripts.adtidy.org/release/popup-blocker/2.5/popupblocker.user.js',
        enabled: true,
    },
    {
        id: 'assistant',
        title: 'AdGuard Assistant',
        subtitle: 'Provides easy and convenient way to manage filtering right from the browser',
        url: 'https://userscripts.adtidy.org/release/assistant/4.3/assistant.user.js',
        enabled: false,
    },
    {
        id: 'wot',
        title: 'Web of Trust',
        subtitle: 'Check out any website for reputation and safety information based on users\' experience',
        url: 'https://userscripts.adtidy.org/release/adguard-wot/1.0/wot.user.js',
        enabled: false,
    },
];

const STEALTH_GROUPS = [
    {
        title: 'Cookies',
        description: 'Stealth mode must be on for any of this to apply. Times are in minutes; 0 blocks the cookie outright rather than expiring it.',
        settings: [
            {key: 'stealthmode.block_third_party_cookies', title: 'Block third-party cookies', description: 'Deletes third-party cookies after a set time', type: 'switch'},
            {key: 'stealthmode.block_third_party_cookies_min', title: 'Third-party cookie lifetime', description: 'Minutes before deletion; 0 blocks them completely', type: 'number', min: 0, max: 525600},
            {key: 'stealthmode.block_first_party_cookies', title: 'Block first-party cookies', description: 'Deletes all cookies after a set time', type: 'switch'},
            {key: 'stealthmode.block_first_party_cookies_min', title: 'First-party cookie lifetime', description: 'Minutes before deletion; 0 blocks them completely', type: 'number', min: 0, max: 525600},
        ],
    },
    {
        title: 'Tracking',
        settings: [
            {key: 'stealthmode.disable_third_party_cache', title: 'Disable third-party cache', description: 'Prevents tracking by blocking ETag caching for third-party content', type: 'switch'},
            {key: 'stealthmode.remove_x_client_data_header', title: 'Remove X-Client-Data header', description: 'Strips the Chrome header that identifies your browser build to Google services', type: 'switch'},
            {key: 'stealthmode.block_third_party_authorization', title: 'Block third-party Authorization', description: 'Blocks the Authorization header in third-party requests to prevent tracking', type: 'switch'},
            {key: 'stealthmode.send_do_not_track_signals', title: 'Send Do Not Track signals', description: 'Send "Do not track" signals', type: 'switch'},
        ],
    },
    {
        title: 'Identity',
        description: 'An empty custom value means the header is reduced rather than replaced — for the referrer, changed to the origin.',
        settings: [
            {key: 'stealthmode.hide_ip', title: 'Hide IP address', description: 'Adds an X-Forwarded-For header. Deprecated: sites usually no longer honour it', type: 'switch'},
            {key: 'stealthmode.custom_ip', title: 'Custom IP', description: 'The address sent in X-Forwarded-For', type: 'text'},
            {key: 'stealthmode.hide_user_agent', title: 'Hide User-Agent', description: 'Replaces or reduces the User-Agent header', type: 'switch'},
            {key: 'stealthmode.custom_user_agent', title: 'Custom User-Agent', description: 'Empty means the User-Agent is reduced: extra information is removed', type: 'text'},
            {key: 'stealthmode.hide_search_queries', title: 'Hide search queries', description: 'Hides the referrer URL when navigating from a search engine', type: 'switch'},
            {key: 'stealthmode.remove_referrer_from_third_party_requests', title: 'Remove third-party referrer', description: 'Hides the referrer URL in third-party requests', type: 'switch'},
            {key: 'stealthmode.custom_referrer', title: 'Custom referrer', description: 'Used by both referrer settings. Empty means the referrer becomes the origin', type: 'text'},
        ],
    },
    {
        title: 'Browser APIs',
        settings: [
            {key: 'stealthmode.block_web_rtc', title: 'Block WebRTC', description: 'Prevents IP leaks via WebRTC; may disrupt certain browser applications', type: 'switch'},
            {key: 'stealthmode.block_browser_push_api', title: 'Block push notifications', description: 'Blocks browser push notifications from websites even when the browser is inactive', type: 'switch'},
            {key: 'stealthmode.block_browser_location_api', title: 'Block location access', description: 'Prevents the browser from sharing GPS data, protecting location privacy', type: 'switch'},
            {key: 'stealthmode.block_browser_flash', title: 'Block Flash', description: 'Blocks the Flash Player plugin to reduce security vulnerabilities and load times', type: 'switch'},
            {key: 'stealthmode.block_browser_java', title: 'Block Java', description: 'Disables Java plugins to prevent security risks; JavaScript remains enabled', type: 'switch'},
        ],
    },
    {
        title: 'Anti-DPI',
        description: 'Alters outgoing packet data to bypass DPI-based content filters and restrictions. A fragment size of 0 disables that split.',
        settings: [
            {key: 'stealthmode.anti_dpi.enabled', title: 'Protect from DPI', description: 'Enables the packet alterations below', type: 'switch'},
            {key: 'stealthmode.anti_dpi.client_hello_split_fragment_size', title: 'ClientHello fragment size', description: 'Size of the first fragment when splitting ClientHello; 0 to disable', type: 'number', min: 0, max: 1500},
            {key: 'stealthmode.anti_dpi.http_split_fragment_size', title: 'HTTP fragment size', description: 'Size of the first fragment when splitting a plain HTTP request; 0 to disable', type: 'number', min: 0, max: 1500},
            {key: 'stealthmode.anti_dpi.split_delay_ms', title: 'Split delay', description: 'Milliseconds between the two fragments of a split request', type: 'number', min: 0, max: 60000},
            {key: 'stealthmode.anti_dpi.http_space_juggling', title: 'HTTP space juggling', description: 'Swaps some spaces in plain HTTP requests to trick DPI', type: 'switch'},
            {key: 'stealthmode.anti_dpi.increase_first_packet_size', title: 'Increase first packet size', description: 'Pads ClientHello or the first plain HTTP request across several packets', type: 'switch'},
        ],
    },
];

const ADVANCED_GROUPS = [
    {
        title: 'Proxy mode',
        description: 'Manual mode listens on the ports below and leaves it to you to point applications at them. Automatic mode redirects traffic system-wide, which needs AdGuard\'s root helper set up first.',
        settings: [{key: 'proxy_mode', title: 'Proxy mode', description: 'How traffic reaches the proxy', type: 'choice', options: ['manual', 'auto']}],
    },
    {
        title: 'HTTPS filtering',
        description: 'HTTPS filtering must be on for any of this to apply — the switch is on the Protection page. These change how AdGuard treats certificates and protocols once it is.',
        settings: [
            {key: 'https_filtering.filter_ev_certificates', title: 'Filter EV certificate sites', description: 'By default AdGuard does not filter sites with EV certificates; this enables it', type: 'switch'},
            {key: 'https_filtering.enable_tls13', title: 'TLS 1.3 support', description: 'Enable TLS1.3 support', type: 'switch'},
            {key: 'https_filtering.ocsp_check_enabled', title: 'OCSP checks', description: 'Enable OCSP checks for domains', type: 'switch'},
            {key: 'https_filtering.enforce_certificate_transparency', title: 'Certificate Transparency', description: 'Enforce Certificate Transparency Timestamps checks, like Chrome does', type: 'switch'},
            {key: 'https_filtering.http3_filtering_enabled', title: 'Filter HTTP/3', description: 'Filter HTTP/3 (experimental)', type: 'switch'},
        ],
    },
    {
        title: 'Secure DNS filtering',
        description: 'Both need DNS filtering switched on to have any effect, and the CLI will not stop you setting them without it.',
        settings: [
            {key: 'https_filtering.filter_secure_dns_mode', title: 'Secure DNS filtering mode', description: 'Filters DoH/DoT requests through the local DNS proxy. \'transparent\' filters inline; \'redirect\' forces the configured upstream', type: 'choice', options: ['off', 'transparent', 'redirect']},
            {key: 'https_filtering.encrypted_client_hello', title: 'Encrypted Client Hello', description: 'Enables ECH for better privacy', type: 'switch'},
        ],
    },
    {
        title: 'Filtered ports',
        description: 'Ports AdGuard redirects into itself in automatic proxy mode. Traffic to any other port reaches the network without being filtered.',
        settings: [{key: 'filtered_ports', title: 'Filtered ports', description: 'Single ports and low:high ranges, separated by commas — 80,443,8080 or 80:5221,5300:49151', type: 'text'}],
    },
    {
        title: 'Manual proxy ports',
        description: 'Ports AdGuard listens on in manual proxy mode. Set a port to -1 to switch that protocol off.',
        settings: [
            {key: 'listen_ports.http_proxy', title: 'HTTP proxy port', description: 'Use -1 to disable HTTP manual proxy', type: 'number', min: -1, max: 65535},
            {key: 'listen_ports.socks5_proxy', title: 'SOCKS5 proxy port', description: 'Use -1 to disable SOCKS5 manual proxy', type: 'number', min: -1, max: 65535},
        ],
    },
    {
        title: 'Listen address',
        description: 'Which addresses the proxy accepts connections on. Anything other than a loopback address exposes it to your network, which requires a username and password.',
        settings: [
            {key: 'listen_address', title: 'Listen address', description: 'An IP address without a port. 127.0.0.1 keeps the proxy on this machine only', type: 'text'},
            {key: 'listen_auth.enabled', title: 'Require authentication', description: 'Ask connecting clients for the username and password below', type: 'switch'},
            {key: 'listen_auth.username', title: 'Username', description: 'Username connecting clients must present', type: 'text'},
            {key: 'listen_auth.password', title: 'Password', description: 'Password connecting clients must present', type: 'secret'},
        ],
    },
    {
        title: 'Outgoing connections',
        description: 'Which network interface AdGuard\'s own outgoing connections leave from. Leave it empty to let the system choose, which is how it ships.',
        settings: [{key: 'outbound_interface', title: 'Bind to interface', description: 'A name as `ip link` reports it, such as eth0 or wlan0. AdGuard does not check that it exists', type: 'nullable'}],
    },
    {
        title: 'Outbound proxy',
        description: 'Send AdGuard\'s own outgoing connections through another proxy.',
        settings: [
            {key: 'outbound_proxy.enabled', title: 'Use an outbound proxy', description: 'Route filtered traffic onwards through the proxy below', type: 'switch'},
            {key: 'outbound_proxy.mode', title: 'Protocol', description: 'Supported modes are HTTP, HTTPS, SOCKS4, SOCKS5', type: 'choice', options: ['HTTP', 'HTTPS', 'SOCKS4', 'SOCKS5']},
            {key: 'outbound_proxy.host', title: 'Host', description: 'Hostname or IP address of the outbound proxy', type: 'text'},
            {key: 'outbound_proxy.port', title: 'Port', description: 'Port of the outbound proxy', type: 'number', min: 1, max: 65535},
            {key: 'outbound_proxy.username', title: 'Username', description: 'Leave empty if the outbound proxy needs no credentials', type: 'text'},
            {key: 'outbound_proxy.password', title: 'Password', description: 'Password for the outbound proxy', type: 'secret'},
            {key: 'outbound_proxy.trust_any_certificate', title: 'Trust any certificate', description: 'Do not check certificate of HTTPS proxy', type: 'switch'},
            {key: 'outbound_proxy.udp_through_socks5_enabled', title: 'UDP through SOCKS5', description: 'Use SOCKS5 proxy for UDP. If your SOCKS5 proxy does not support UDP, connection may break', type: 'switch'},
        ],
    },
    {
        title: 'Diagnostics',
        settings: [
            {key: 'worker_threads', title: 'Worker threads', description: 'Number of worker threads', type: 'number', min: 1, max: 64},
            {key: 'log_level', title: 'Log level', description: 'Allowed log levels are: info, debug, trace', type: 'choice', options: ['info', 'debug', 'trace']},
            {key: 'adguard_headers_enabled', title: 'Tag filtered responses', description: 'Adds X-Adguard-Filtered and X-Adguard-Rule to responses on their way to your browser, naming the rule that matched. The sites you visit never see them', type: 'switch'},
        ],
    },
    {
        title: 'Traffic capture',
        description: 'Records the pages you load, in full, to a file — the addresses and what came back, not a summary. Six minutes of ordinary browsing wrote 114 MB, every account on this machine can read the file, and each time the proxy starts it writes another one and keeps the old ones. Turn it on to collect something for a bug report, then turn it off.',
        settings: [
            {key: 'har_writer.enabled', title: 'Capture traffic to a file', description: 'Off is how it ships', type: 'switch'},
            {key: 'har_writer.location', title: 'Capture folder', description: 'The folder the files go in, named adguard.har. A single dot means AdGuard\'s own data folder — not the folder you started it from', type: 'folder'},
        ],
    },
];

const STYLE = `
.adguard-hero { padding: 24px; }
.adguard-hero-on { background-color: alpha(@success_color, 0.08); }
.adguard-hero-off { background-color: alpha(@warning_color, 0.08); }
.adguard-hero-unknown { background-color: alpha(@error_color, 0.08); }
.adguard-state-badge { padding: 1px 9px; border-radius: 9999px; font-size: 0.78em; font-weight: bold; letter-spacing: 0.06em; }
.adguard-state-on { background-color: alpha(@success_color, 0.15); color: @success_color; }
.adguard-state-off { background-color: alpha(@warning_color, 0.15); color: @warning_color; }
.adguard-state-unknown { background-color: alpha(@error_color, 0.15); color: @error_color; }
.adguard-stat-tile { padding: 14px 20px; }
.adguard-stat-value { font-size: 1.4em; font-weight: bold; }
.adguard-chart-card { padding: 14px 16px; }
.adguard-swatch { min-width: 12px; min-height: 12px; }
.adguard-swatch-all { background-color: alpha(currentColor, 0.25); }
.adguard-swatch-blocked { background-color: @accent_color; }
.adguard-stat-button { padding: 0; min-height: 0; min-width: 0; border-radius: 12px; }
.adguard-stat-row { padding: 4px 0; }
.adguard-failure-reason { padding: 8px 12px; border-radius: 8px; background-color: alpha(@error_color, 0.10); font-family: monospace; font-size: 0.9em; }
.adguard-trust-banner { padding: 14px 20px; background-color: alpha(@warning_color, 0.10); }
.adguard-reveal-target { border-radius: 12px; transition: background-color 800ms ease-out; }
.adguard-reveal-target.adguard-revealed { background-color: alpha(@accent_color, 0.13); transition: none; }
.adguard-needs-action { padding: 14px 16px; border-radius: 12px; background-color: alpha(@warning_color, 0.10); border: 1px solid alpha(@warning_color, 0.45); }
.adguard-needs-action.adguard-attention { animation: adguard-attention-pulse 700ms ease-out 2; }
@keyframes adguard-attention-pulse { from { box-shadow: 0 0 0 0 alpha(@warning_color, 0.55); } to { box-shadow: 0 0 0 12px alpha(@warning_color, 0); } }
.adguard-site-results { padding: 18px; border-radius: 12px; background-color: alpha(@accent_color, 0.06); border: 1px solid alpha(@accent_color, 0.25); }
`;

const FILTER_CONSENT = 'You are about to enable one or more annoyance filters. They block elements that are either unrelated to website content or related but annoying to your user experience. Website owners may consider these elements mandatory: if you block them, you may be violating their terms; some functionality of websites may not be available or may not work properly. You understand and agree that you are solely responsible to comply with the terms of use of websites you visit and that AdGuard is not responsible for your compliance with the terms of use of websites you visit using our products.';

const CATALOGUE_SCRIPT = `
import json, os, sqlite3, sys

db_path, rules_path = sys.argv[1:3]
try:
    locale = os.environ.get('LANG', 'en_US').split('.')[0].replace('-', '_')
    bare = locale.split('_')[0]
    connection = sqlite3.connect('file:' + db_path + '?mode=ro', uri=True)
    groups = {}
    group_query = ('''SELECT g.group_id,
        COALESCE(NULLIF(lp.name, ''), NULLIF(lb.name, ''), g.name)
        FROM filter_group g
        LEFT JOIN filter_group_localisation lp ON lp.group_id = g.group_id AND lp.lang = ?
        LEFT JOIN filter_group_localisation lb ON lb.group_id = g.group_id AND lb.lang = ?''')
    for row in connection.execute(group_query, (locale, bare)):
        groups[int(row[0])] = row[1] or ''
    query = ('''SELECT f.filter_id, f.group_id,
        COALESCE(NULLIF(lp.name, ''), NULLIF(lb.name, ''), f.title),
        f.title,
        COALESCE(NULLIF(lp.description, ''), NULLIF(lb.description, ''), f.description, ''),
        f.homepage, COALESCE(f.download_url, ''), f.is_enabled,
        f.is_installed, f.is_trusted, f.display_number, COALESCE(f.last_download_time, 0)
        FROM filter f
        LEFT JOIN filter_localisation lp ON lp.filter_id = f.filter_id AND lp.lang = ?
        LEFT JOIN filter_localisation lb ON lb.filter_id = f.filter_id AND lb.lang = ?
        ORDER BY f.group_id, f.display_number, f.filter_id''')
    filters = []
    user_rules = None
    for row in connection.execute(query, (locale, bare)):
        item = {
            'id': int(row[0]),
            'groupId': int(row[1]),
            'name': row[2] or '',
            'title': row[3] or '',
            'description': row[4] or '',
            'homepage': row[5] or '',
            'url': row[6] or '',
            'enabled': bool(row[7]),
            'installed': bool(row[8]),
            'trusted': bool(row[9]),
            'lastDownload': int(row[11] or 0),
            'group': groups.get(int(row[1]), ''),
            'custom': int(row[1]) == -2147483648,
        }
        if item['id'] == -2147483648:
            user_rules = item
        else:
            filters.append(item)

    def is_rule(line):
        if not line or line.startswith('!'):
            return False
        if line.startswith('#'):
            return len(line) > 1 and line[1] in '#?$%@'
        return True

    count = None
    if os.path.exists(rules_path):
        with open(rules_path, encoding='utf-8', errors='replace') as rules:
            count = sum(1 for line in rules if is_rule(line.strip()))
    print(json.dumps({'filters': filters, 'userRules': user_rules, 'rulesCount': count, 'rulesPath': rules_path}))
except Exception as error:
    print(json.dumps({'error': str(error)}))
    sys.exit(1)
`;

const TRAFFIC_SCRIPT = String.raw`
import json, os, re, sys, glob, hashlib, time
from datetime import datetime, timedelta
from urllib.parse import urlparse

RETENTIONS = (7, 30, 90, 365)
LINE = re.compile(r'^(\d\d)\.(\d\d)\.(\d{4}) (\d\d):\d\d:\d\d\S* "((?:[^"\\]|\\.)*)" (.*)$')
ACTIONS = {'NONE': 0, 'BLOCKED': 1, 'MODIFIED_CONTENT': 2, 'MODIFIED_META': 2, 'WHITELISTED': 3, '-': 4, 'blocked': 1, 'allowed': 0}

def host(target):
    if target == '-':
        return None
    t = target if '://' in target else '//' + target
    try:
        h = urlparse(t).hostname
    except ValueError:
        return None
    return h.rstrip('.') if h else None

def client_name(raw):
    name = raw.replace('\\ ', ' ')
    return name[:-10] if name.endswith(' (deleted)') else name

def parse_line(line):
    m = LINE.match(line)
    if not m:
        return None
    rest = m.group(6).split(None, 13)
    if len(rest) < 13 or rest[12] != '--' or rest[6] not in ACTIONS or not rest[10].endswith('b') or not rest[11].endswith('ms'):
        return None
    try:
        size = int(rest[10][:-1])
    except ValueError:
        return None
    filter_id = None
    rule = rest[13].strip() if len(rest) > 13 else ''
    if rest[8].startswith('ID='):
        try:
            filter_id = int(rest[8][3:])
        except ValueError:
            return None
    elif rest[8] != '-':
        return None
    if filter_id is None and rule:
        return None
    return {
        'day': f'{m.group(3)}-{m.group(2)}-{m.group(1)}', 'hour': m.group(4),
        'stamp': f'{m.group(1)}.{m.group(2)}.{m.group(3)} {line[11:19]}',
        'client': client_name(m.group(5)), 'protocol': rest[0], 'target': rest[2], 'status': rest[4],
        'action': ACTIONS[rest[6]], 'filter': filter_id, 'rule': rule, 'bytes': size,
    }

def empty():
    return {'offset': 0, 'hours': {}, 'hosts': {}, 'bhosts': {}, 'rules': {}, 'clients': {}, 'unread': 0}

def bump(d, *keys, by=1):
    for k in keys[:-1]:
        d = d.setdefault(k, {})
    d[keys[-1]] = d.get(keys[-1], 0) + by

def cut(data):
    end = data.rfind(b'\n')
    return data[:end + 1] if end >= 0 else b''

def ingest(entry, path):
    size = os.path.getsize(path)
    if size < entry['offset']:
        entry.update(empty())
    with open(path, 'rb') as f:
        f.seek(entry['offset'])
        data = cut(f.read())
    entry['offset'] += len(data)
    for line in data.decode('utf-8', errors='replace').split('\n'):
        if not line:
            continue
        r = parse_line(line)
        if not r:
            entry['unread'] += 1
            continue
        slot = entry['hours'].setdefault(f"{r['day']} {r['hour']}", [0] * 6)
        slot[0] += 1
        slot[5] += r['bytes']
        if r['action']:
            slot[r['action']] += 1
        h = host(r['target'])
        if h:
            bump(entry['hosts'], r['day'], h)
            if r['action'] == 1:
                bump(entry['bhosts'], r['day'], h)
        if r['rule'] and r['filter'] is not None:
            bump(entry['rules'], r['day'], f"{r['filter']}\t{r['rule']}\t{r['action']}")
        c = entry['clients'].setdefault(r['day'], {}).setdefault(r['client'], [0, 0])
        c[0] += 1
        if r['action'] == 1:
            c[1] += 1

def identity(path):
    with open(path, 'rb') as f:
        head = f.read(4096).split(b'\n')[0]
    return f'{os.stat(path).st_ino}:{hashlib.sha1(head).hexdigest()[:16]}'

def prune(entry, cutoff):
    for name in ('hosts', 'bhosts', 'rules', 'clients'):
        for day in [d for d in entry[name] if d < cutoff]:
            del entry[name][day]
    for key in [k for k in entry['hours'] if k[:10] < cutoff]:
        del entry['hours'][key]

def load(path):
    try:
        state = json.load(open(path))
    except Exception:
        state = {}
    state.setdefault('retention', 90)
    state.setdefault('files', {})
    return state

def save(path, state):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + '.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(state, f)
    os.replace(tmp, path)

def logs_in(logs):
    return sorted(glob.glob(os.path.join(logs, 'access.log*')))

def sync(logs, state, clear=False):
    cutoff = (datetime.now() - timedelta(days=state['retention'])).strftime('%Y-%m-%d')
    live = set()
    for path in logs_in(logs):
        try:
            key = identity(path)
        except OSError:
            continue
        live.add(key)
        entry = state['files'].setdefault(key, empty())
        if clear:
            entry.update(empty())
            with open(path, 'rb') as f:
                entry['offset'] = len(cut(f.read()))
        else:
            ingest(entry, path)
    for key in list(state['files']):
        prune(state['files'][key], cutoff)
        if key not in live and not state['files'][key]['hours']:
            del state['files'][key]

def merge(state):
    out = {'hours': {}, 'hosts': {}, 'bhosts': {}, 'rules': {}, 'clients': {}, 'unread': 0, 'retention': state['retention']}
    for e in state['files'].values():
        out['unread'] += e['unread']
        for k, v in e['hours'].items():
            slot = out['hours'].setdefault(k, [0] * 6)
            for i in range(6):
                slot[i] += v[i]
        for name in ('hosts', 'bhosts', 'rules'):
            for day, items in e[name].items():
                for k, n in items.items():
                    bump(out[name], day, k, by=n)
        for day, items in e['clients'].items():
            for k, v in items.items():
                c = out['clients'].setdefault(day, {}).setdefault(k, [0, 0])
                c[0] += v[0]
                c[1] += v[1]
    return out

def quic(logs):
    out = {'lines': 0, 'quic': 0, 'uninspected': 0, 'blocked': 0}
    for path in logs_in(logs):
        try:
            lines = open(path, encoding='utf-8', errors='replace').read().split('\n')
        except OSError:
            continue
        for line in lines:
            if not line.strip():
                continue
            out['lines'] += 1
            if ' IQUIC ' not in line:
                continue
            r = parse_line(line)
            if not r or r['protocol'] != 'IQUIC':
                continue
            out['quic'] += 1
            if r['action'] == 4:
                out['uninspected'] += 1
            elif r['action'] == 1:
                out['blocked'] += 1
    return out

def search(logs, text, outcome, limit):
    words = text.lower().split()
    hits, oldest = [], None
    files = sorted(logs_in(logs), key=lambda p: (p != os.path.join(logs, 'access.log'), p))
    for path in files:
        try:
            lines = open(path, encoding='utf-8', errors='replace').read().split('\n')
        except OSError:
            continue
        for line in reversed(lines):
            if not line:
                continue
            r = parse_line(line)
            if not r:
                continue
            oldest = r['stamp']
            if outcome >= 0 and r['action'] != outcome:
                continue
            if words and not all(w in line.lower() for w in words):
                continue
            hits.append({'stamp': r['stamp'], 'client': r['client'], 'protocol': r['protocol'], 'status': r['status'],
                         'target': r['target'], 'action': r['action'], 'filter': r['filter'], 'rule': r['rule']})
            if len(hits) >= limit:
                return {'hits': hits, 'full': True, 'oldest': oldest}
    return {'hits': hits, 'full': False, 'oldest': oldest}

def site(logs, name):
    name = name.lower().rstrip('.')
    suffix = '.' + name
    out = {'total': 0, 'counts': [0] * 5, 'tls': 0, 'decrypted': 0, 'quic': 0, 'quicBlocked': 0, 'quicUninspected': 0, 'since': None}
    rules = {}
    files = sorted(logs_in(logs), key=lambda p: (p == os.path.join(logs, 'access.log'), p), reverse=False)
    first = True
    for path in files:
        try:
            lines = open(path, encoding='utf-8', errors='replace').read().split('\n')
        except OSError:
            continue
        for line in lines:
            low = line.lower()
            if first or name in low:
                r0 = parse_line(line) if line else None
                if r0 and first:
                    out['since'] = r0['stamp']
                    first = False
            if name not in low:
                continue
            r = parse_line(line)
            if not r:
                continue
            h = host(r['target'])
            h = h.lower() if h else None
            if not h or (h != name and not h.endswith(suffix)):
                continue
            out['total'] += 1
            out['counts'][r['action']] += 1
            if r['protocol'] == 'IQUIC':
                out['quic'] += 1
                if r['action'] == 4:
                    out['quicUninspected'] += 1
                elif r['action'] == 1:
                    out['quicBlocked'] += 1
            elif r['protocol'] == 'TLS':
                out['tls'] += 1
            elif r['target'].startswith('https://'):
                out['decrypted'] += 1
            if r['rule'] and r['filter'] is not None:
                key = (r['filter'], r['rule'], r['action'])
                rules[key] = rules.get(key, 0) + 1
    top = sorted(rules.items(), key=lambda kv: (-kv[1], kv[0][1]))[:5]
    out['rules'] = [{'filter': k[0], 'rule': k[1], 'action': k[2], 'count': n} for k, n in top]
    return out

try:
    mode, logs, state_path = sys.argv[1:4]
    if mode == 'site':
        print(json.dumps(site(logs, sys.argv[4])))
        sys.exit(0)
    if mode == 'search':
        print(json.dumps(search(logs, sys.argv[4], int(sys.argv[5]), int(sys.argv[6]))))
        sys.exit(0)
    if mode == 'quic':
        print(json.dumps(quic(logs)))
        sys.exit(0)
    state = load(state_path)
    if mode == 'retention' and int(sys.argv[4]) in RETENTIONS:
        state['retention'] = int(sys.argv[4])
    sync(logs, state, clear=(mode == 'clear'))
    save(state_path, state)
    print(json.dumps(merge(state)))
except Exception as error:
    print(error, file=sys.stderr)
    sys.exit(1)
`;

function stripAnsi(value) {
    return String(value ?? '').replace(/[\u001B\u009B][[\]()#;?]*(?:(?:(?:[a-zA-Z\d]*(?:;[-a-zA-Z\d/#&.:=?%@~_]+)*)?\u0007)|(?:(?:\d{1,4}(?:;\d{0,4})*)?[\dA-PR-TZcf-nq-uy=><~]))/g, '');
}

// AdGuard CLI runs one command at a time, with the CLI's own deadlines, and a
// command that overruns is reported, never killed; see cli_core.js.
const cliRunner = createCliRunner();

// The failure text callers show is the CLI's own sentence, not the argument
// parser's usage dump that can come with it.
function adaptResult(result) {
    return result.ok ? result : {...result, stderr: result.message || result.stderr};
}

function parseUpdateReport(output) {
    let rows = [];
    let current = null;
    for (let line of String(output ?? '').split('\n').map(line => line.trim()).filter(Boolean)) {
        let header = /^Checking (.+) updates\.\.\.$/i.exec(line);
        if (header) {
            current = header[1];
            continue;
        }
        if (!current)
            continue;
        rows.push({title: current, verdict: line});
        current = null;
    }
    return rows;
}

function runCli(args, callback) {
    cliRunner.run(args, result => callback(adaptResult(result)));
}

function runCliWithInput(args, stdin, callback) {
    cliRunner.run(args, result => callback(adaptResult(result)), {stdin});
}

// Helper scripts (python3) run one at a time, but no longer queue behind, or
// in front of, the CLI: a slow script must not hold up `status`.
const externalQueue = [];
let externalBusy = false;

function drainExternalQueue() {
    if (externalBusy || externalQueue.length === 0)
        return;
    externalBusy = true;
    let task = externalQueue.shift();
    let finish = result => {
        try {
            task.callback(result);
        } catch (error) {
            console.error(`[AdGuard CLI] Callback failed: ${error}`);
        } finally {
            externalBusy = false;
            drainExternalQueue();
        }
    };
    try {
        let process = new Gio.Subprocess({
            argv: task.argv,
            flags: Gio.SubprocessFlags.STDIN_PIPE | Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE,
        });
        process.init(null);
        process.communicate_utf8_async(null, null, (source, result) => {
            try {
                let [, stdout, stderr] = source.communicate_utf8_finish(result);
                finish({ok: source.get_successful(), stdout: stripAnsi(stdout), stderr: stripAnsi(stderr)});
            } catch (error) {
                finish({ok: false, stdout: '', stderr: String(error)});
            }
        });
    } catch (error) {
        finish({ok: false, stdout: '', stderr: String(error)});
    }
}

function runExternal(argv, callback) {
    externalQueue.push({argv, callback});
    drainExternalQueue();
}

function adguardDataDir() {
    let xdg = GLib.getenv('XDG_DATA_HOME');
    let base = xdg && xdg.startsWith('/') ? xdg : GLib.build_filenamev([GLib.get_home_dir(), '.local', 'share']);
    return GLib.build_filenamev([base, 'adguard-cli']);
}

function activityState() {
    return GLib.build_filenamev([GLib.get_user_state_dir(), 'adguard-settings', 'activity.json']);
}

function runActivity(args, callback) {
    let logs = GLib.build_filenamev([adguardDataDir(), 'logs']);
    let [mode, ...extra] = args;
    runExternal([systemProgram('python3') ?? 'python3', '-c', TRAFFIC_SCRIPT, mode, logs, activityState(), ...extra], result => {
        if (!result.ok) {
            callback({ok: false, error: result.stderr.trim() || 'Access log is unavailable.'});
            return;
        }
        try {
            callback({ok: true, ...JSON.parse(result.stdout.trim())});
        } catch (error) {
            callback({ok: false, error: `Could not read access log: ${error}`});
        }
    });
}

function readTraffic(callback) {
    runActivity(['summary'], callback);
}

function filterSpec(set) {
    let dns = set === 'dns';
    return {
        db: GLib.build_filenamev([adguardDataDir(), dns ? 'agflm_dns.db' : 'agflm_standard.db']),
        rules: GLib.build_filenamev([adguardDataDir(), dns ? 'dns_user.txt' : 'user.txt']),
        args: dns ? ['dns', 'filters'] : ['filters'],
    };
}

function readCatalogue(set, callback) {
    let spec = filterSpec(set);
    runExternal([systemProgram('python3') ?? 'python3', '-c', CATALOGUE_SCRIPT, spec.db, spec.rules], result => {
        if (!result.ok) {
            callback({ok: false, error: result.stderr.trim() || 'Python 3 with SQLite support is required to read the filter catalogue.'});
            return;
        }
        try {
            let catalogue = JSON.parse(result.stdout.trim());
            callback({ok: !catalogue.error, error: catalogue.error || '', ...catalogue, args: spec.args});
        } catch (error) {
            callback({ok: false, error: `Could not read the filter catalogue: ${error}`});
        }
    });
}

function parseConfigValue(output) {
    let text = stripAnsi(output).trim();
    let separator = text.indexOf('=');
    if (separator < 0)
        return null;
    let value = text.slice(separator + 1).trim().split('\n')[0];
    if (value === 'true' || value === '1')
        return true;
    if (value === 'false' || value === '0')
        return false;
    let number = Number(value);
    return value !== '' && Number.isFinite(number) ? number : value;
}

// Settings are read from proxy.yaml itself: `config get` costs a process per
// key and rewrites AdGuard's own files each time. A key the file does not hold
// (a default AdGuard never wrote down) is still asked of the CLI, and a file
// caught mid-write is read once more before anything is asked.
function readConfig(keys, callback) {
    let values = {};
    if (keys.length === 0) {
        callback(values);
        return;
    }

    let finish = parsed => {
        let missing = [];
        for (let key of keys) {
            let value = parsed?.get(key);
            if (value === undefined)
                missing.push(key);
            else
                values[key] = value === 1 ? true : value === 0 ? false : value;
        }
        if (missing.length === 0) {
            callback(values);
            return;
        }
        let remaining = missing.length;
        for (let key of missing) {
            runCli(['config', 'get', key], result => {
                values[key] = result.ok ? parseConfigValue(result.stdout) : null;
                remaining--;
                if (remaining === 0)
                    callback(values);
            });
        }
    };

    let first = parseScalars(readConfigText());
    if (first !== null) {
        finish(first);
        return;
    }
    GLib.timeout_add(GLib.PRIORITY_DEFAULT, 25, () => {
        finish(parseScalars(readConfigText()));
        return GLib.SOURCE_REMOVE;
    });
}

function setConfig(key, value, callback) {
    runCli(['config', 'set', '--', key, String(value)], result => {
        if (!result.ok) {
            callback(null, result);
            return;
        }
        readConfig([key], values => callback(values[key], result));
    });
}

function parseStatus(output) {
    let status = {running: null, http: 'Unavailable', socks5: 'Unavailable', manualDns: false, systemFiltering: false, systemDns: false};
    for (let line of stripAnsi(output).split('\n').map(line => line.trim())) {
        if (line.includes('proxy server is'))
            status.running = !line.includes('is not running');
        else if (line.startsWith('HTTP proxy is listening on '))
            status.http = line.slice('HTTP proxy is listening on '.length).trim();
        else if (line.startsWith('SOCKS5 proxy is listening on '))
            status.socks5 = line.slice('SOCKS5 proxy is listening on '.length).trim();
        else if (line.startsWith('Manual DNS proxy is'))
            status.manualDns = line.includes('listening on') || line.endsWith('enabled');
        else if (line.startsWith('System-wide automatic filtering is'))
            status.systemFiltering = line.endsWith('enabled');
        else if (line.startsWith('System-wide DNS filtering is'))
            status.systemDns = line.endsWith('enabled');
    }
    return status;
}

function parseLicense(output) {
    let license = {owner: 'Unavailable', key: 'Unavailable', status: 'Unavailable'};
    for (let line of stripAnsi(output).split('\n').map(line => line.trim())) {
        if (line.startsWith('License owner:'))
            license.owner = line.slice('License owner:'.length).trim();
        else if (line.startsWith('License key:')) {
            let key = line.slice('License key:'.length).trim();
            license.key = key.length > 4 ? `****${key.slice(-4)}` : '****';
        } else if (line.startsWith('License status:'))
            license.status = line.slice('License status:'.length).trim();
    }
    return license;
}

function parseFilters(output) {
    let filters = [];
    let group = '';
    for (let rawLine of stripAnsi(output).split('\n')) {
        let line = rawLine.trim();
        let parts = line.split('|').map(part => part.trim());
        if (parts.length >= 3 && /^\[[ xX]\]$/.test(parts[0]) && /^-?\d+$/.test(parts[1])) {
            let title = parts.slice(2).join(' | ');
            title = title.replace(/\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s*$/, '').trim();
            filters.push({
                id: Number(parts[1]),
                title: title || `Filter ${parts[1]}`,
                group,
                enabled: parts[0] === '[x]' || parts[0] === '[X]',
                installed: !line.includes('Filter is not added'),
                custom: Number(parts[1]) < 0,
            });
        } else if (line && !line.includes('|') && !line.startsWith('Installed') && !line.startsWith('ID ')) {
            group = line;
        }
    }
    return filters;
}

function parseUserscripts(output) {
    let scripts = [];
    let current = null;
    for (let rawLine of stripAnsi(output).split('\n')) {
        let line = rawLine.trim();
        if (!line || line.startsWith('Installed userscripts') || line.includes('Details |'))
            continue;
        let parts = line.split('|').map(part => part.trim());
        if (parts.length < 2)
            continue;
        if (parts[1].startsWith('Title:')) {
            if (current)
                scripts.push(current);
            current = {
                title: parts[1].slice(6).replace(/\s{2,}\d{4}-\d\d-\d\d.*$/, '').trim(),
                enabled: parts[0] === '[x]' || parts[0] === '[X]',
                id: '',
            };
        } else if (current && parts[1].startsWith('ID:')) {
            current.id = parts[1].slice(3).trim();
        }
    }
    if (current)
        scripts.push(current);
    return scripts;
}

function settingKeys(groups) {
    return groups.flatMap(group => group.settings.map(setting => setting.key));
}

export default class AdGuardCliUiPreferences extends ExtensionPreferences {
    fillPreferencesWindow(window) {
        this._window = window;
        this._pages = new Map();
        window.default_width = 1040;
        window.default_height = 760;

        this._cssProvider = new Gtk.CssProvider();
        this._cssProvider.load_from_string(STYLE);
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), this._cssProvider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION);
        this._timers = new Set();
        window.connect('close-request', () => {
            for (let id of this._timers)
                GLib.Source.remove(id);
            this._timers.clear();
            this._handoffMonitor?.cancel();
            this._handoffMonitor = null;
            if (this._activityTimerId) {
                GLib.Source.remove(this._activityTimerId);
                this._activityTimerId = 0;
            }
            Gtk.StyleContext.remove_provider_for_display(Gdk.Display.get_default(), this._cssProvider);
            return false;
        });

        this._buildShell(window);

        this._createPage('status', 'Status', 'network-transmit-receive-symbolic');
        this._createPage('activity', 'Activity', 'document-open-recent-symbolic');
        this._createPage('protection', 'Protection', 'security-high-symbolic');
        this._createPage('filters', 'Filters', 'view-list-symbolic');
        this._createPage('dns', 'DNS', 'network-server-symbolic');
        this._createPage('stealth', 'Stealth', 'view-conceal-symbolic');
        this._createPage('advanced', 'Advanced', 'emblem-system-symbolic');
        this._createPage('extensions', 'Extensions', 'application-x-addon-symbolic');
        this._createPage('diagnostics', 'Diagnostics', 'applications-engineering-symbolic');
        this._createPage('about', 'About', 'help-about-symbolic');

        this._safeBuild('status', () => this._buildStatusPage());
        this._safeBuild('activity', () => this._buildActivityPage());
        this._safeBuild('protection', () => this._buildProtectionPage());
        this._safeBuild('filters', () => this._buildFiltersPage());
        this._safeBuild('dns', () => this._buildDnsPage());
        this._safeBuild('stealth', () => this._buildSettingsPage(this._pages.get('stealth'), STEALTH_GROUPS));
        this._safeBuild('advanced', () => {
            this._buildSettingsPage(this._pages.get('advanced'), ADVANCED_GROUPS);
            this._buildAutoStartGroup(this._pages.get('advanced'));
            this._buildBackupGroup(this._pages.get('advanced'));
        });
        this._safeBuild('extensions', () => this._buildExtensionsPage());
        this._safeBuild('diagnostics', () => this._buildDiagnosticsPage());
        this._safeBuild('about', () => this._buildAboutPage());

        this._showPage(this._pages.get('status'));
        this._watchHandoff();
        this._consumeHandoff();
    }

    _buildShell(window) {
        this._stack = new Gtk.Stack({transition_type: Gtk.StackTransitionType.CROSSFADE, hexpand: true, vexpand: true});
        this._sidebarList = new Gtk.ListBox({selection_mode: Gtk.SelectionMode.SINGLE});
        this._sidebarList.add_css_class('navigation-sidebar');
        this._sidebarList.connect('row-selected', (_list, row) => {
            if (row)
                this._showPage(row._adguardPage);
        });

        let sidebarView = new Adw.ToolbarView();
        sidebarView.add_top_bar(new Adw.HeaderBar({title_widget: new Adw.WindowTitle({title: 'AdGuard UI', subtitle: ''})}));
        sidebarView.set_content(new Gtk.ScrolledWindow({child: this._sidebarList, hscrollbar_policy: Gtk.PolicyType.NEVER}));
        let sidebarPage = new Adw.NavigationPage({title: 'AdGuard UI', child: sidebarView});

        this._contentTitle = new Adw.WindowTitle({title: '', subtitle: ''});
        let refresh = new Gtk.Button({icon_name: 'view-refresh-symbolic', tooltip_text: 'Refresh'});
        refresh.connect('clicked', () => {
            let page = this._visiblePage;
            if (!page?._adguardLoader)
                return;
            page._adguardLoaded = true;
            page._adguardLoader();
        });
        let contentHeader = new Adw.HeaderBar({title_widget: this._contentTitle});
        contentHeader.pack_end(refresh);
        let contentView = new Adw.ToolbarView({content: this._stack});
        contentView.add_top_bar(contentHeader);
        let contentPage = new Adw.NavigationPage({title: 'AdGuard UI', child: contentView});

        let split = new Adw.NavigationSplitView({sidebar: sidebarPage, content: contentPage, min_sidebar_width: 200, max_sidebar_width: 240, sidebar_width_fraction: 0.22});
        this._toasts = new Adw.ToastOverlay({child: split});
        window.set_content(this._toasts);
        window.add_toast = toast => this._toasts.add_toast(toast);
        window.get_visible_page = () => this._visiblePage;
    }

    _showPage(page) {
        if (!page)
            return;
        this._visiblePage = page;
        this._stack.set_visible_child(page);
        this._contentTitle.title = page.title;
        let row = page._adguardRow;
        if (row && this._sidebarList.get_selected_row() !== row)
            this._sidebarList.select_row(row);
        this._runPageLoad(page);
        if (page._adguardId === 'protection')
            this._refreshCertificate();
    }

    _createPage(id, title, icon) {
        let page = new Adw.PreferencesPage({title, icon_name: icon});
        page._adguardId = id;
        this._pages.set(id, page);
        this._stack.add_child(page);
        let row = new Gtk.ListBoxRow();
        let box = new Gtk.Box({orientation: Gtk.Orientation.HORIZONTAL, spacing: 12, margin_top: 8, margin_bottom: 8, margin_start: 6, margin_end: 6});
        box.append(new Gtk.Image({icon_name: icon}));
        box.append(new Gtk.Label({label: title, xalign: 0}));
        row.set_child(box);
        row._adguardPage = page;
        page._adguardRow = row;
        this._sidebarList.append(row);
        return page;
    }

    _safeBuild(id, builder) {
        try {
            builder();
        } catch (error) {
            console.error(`[AdGuard CLI] Could not build ${id} page: ${error}`);
            let page = this._pages.get(id);
            let group = new Adw.PreferencesGroup({title: 'Page unavailable'});
            group.add(new Adw.ActionRow({title: 'This page could not be loaded', subtitle: String(error)}));
            page.add(group);
        }
    }

    _goto(id, reveal = false) {
        let page = this._pages.get(id);
        this._showPage(page);
        if (reveal && page?._adguardReveal)
            this._after(60, () => this._reveal(page._adguardReveal));
    }

    _after(ms, callback) {
        let id = GLib.timeout_add(GLib.PRIORITY_DEFAULT, ms, () => {
            this._timers.delete(id);
            callback();
            return GLib.SOURCE_REMOVE;
        });
        this._timers.add(id);
    }

    // A group the user has just been taken to: a tint that arrives at once and
    // fades slowly, so it is there before the eye is.
    _reveal(widget) {
        widget.add_css_class('adguard-reveal-target');
        widget.add_css_class('adguard-revealed');
        this._after(1600, () => widget.remove_css_class('adguard-revealed'));
    }

    // A group that asks the user to do something. It keeps its tint and edge
    // until the thing is done; the pulse plays twice, once, on arrival.
    _setNeedsAction(widget, on) {
        if (on === widget.has_css_class('adguard-needs-action'))
            return;
        if (!on) {
            widget.remove_css_class('adguard-needs-action');
            widget.remove_css_class('adguard-attention');
            return;
        }
        widget.add_css_class('adguard-needs-action');
        widget.add_css_class('adguard-attention');
        this._after(1600, () => widget.remove_css_class('adguard-attention'));
    }

    _heroAction(action) {
        let widgets = this._statusWidgets;
        if (widgets) {
            widgets.primary.sensitive = false;
            widgets.restart.sensitive = false;
        }
        this._lastAction = null;
        runCli([action], result => {
            if (!result.ok) {
                let text = (result.stderr.trim() || result.stdout.trim() || 'The command failed.').split('\n').slice(0, 6).join('\n');
                this._lastAction = {action, text};
            }
            this._refreshActivityView(true);
            this._refreshStatus();
        });
    }

    // Takes the user to the certificate group on the Protection page, where
    // what is missing and the command that fixes it are shown to copy.
    _attendCertificate() {
        this._goto('protection');
        this._certificate?.attend();
    }

    _refreshCertificate() {
        readConfig(['https_filtering.enabled', 'https_filtering.root_certificate_name'], values => {
            let flag = values['https_filtering.enabled'];
            let enabled = flag === true ? true : flag === false ? false : null;
            let name = certificateName(values['https_filtering.root_certificate_name']);
            let trust = enabled === false ? null : systemTrust(name);
            this._trust = trust;
            let untrusted = !!trust?.unmet;
            let status = this._statusWidgets;
            if (status) {
                status.bannerGroup.visible = untrusted;
                if (untrusted)
                    status.bannerText.label = `${trust.unmet}. HTTPS filtering is on, so browsers refuse the sites it filters until this is fixed.`;
            }
            this._certificate?.paint(enabled, name);
        });
    }

    // The panel menu leaves a note when the user asks it to fix the
    // certificate; this is where it is read, whether the window was already
    // open or not.
    _consumeHandoff() {
        let wanted = null;
        try {
            let path = handoffPath();
            let [ok, bytes] = GLib.file_get_contents(path);
            wanted = ok ? new TextDecoder().decode(bytes).trim() : null;
            GLib.unlink(path);
        } catch (_error) {
            return;
        }
        if (wanted === 'certificate')
            this._attendCertificate();
    }

    _watchHandoff() {
        try {
            this._handoffMonitor = Gio.File.new_for_path(handoffPath()).monitor_file(Gio.FileMonitorFlags.NONE, null);
            this._handoffMonitor.connect('changed', (_monitor, _file, _other, event) => {
                if (event === Gio.FileMonitorEvent.CHANGES_DONE_HINT || event === Gio.FileMonitorEvent.CREATED)
                    this._after(150, () => this._consumeHandoff());
            });
        } catch (_error) {
            this._handoffMonitor = null;
        }
    }

    _paintTelemetry() {
        let telemetry = this._telemetry;
        if (!telemetry || telemetry.on === null)
            return;
        telemetry.row.subtitle = telemetry.on && telemetry.safebrowsing
            ? 'On. What it sends is not documented in proxy.yaml or the CLI'
            : telemetry.on
                ? 'No effect until Safe Browsing is on — stored, not applied (safebrowsing.enabled)'
                : 'Off. What it would send is not documented in proxy.yaml or the CLI';
    }

    _schedulePageLoad(page, loader) {
        page._adguardLoader = loader;
        page._adguardLoaded = false;
    }

    _runPageLoad(page) {
        if (!page || page._adguardLoaded || !page._adguardLoader)
            return;
        page._adguardLoaded = true;
        page._adguardLoader();
    }

    _actionButton(label, icon, callback, css = null) {
        let button = new Gtk.Button({label, icon_name: icon, valign: Gtk.Align.CENTER});
        if (css)
            button.add_css_class(css);
        button._adguardHandler = button.connect('clicked', callback);
        return button;
    }

    _addActionRow(group, title, subtitle, button) {
        let row = new Adw.ActionRow({title, subtitle});
        if (button)
            row.add_suffix(button);
        group.add(row);
        return row;
    }

    _runAction(args, row, successText, refresh = null) {
        if (row)
            row.sensitive = false;
        runCli(args, result => {
            if (row)
                row.sensitive = true;
            if (row && result.ok)
                row.subtitle = successText;
            if (row && !result.ok)
                row.subtitle = result.stderr.trim() || 'The command failed.';
            this._refreshActivityView(true);
            if (refresh)
                refresh();
        });
    }

    _buildActivityPage() {
        let page = this._pages.get('activity');
        let w = this._activityWidgets = {range: 7, data: null, busy: false, rows: []};

        let header = new Adw.PreferencesGroup({title: 'Activity', description: 'What AdGuard has done with this computer\'s traffic, from its own access log. Updated in the background while this window is open.'});
        let toggles = new Gtk.Box({orientation: Gtk.Orientation.HORIZONTAL, valign: Gtk.Align.CENTER});
        toggles.add_css_class('linked');
        let first = null;
        for (let [label, days] of [['Today', 1], ['7 Days', 7], ['30 Days', 30]]) {
            let button = new Gtk.ToggleButton({label, active: days === 7});
            if (first)
                button.set_group(first);
            else
                first = button;
            button.connect('toggled', () => {
                if (!button.active)
                    return;
                w.range = days;
                this._renderActivity();
            });
            toggles.append(button);
        }
        header.set_header_suffix(toggles);
        page.add(header);

        let statsGroup = new Adw.PreferencesGroup();
        let stats = new Gtk.Box({orientation: Gtk.Orientation.HORIZONTAL, homogeneous: true});
        stats.add_css_class('card');
        let stat = label => {
            let box = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 2, hexpand: true});
            box.add_css_class('adguard-stat-tile');
            let value = new Gtk.Label({label: '-', halign: Gtk.Align.START});
            value.add_css_class('adguard-stat-value');
            let caption = new Gtk.Label({label, halign: Gtk.Align.START});
            caption.add_css_class('dim-label');
            box.append(value);
            box.append(caption);
            stats.append(box);
            return value;
        };
        w.requests = stat('Requests');
        w.blocked = stat('Blocked');
        w.modified = stat('Modified');
        w.traffic = stat('Traffic');
        statsGroup.add(stats);
        page.add(statsGroup);

        let unreadGroup = new Adw.PreferencesGroup();
        w.unread = new Adw.ActionRow({title: 'Some of AdGuard\'s log could not be read', subtitle: 'Lines in a shape this version does not recognise are left out rather than guessed at, so the figures may be low. An AdGuard CLI update that changed its log is the usual cause.', subtitle_lines: 0, visible: false, margin_top: 12, margin_bottom: 12});
        let warning = new Gtk.Image({icon_name: 'dialog-warning-symbolic'});
        warning.add_css_class('warning');
        w.unread.add_prefix(warning);
        unreadGroup.add(w.unread);
        page.add(unreadGroup);

        let chartGroup = new Adw.PreferencesGroup();
        let card = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 6});
        card.add_css_class('card');
        card.add_css_class('adguard-chart-card');
        let legend = new Gtk.Box({orientation: Gtk.Orientation.HORIZONTAL, spacing: 14});
        for (let [name, css] of [['All requests', 'adguard-swatch-all'], ['Blocked', 'adguard-swatch-blocked']]) {
            let item = new Gtk.Box({orientation: Gtk.Orientation.HORIZONTAL, spacing: 6});
            let swatch = new Gtk.Box({valign: Gtk.Align.CENTER});
            swatch.add_css_class('adguard-swatch');
            swatch.add_css_class(css);
            let text = new Gtk.Label({label: name});
            text.add_css_class('caption');
            item.append(swatch);
            item.append(text);
            legend.append(item);
        }
        w.chart = new Gtk.DrawingArea({content_height: 150, hexpand: true});
        w.chart.set_draw_func((area, cr, width, height) => this._drawActivityChart(area, cr, width, height));
        let axis = new Gtk.CenterBox();
        w.axisStart = new Gtk.Label({label: ''});
        w.axisEnd = new Gtk.Label({label: ''});
        for (let label of [w.axisStart, w.axisEnd])
            label.add_css_class('caption'), label.add_css_class('dim-label');
        axis.set_start_widget(w.axisStart);
        axis.set_end_widget(w.axisEnd);
        w.note = new Gtk.Label({label: 'Reading the access log...', halign: Gtk.Align.START, xalign: 0, wrap: true});
        w.note.add_css_class('caption');
        w.note.add_css_class('dim-label');
        for (let child of [legend, w.chart, axis, w.note])
            card.append(child);
        chartGroup.add(card);
        page.add(chartGroup);

        this._buildActivityRequests(w);
        this._buildActivityHistory(w);
        w.lists = [];
        w.names = new Map();

        this._activityTimerId = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 30, () => {
            if (this._window?.get_visible_page() === page)
                this._refreshActivityView();
            return GLib.SOURCE_CONTINUE;
        });
        this._schedulePageLoad(page, () => {
            readCatalogue('http', catalogue => {
                if (!catalogue.ok)
                    return;
                for (let filter of catalogue.filters || [])
                    w.names.set(filter.id, filter.name);
                if (catalogue.userRules)
                    w.names.set(catalogue.userRules.id, 'Your rules');
                this._renderActivity();
            });
            this._refreshActivityView();
        });
    }

    _refreshActivityView() {
        let w = this._activityWidgets;
        if (!w || w.busy)
            return;
        w.busy = true;
        readTraffic(result => {
            w.busy = false;
            if (!result.ok) {
                w.data = null;
                w.note.label = result.error;
            } else
                w.data = result;
            this._renderActivity();
        });
    }

    _activityBuckets() {
        let w = this._activityWidgets;
        let now = new Date();
        let pad = n => String(n).padStart(2, '0');
        let dayKey = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
        let buckets = [];
        if (w.range === 1) {
            for (let h = 0; h < 24; h++)
                buckets.push({keys: [`${dayKey(now)} ${pad(h)}`], total: 0, blocked: 0});
        } else {
            for (let i = w.range - 1; i >= 0; i--) {
                let d = new Date(now.getFullYear(), now.getMonth(), now.getDate() - i);
                buckets.push({day: dayKey(d), date: d, total: 0, blocked: 0});
            }
        }
        return {buckets, days: w.range === 1 ? [dayKey(now)] : buckets.map(b => b.day)};
    }

    _buildActivityRequests(w) {
        let page = this._pages.get('activity');
        w.outcomes = [[-1, 'Any outcome'], [1, 'Blocked'], [2, 'Modified'], [3, 'Allowed by exception'], [0, 'Passed']];
        w.outcome = new Gtk.DropDown({model: Gtk.StringList.new(w.outcomes.map(o => o[1])), valign: Gtk.Align.CENTER, tooltip_text: 'Only requests that ended this way'});
        w.search = new Adw.PreferencesGroup({title: 'Requests', description: 'Single requests, searched in AdGuard\'s own log. Nothing found here is kept by this extension.'});
        w.search.set_header_suffix(w.outcome);
        w.entry = new Gtk.SearchEntry({placeholder_text: 'Site, address, app or rule', search_delay: 300, hexpand: true, margin_bottom: 12});
        w.search.add(w.entry);
        w.hitRows = [];
        w.entry.connect('search-changed', () => this._runRequestSearch());
        w.outcome.connect('notify::selected', () => this._runRequestSearch());
        page.add(w.search);
    }

    _runRequestSearch() {
        let w = this._activityWidgets;
        if (w.searching) {
            w.searchAgain = true;
            return;
        }
        let text = w.entry.text.trim();
        let outcome = w.outcomes[w.outcome.selected][0];
        for (let row of w.hitRows)
            w.search.remove(row);
        w.hitRows = [];
        if (text === '' && outcome < 0)
            return;
        w.searching = true;
        runActivity(['search', text, String(outcome), '50'], result => {
            w.searching = false;
            if (w.searchAgain) {
                w.searchAgain = false;
                this._runRequestSearch();
                return;
            }
            for (let row of w.hitRows)
                w.search.remove(row);
            w.hitRows = [];
            let add = row => {
                w.search.add(row);
                w.hitRows.push(row);
            };
            if (!result.ok) {
                add(new Adw.ActionRow({title: 'Could not search AdGuard\'s log', subtitle: result.error, use_markup: false}));
                return;
            }
            if (result.hits.length === 0) {
                let row = new Adw.ActionRow({title: 'No request in AdGuard\'s log matches'});
                row.add_css_class('dim-label');
                add(row);
                return;
            }
            if (result.full)
                add(new Adw.ActionRow({title: `Showing the newest ${result.hits.length}`, subtitle: 'Add words to the search to reach older requests.'}));
            let verbs = {0: 'passed', 1: 'blocked', 2: 'modified', 3: 'allowed by an exception', 4: 'no action logged'};
            let icons = {0: 'network-transmit-symbolic', 1: 'action-unavailable-symbolic', 2: 'document-edit-symbolic', 3: 'object-select-symbolic', 4: 'dialog-question-symbolic'};
            for (let hit of result.hits) {
                let client = hit.client === 'internal_proxy_client' ? 'AdGuard itself' : hit.client;
                let line = `${this._stamp(hit.stamp)} · ${client} · ${hit.protocol}`;
                if (hit.status && hit.status !== '0' && hit.status !== '-')
                    line += ` · ${hit.status}`;
                line += ` · ${verbs[hit.action]}`;
                if (hit.rule)
                    line += `\n${hit.rule}  — ${w.names.get(hit.filter) || `filter list ${hit.filter}`}`;
                let row = new Adw.ActionRow({title: hit.target === '-' ? '(no address)' : hit.target, subtitle: line, use_markup: false, title_lines: 2, subtitle_lines: 3, title_selectable: true});
                let icon = new Gtk.Image({icon_name: icons[hit.action], tooltip_text: verbs[hit.action]});
                if (hit.action === 1)
                    icon.add_css_class('error');
                row.add_prefix(icon);
                add(row);
            }
        });
    }

    _stamp(stamp) {
        let m = stamp.match(/^(\d\d)\.(\d\d)\.(\d{4}) (\d\d:\d\d:\d\d)$/);
        if (!m)
            return stamp;
        let date = new Date(Number(m[3]), Number(m[2]) - 1, Number(m[1]));
        return `${date.toLocaleDateString('en-GB', {weekday: 'short', day: 'numeric', month: 'short'})} ${m[4]}`;
    }

    _buildActivityHistory(w) {
        let page = this._pages.get('activity');
        let clear = new Gtk.Button({label: 'Clear History...', valign: Gtk.Align.CENTER});
        clear.add_css_class('destructive-action');
        w.history = new Adw.PreferencesGroup({title: 'History', description: 'Counts are kept on this computer so the page can reach back further than AdGuard\'s own log. Only totals are stored, never single requests.'});
        w.history.set_header_suffix(clear);
        let choices = [[7, '7 days'], [30, '30 days'], [90, '90 days'], [365, '1 year']];
        w.retention = new Adw.ComboRow({title: 'Keep counts for', model: Gtk.StringList.new(choices.map(c => c[1])), selected: 2});
        w.keptDays = 90;
        w.quiet = false;
        w.retention.connect('notify::selected', () => {
            if (w.quiet)
                return;
            let days = choices[w.retention.selected][0];
            let apply = () => runActivity(['retention', String(days)], result => {
                if (result.ok)
                    w.keptDays = days;
                this._showRetention(w.keptDays);
                this._refreshActivityView();
            });
            if (days >= w.keptDays) {
                apply();
                return;
            }
            this._confirm('Keep less history?', `Counts older than ${choices[w.retention.selected][1]} will be deleted from this computer now. AdGuard's own log is not touched.`, 'Delete Older Counts', apply, () => this._showRetention(w.keptDays));
        });
        w.choices = choices;
        w.history.add(w.retention);
        clear.connect('clicked', () => this._confirm('Clear activity history?', 'Every count on this page will be deleted from this computer. AdGuard\'s own log is not touched, and counting carries on from now.', 'Clear', () => runActivity(['clear'], result => {
            this._window.add_toast(new Adw.Toast({title: result.ok ? 'Activity history cleared' : `Could not clear: ${result.error}`}));
            this._refreshActivityView();
        })));
        page.add(w.history);
    }

    _showRetention(days) {
        let w = this._activityWidgets;
        w.quiet = true;
        w.retention.selected = Math.max(0, w.choices.findIndex(c => c[0] === days));
        w.quiet = false;
    }

    _confirm(heading, body, label, onConfirm, onCancel = null) {
        let dialog = new Adw.AlertDialog({heading, body});
        dialog.add_response('cancel', 'Cancel');
        dialog.add_response('confirm', label);
        dialog.set_response_appearance('confirm', Adw.ResponseAppearance.DESTRUCTIVE);
        dialog.set_default_response('cancel');
        dialog.set_close_response('cancel');
        dialog.connect('response', (_d, response) => {
            if (response === 'confirm')
                onConfirm();
            else
                onCancel?.();
        });
        dialog.present(this._window);
    }

    _renderActivity() {
        let w = this._activityWidgets;
        if (!w)
            return;
        let {buckets, days} = this._activityBuckets();
        w.buckets = buckets;
        let sum = {total: 0, blocked: 0, modified: 0, allowed: 0, uninspected: 0, bytes: 0};
        let fmt = n => n.toLocaleString('en-US');
        let tally = (source, inner) => {
            let map = new Map();
            for (let day of days)
                for (let [key, value] of Object.entries(source?.[day] || {}))
                    inner(map, key, value);
            return map;
        };
        let add = (map, key, n) => map.set(key, (map.get(key) || 0) + n);
        let blockedHosts = new Map(), allHosts = new Map(), rules = new Map(), clients = new Map();
        if (w.data) {
            for (let [key, v] of Object.entries(w.data.hours)) {
                let day = key.slice(0, 10);
                if (!days.includes(day))
                    continue;
                sum.total += v[0]; sum.blocked += v[1]; sum.modified += v[2];
                sum.allowed += v[3]; sum.uninspected += v[4]; sum.bytes += v[5];
                let bucket = w.range === 1 ? buckets.find(b => b.keys[0] === key) : buckets.find(b => b.day === day);
                if (bucket) {
                    bucket.total += v[0];
                    bucket.blocked += v[1];
                }
            }
            blockedHosts = tally(w.data.bhosts, add);
            allHosts = tally(w.data.hosts, add);
            rules = tally(w.data.rules, add);
            clients = tally(w.data.clients, (map, name, v) => {
                let c = map.get(name) || [0, 0];
                map.set(name, [c[0] + v[0], c[1] + v[1]]);
            });
            let percent = sum.total > 0 ? ` (${Math.round(sum.blocked * 100 / sum.total)}%)` : '';
            w.requests.label = fmt(sum.total);
            w.blocked.label = `${fmt(sum.blocked)}${percent}`;
            w.modified.label = fmt(sum.modified);
            w.traffic.label = this._formatBytes(sum.bytes);
            let notes = [];
            if (sum.allowed > 0)
                notes.push(`${fmt(sum.allowed)} let through by exception rules`);
            if (sum.uninspected > 0)
                notes.push(`${fmt(sum.uninspected)} logged with no action, mostly QUIC`);
            w.note.label = notes.join(' · ');
            w.note.visible = notes.length > 0;
            w.unread.visible = w.data.unread > 0;
            if (w.data.retention && w.data.retention !== w.keptDays) {
                w.keptDays = w.data.retention;
                this._showRetention(w.keptDays);
            }
        } else {
            for (let label of [w.requests, w.blocked, w.modified, w.traffic])
                label.label = '-';
        }
        w.axisStart.label = w.range === 1 ? '00:00' : buckets[0].date.toLocaleDateString('en-GB', {weekday: 'short', day: 'numeric', month: 'short'});
        w.axisEnd.label = w.range === 1 ? '23:00' : 'Today';
        w.chart.queue_draw();

        for (let group of w.lists)
            this._pages.get('activity').remove(group);
        w.lists = [];
        let top = map => [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10);
        let verbs = {1: 'blocked', 2: 'modified', 3: 'allowed'};
        let ranked = (title, entries) => {
            let group = new Adw.PreferencesGroup({title});
            if (entries.length === 0) {
                let row = new Adw.ActionRow({title: 'Nothing in this range'});
                row.add_css_class('dim-label');
                group.add(row);
            }
            for (let [name, subtitle, count] of entries) {
                let row = new Adw.ActionRow({title: name, use_markup: false, title_lines: 2, activatable: true, tooltip_text: 'Show these requests in AdGuard\'s log'});
                if (subtitle)
                    row.subtitle = subtitle;
                let label = new Gtk.Label({label: fmt(count), valign: Gtk.Align.CENTER});
                label.add_css_class('dim-label');
                label.add_css_class('numeric');
                row.add_suffix(label);
                row.add_suffix(new Gtk.Image({icon_name: 'system-search-symbolic'}));
                row.connect('activated', () => {
                    w.outcome.selected = 0;
                    if (w.entry.text === name)
                        this._runRequestSearch();
                    else
                        w.entry.text = name;
                    w.entry.grab_focus();
                });
                group.add(row);
            }
            return group;
        };
        let ruleEntries = top(rules).map(([key, count]) => {
            let [filter, text, action] = key.split('\t');
            let list = w.names.get(Number(filter)) || `Filter list ${filter}`;
            return [text, `${list} · ${verbs[action] || 'matched'}`, count];
        });
        let clientEntries = [...clients.entries()].sort((a, b) => b[1][0] - a[1][0]).slice(0, 10).map(([name, c]) =>
            [name === 'internal_proxy_client' ? 'AdGuard itself' : name, `${fmt(c[1])} blocked`, c[0]]);
        w.lists = [
            ranked('Most Blocked Sites', top(blockedHosts).map(([name, n]) => [name, null, n])),
            ranked('Most Requested Sites', top(allHosts).map(([name, n]) => [name, null, n])),
            ranked('Rules That Matched Most', ruleEntries),
            ranked('Apps', clientEntries),
        ];
        let page = this._pages.get('activity');
        page.remove(w.search);
        page.remove(w.history);
        for (let group of w.lists)
            page.add(group);
        page.add(w.search);
        page.add(w.history);
    }

    _chartColors(area) {
        let foreground = {red: 0.5, green: 0.5, blue: 0.5};
        let accent = {red: 0.21, green: 0.52, blue: 0.89};
        try {
            foreground = area.get_color();
        } catch (_error) {
            // GTK older than 4.10: keep the neutral grey.
        }
        try {
            accent = Adw.StyleManager.get_default().get_accent_color_rgba();
        } catch (_error) {
            // libadwaita older than 1.6: keep the default blue.
        }
        return [foreground, accent];
    }

    _drawActivityChart(area, cr, width, height) {
        let [foreground, accent] = this._chartColors(area);
        let buckets = this._activityWidgets?.buckets || [];
        if (buckets.length === 0)
            return;
        let max = Math.max(1, ...buckets.map(b => b.total));
        let gap = buckets.length > 14 ? 2 : 4;
        let barWidth = (width - gap * (buckets.length - 1)) / buckets.length;
        buckets.forEach((bucket, i) => {
            let x = i * (barWidth + gap);
            let totalHeight = bucket.total / max * height;
            let blockedHeight = bucket.blocked / max * height;
            cr.setSourceRGBA(foreground.red, foreground.green, foreground.blue, 0.25);
            cr.rectangle(x, height - totalHeight, barWidth, totalHeight);
            cr.fill();
            cr.setSourceRGBA(accent.red, accent.green, accent.blue, 1);
            cr.rectangle(x, height - blockedHeight, barWidth, blockedHeight);
            cr.fill();
        });
    }

    _formatBytes(value) {
        let amount = Number(value);
        if (!Number.isFinite(amount) || amount < 1024)
            return `${Math.max(0, Math.round(amount))} B`;
        let units = ['KB', 'MB', 'GB', 'TB'];
        let i = -1;
        do {
            amount /= 1024;
            i++;
        } while (amount >= 1024 && i < units.length - 1);
        return `${amount.toFixed(1)} ${units[i]}`;
    }

    _buildStatusPage() {
        let page = this._pages.get('status');
        let heroGroup = new Adw.PreferencesGroup();
        let hero = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 8, halign: Gtk.Align.FILL});
        hero.add_css_class('card');
        hero.add_css_class('adguard-hero');

        let shield = new Gtk.Image({icon_name: 'security-low-symbolic', halign: Gtk.Align.CENTER});
        shield.set_pixel_size(56);
        let copy = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 5, halign: Gtk.Align.CENTER, valign: Gtk.Align.CENTER});
        let badge = new Gtk.Label({label: 'CHECKING', halign: Gtk.Align.CENTER});
        badge.add_css_class('adguard-state-badge');
        let title = new Gtk.Label({label: 'Checking protection', halign: Gtk.Align.CENTER, xalign: 0.5});
        title.add_css_class('title-2');
        let description = new Gtk.Label({label: 'Reading the local AdGuard CLI status.', halign: Gtk.Align.CENTER, xalign: 0.5, wrap: true, justify: Gtk.Justification.CENTER});
        description.add_css_class('dim-label');
        let failure = new Gtk.Label({label: '', wrap: true, selectable: true, xalign: 0, halign: Gtk.Align.CENTER, max_width_chars: 64, visible: false});
        failure.add_css_class('adguard-failure-reason');
        let actions = new Gtk.Box({orientation: Gtk.Orientation.HORIZONTAL, spacing: 8, margin_top: 12, halign: Gtk.Align.CENTER});
        let primary = this._actionButton('Start protection', 'media-playback-start-symbolic', () => this._heroAction('start'));
        primary.add_css_class('pill');
        let restart = this._actionButton('Restart', 'view-refresh-symbolic', () => this._heroAction('restart'));
        restart.add_css_class('pill');
        actions.append(primary);
        actions.append(restart);
        copy.append(badge);
        copy.append(title);
        copy.append(description);
        copy.append(failure);
        copy.append(actions);
        hero.append(shield);
        hero.append(copy);
        heroGroup.add(hero);
        page.add(heroGroup);

        let bannerGroup = new Adw.PreferencesGroup({visible: false});
        let banner = new Gtk.Box({orientation: Gtk.Orientation.HORIZONTAL, spacing: 12});
        banner.add_css_class('card');
        banner.add_css_class('adguard-trust-banner');
        banner.append(new Gtk.Image({icon_name: 'dialog-warning-symbolic', valign: Gtk.Align.CENTER}));
        let bannerCopy = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 2, hexpand: true, valign: Gtk.Align.CENTER});
        let bannerTitle = new Gtk.Label({label: 'AdGuard\'s certificate is not trusted yet', xalign: 0, wrap: true});
        bannerTitle.add_css_class('heading');
        let bannerText = new Gtk.Label({label: '', xalign: 0, wrap: true});
        bannerText.add_css_class('dim-label');
        bannerCopy.append(bannerTitle);
        bannerCopy.append(bannerText);
        let bannerFix = new Gtk.Button({label: 'Fix certificate…', valign: Gtk.Align.CENTER});
        bannerFix.connect('clicked', () => this._attendCertificate());
        banner.append(bannerCopy);
        banner.append(bannerFix);
        bannerGroup.add(banner);
        page.add(bannerGroup);

        let strandedGroup = new Adw.PreferencesGroup({visible: false});
        let stranded = new Gtk.Box({orientation: Gtk.Orientation.HORIZONTAL, spacing: 12});
        stranded.add_css_class('card');
        stranded.add_css_class('adguard-trust-banner');
        stranded.append(new Gtk.Image({icon_name: 'dialog-warning-symbolic', valign: Gtk.Align.CENTER}));
        let strandedCopy = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 2, hexpand: true, valign: Gtk.Align.CENTER});
        let strandedTitle = new Gtk.Label({label: 'A leftover AdGuard process is in the way', xalign: 0, wrap: true});
        strandedTitle.add_css_class('heading');
        let strandedText = new Gtk.Label({label: '', xalign: 0, wrap: true});
        strandedText.add_css_class('dim-label');
        strandedCopy.append(strandedTitle);
        strandedCopy.append(strandedText);
        let strandedButton = new Gtk.Button({label: 'Clear process…', valign: Gtk.Align.CENTER});
        strandedButton.connect('clicked', () => this._confirmClear());
        stranded.append(strandedCopy);
        stranded.append(strandedButton);
        strandedGroup.add(stranded);
        page.add(strandedGroup);

        let statsGroup = new Adw.PreferencesGroup();
        let stats = new Gtk.Box({orientation: Gtk.Orientation.HORIZONTAL, homogeneous: true});
        stats.add_css_class('card');
        stats.add_css_class('adguard-stat-row');
        let stat = (initial, label, target) => {
            let button = new Gtk.Button({tooltip_text: `Open ${label}`});
            button.add_css_class('flat');
            button.add_css_class('adguard-stat-button');
            let box = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 2});
            box.add_css_class('adguard-stat-tile');
            let value = new Gtk.Label({label: initial, halign: Gtk.Align.START});
            value.add_css_class('adguard-stat-value');
            let caption = new Gtk.Label({label, halign: Gtk.Align.START, xalign: 0, wrap: true});
            caption.add_css_class('dim-label');
            box.append(value);
            box.append(caption);
            button.set_child(box);
            button.connect('clicked', () => this._goto(target, true));
            stats.append(button);
            return value;
        };
        let moduleCount = stat('-', 'Protection modules', 'protection');
        let webCount = stat('-', 'Web filters', 'filters');
        let dnsCount = stat('-', 'DNS filters', 'dns');
        statsGroup.add(stats);
        page.add(statsGroup);

        let endpoints = new Adw.PreferencesGroup({title: 'Proxy endpoints', description: 'Point applications at these local addresses to filter their traffic. Their ports are set on the Advanced page.'});
        let httpValue = new Gtk.Label({label: 'Unavailable', selectable: true, valign: Gtk.Align.CENTER});
        let socksValue = new Gtk.Label({label: 'Unavailable', selectable: true, valign: Gtk.Align.CENTER});
        let httpRow = new Adw.ActionRow({title: 'HTTP', activatable: true});
        httpRow.connect('activated', () => this._goto('advanced'));
        httpRow.add_prefix(new Gtk.Image({icon_name: 'network-workgroup-symbolic'}));
        httpRow.add_suffix(httpValue);
        httpRow.add_suffix(new Gtk.Image({icon_name: 'go-next-symbolic'}));
        let socksRow = new Adw.ActionRow({title: 'SOCKS5', activatable: true});
        socksRow.connect('activated', () => this._goto('advanced'));
        socksRow.add_prefix(new Gtk.Image({icon_name: 'network-workgroup-symbolic'}));
        socksRow.add_suffix(socksValue);
        socksRow.add_suffix(new Gtk.Image({icon_name: 'go-next-symbolic'}));
        endpoints.add(httpRow);
        endpoints.add(socksRow);
        page.add(endpoints);

        let filtering = new Adw.PreferencesGroup({title: 'Filtering'});
        let stateRow = (title, subtitle, target) => {
            let row = new Adw.ActionRow({title, subtitle, activatable: true});
            row.connect('activated', () => this._goto(target));
            return row;
        };
        let manual = stateRow('Manual DNS proxy', 'Set the local DNS proxy\'s port on the DNS page', 'dns');
        let system = stateRow('System-wide filtering', 'Follows the proxy mode, on the Advanced page', 'advanced');
        let systemDns = stateRow('System-wide DNS filtering', 'Follows the proxy mode, on the Advanced page', 'advanced');
        let manualValue = new Gtk.Label({label: 'Unavailable', valign: Gtk.Align.CENTER});
        let systemValue = new Gtk.Label({label: 'Unavailable', valign: Gtk.Align.CENTER});
        let systemDnsValue = new Gtk.Label({label: 'Unavailable', valign: Gtk.Align.CENTER});
        for (let [row, value] of [[manual, manualValue], [system, systemValue], [systemDns, systemDnsValue]]) {
            row.add_suffix(value);
            row.add_suffix(new Gtk.Image({icon_name: 'go-next-symbolic'}));
        }
        filtering.add(manual);
        filtering.add(system);
        filtering.add(systemDns);
        page.add(filtering);

        let licenseGroup = new Adw.PreferencesGroup({title: 'Licence', description: 'AdGuard will not report its state or touch your filters without an active licence, so everything above this depends on it.'});
        let licenseState = this._addActionRow(licenseGroup, 'State', 'Unavailable', null);
        let activate = new Gtk.Button({label: 'Activate…', valign: Gtk.Align.CENTER, visible: false});
        activate.add_css_class('suggested-action');
        activate.connect('clicked', () => runCli(['activate'], result => {
            let url = result.stdout.match(/https:\/\/\S+/)?.[0];
            if (url)
                Gio.AppInfo.launch_default_for_uri(url, null);
            else
                this._toast(result.stdout.trim() || result.stderr.trim() || 'Could not start the activation');
        }));
        licenseState.add_suffix(activate);
        let licenseOwner = this._addActionRow(licenseGroup, 'Owner', 'Unavailable', null);
        let licenseKey = this._addActionRow(licenseGroup, 'Key', 'Unavailable', null);
        page.add(licenseGroup);

        this._statusWidgets = {failure, bannerGroup, bannerText, bannerFix, strandedGroup, strandedText, strandedButton, licenseGroup, shield, hero, badge, title, description, primary, restart, moduleCount, webCount, dnsCount, httpValue, socksValue, manualValue, systemValue, systemDnsValue, licenseState, licenseOwner, licenseKey, activate};
        this._schedulePageLoad(page, () => this._refreshStatus());
    }

    // A daemon is a leftover only when `status` POSITIVELY says the proxy is
    // stopped. A refused `status` (a lost licence, an outage) says nothing
    // about the process and is never a reason to offer ending one.
    _updateStranded(result, status) {
        let widgets = this._statusWidgets;
        if (!widgets)
            return;
        let candidates = positivelyStopped(result, status) ? listDaemons() : [];
        let signature = candidates.map(daemon => `${daemon.pid}:${daemon.started}`).join(',');
        if (signature === '') {
            this._strandedSignature = '';
            this._strandedSince = null;
        } else if (signature !== this._strandedSignature) {
            this._strandedSignature = signature;
            this._strandedSince = cliTimers.now();
            this._after(STRAND_GRACE + 500, () => this._refreshStatus());
        }
        this._stranded = signature !== '' && cliTimers.now() - this._strandedSince >= STRAND_GRACE ? candidates : [];
        widgets.strandedGroup.visible = this._stranded.length > 0;
        if (this._stranded.length > 0)
            widgets.strandedText.label = `${strandedSummary(this._stranded)}. AdGuard reports the proxy as stopped, so ${this._stranded.length === 1 ? 'it is' : 'they are'} left over from an earlier run.`;
    }

    // Asked first, always: this ends a process. Cancel is the default.
    _confirmClear() {
        let daemons = this._stranded;
        if (!daemons?.length)
            return;
        this._confirm('End the leftover AdGuard process?',
            `${strandedSummary(daemons)}. AdGuard itself reports the proxy as stopped, so ${daemons.length === 1 ? 'this is a process' : 'these are processes'} it has lost track of. This sends ${daemons.length === 1 ? 'it' : 'them'} a termination request (SIGTERM, no privileges needed) and nothing else: no other adguard-cli process is touched, and nothing is started afterwards.`,
            'End process', () => this._endLeftover(daemons));
    }

    // Immediately before signalling, `status` is read again and the processes
    // are checked to still be the ones that were listed: a pid that is gone, or
    // that has been given to something else, is never signalled.
    _endLeftover(daemons) {
        let widgets = this._statusWidgets;
        if (widgets)
            widgets.strandedButton.sensitive = false;
        let finish = message => {
            this._toast(message);
            if (this._statusWidgets)
                this._statusWidgets.strandedButton.sensitive = true;
            this._refreshStatus();
        };
        runCli(['status'], result => {
            if (!positivelyStopped(result, parseStatus(result.stdout))) {
                finish(result.ok
                    ? 'Nothing was ended: AdGuard no longer reports the proxy as stopped.'
                    : `Nothing was ended: AdGuard CLI did not answer (${result.message || 'no reply'}).`);
                return;
            }
            let still = daemons.filter(daemonAlive);
            if (still.length === 0) {
                finish('The leftover process had already exited.');
                return;
            }
            clearAll(still, {alive: daemonAlive, kill: signalTerm}, cliTimers, pids =>
                finish(pids ? clearedNote(pids) : couldntClear(still)));
        });
    }

    // What to tell the user when `status` gave no answer, by why it did not.
    _statusAdvice(result) {
        switch (result.kind) {
        case 'not-found':
            return 'AdGuard CLI was not found. Install adguard-cli, or set $ADGUARD_CLI to its path.';
        case 'unlicensed': {
            // The CLI refuses every command with the same sentence after a
            // failed licence check as after a lapsed licence. Its own log
            // tells the two apart.
            let reason = lastFailedLicenceCheck(readAppLogTail());
            return reason
                ? offlineAdvice(reason)
                : 'The licence is not active, so AdGuard CLI refuses every command. The Licence group below is where to activate it.';
        }
        case 'licence-check-failed':
            return 'AdGuard CLI could not reach AdGuard to check the licence, so it refused. Check the internet connection; nothing needs activating for this.';
        case 'timed-out':
            return 'AdGuard CLI is not answering. It was left to finish on its own, and this page does not start another command until it has.';
        case 'busy':
            return 'An earlier AdGuard CLI command is still running. Refresh in a moment.';
        default:
            return 'Make sure adguard-cli is installed, configured and activated.';
        }
    }

    _refreshStatus() {
        let widgets = this._statusWidgets;
        if (!widgets)
            return;
        runCli(['status'], result => {
            let status = parseStatus(result.stdout);
            this._updateStranded(result, status);
            let unknown = !result.ok || status.running === null;
            let running = !unknown && status.running;
            widgets.badge.label = unknown ? 'UNKNOWN' : running ? 'ACTIVE' : 'STOPPED';
            widgets.title.label = unknown ? 'Protection status unavailable' : running ? 'Protection is on' : 'Protection is off';
            widgets.description.label = unknown
                ? this._statusAdvice(result)
                : running
                    ? 'The local proxy is running and your enabled modules are filtering traffic.'
                    : 'Nothing is being filtered. Start protection to put your modules back to work.';
            let reason = (result.stdout.trim() || result.stderr.trim()).split('\n').slice(0, 6).join('\n');
            let kept = this._lastAction && (this._lastAction.action === 'stop' ? running : !running) ? this._lastAction.text : null;
            if (running && this._lastAction?.action !== 'stop')
                this._lastAction = null;
            let shown = kept || (unknown ? reason : '');
            widgets.failure.label = shown;
            widgets.failure.visible = shown !== '';
            widgets.shield.icon_name = unknown ? 'dialog-question-symbolic' : running ? 'security-high-symbolic' : 'security-low-symbolic';
            widgets.hero.remove_css_class('adguard-hero-on');
            widgets.hero.remove_css_class('adguard-hero-off');
            widgets.hero.remove_css_class('adguard-hero-unknown');
            widgets.hero.add_css_class(unknown ? 'adguard-hero-unknown' : running ? 'adguard-hero-on' : 'adguard-hero-off');
            widgets.badge.remove_css_class('adguard-state-on');
            widgets.badge.remove_css_class('adguard-state-off');
            widgets.badge.remove_css_class('adguard-state-unknown');
            widgets.badge.add_css_class(unknown ? 'adguard-state-unknown' : running ? 'adguard-state-on' : 'adguard-state-off');
            widgets.primary.label = running ? 'Stop protection' : 'Start protection';
            widgets.primary.icon_name = running ? 'media-playback-stop-symbolic' : 'media-playback-start-symbolic';
            if (widgets.primary._adguardHandler)
                widgets.primary.disconnect(widgets.primary._adguardHandler);
            widgets.primary._adguardHandler = widgets.primary.connect('clicked', () => this._heroAction(running ? 'stop' : 'start'));
            widgets.primary.sensitive = true;
            widgets.restart.sensitive = running;
            widgets.httpValue.label = status.http;
            widgets.socksValue.label = status.socks5;
            for (let [label, on] of [[widgets.manualValue, status.manualDns], [widgets.systemValue, status.systemFiltering], [widgets.systemDnsValue, status.systemDns]]) {
                label.label = on ? 'Enabled' : 'Disabled';
                label.remove_css_class('success');
                label.remove_css_class('dim-label');
                label.add_css_class(on && running ? 'success' : 'dim-label');
            }
            for (let label of [widgets.httpValue, widgets.socksValue])
                label.add_css_class('dim-label');
            this._refreshCertificate();
        });

        readConfig(PROTECTION.map(item => item.key), values => {
            let enabled = PROTECTION.filter(item => values[item.key] === true).length;
            widgets.moduleCount.label = `${enabled} of ${PROTECTION.length}`;
        });
        readCatalogue('http', catalogue => {
            widgets.webCount.label = catalogue.ok ? `${(catalogue.filters || []).filter(filter => filter.enabled).length} enabled` : 'Unavailable';
        });
        readCatalogue('dns', catalogue => {
            widgets.dnsCount.label = catalogue.ok ? `${(catalogue.filters || []).filter(filter => filter.enabled).length} enabled` : 'Unavailable';
        });
        runCli(['license'], result => {
            if (!result.ok) {
                widgets.activate.visible = true;
                this._setNeedsAction(widgets.licenseGroup, true);
                widgets.licenseState.subtitle = 'Not active or unavailable';
                widgets.licenseOwner.subtitle = 'Unavailable';
                widgets.licenseKey.subtitle = 'Unavailable';
                return;
            }
            let license = parseLicense(result.stdout);
            widgets.activate.visible = !/active/i.test(license.status) || /inactive|not active/i.test(license.status);
            this._setNeedsAction(widgets.licenseGroup, widgets.activate.visible);
            widgets.licenseState.subtitle = license.status;
            widgets.licenseOwner.subtitle = license.owner;
            widgets.licenseKey.subtitle = license.key;
        });
    }

    _buildProtectionPage() {
        let page = this._pages.get('protection');
        let group = new Adw.PreferencesGroup({title: 'Protection', description: 'Read from ~/.local/share/adguard-cli/proxy.yaml. Changes are written with `adguard-cli config set`.'});
        page._adguardReveal = group;
        let rows = [];
        for (let item of PROTECTION) {
            let row = new Adw.SwitchRow({title: item.title, subtitle: item.subtitle});
            row._adguardSyncing = true;
            row.connect('notify::active', () => {
                if (row._adguardSyncing)
                    return;
                row.sensitive = false;
                setConfig(item.key, row.active, (value, result) => {
                    row.sensitive = true;
                    row._adguardSyncing = true;
                    row.active = value === true;
                    row._adguardSyncing = false;
                    if (item.key === 'safebrowsing.enabled' && this._telemetry) {
                        this._telemetry.safebrowsing = value === true;
                        this._paintTelemetry();
                    }
                    if (!result.ok)
                        row.subtitle = result.stderr.trim() || item.subtitle;
                    this._refreshStatus();
                });
            });
            group.add(row);
            rows.push({item, row});
        }
        page.add(group);
        this._certificate = new CertificateView({
            toast: text => this._toast(text),
            after: (ms, callback) => this._after(ms, callback),
            recheck: () => this._refreshCertificate(),
        });
        page.add(this._certificate.group);
        let privacy = new Adw.PreferencesGroup({title: 'Privacy', description: 'These statistics go from AdGuard CLI to AdGuard. This extension receives none of them and collects nothing about you. Off unless you turn it on. Neither proxy.yaml nor the CLI describes what is sent, so neither can this page.'});
        let statistics = new Adw.SwitchRow({title: PRIVACY_SETTING.title, subtitle: 'Reading proxy.yaml…', subtitle_lines: 3});
        this._telemetry = {row: statistics, on: null, safebrowsing: null};
        statistics.connect('notify::active', () => {
            if (statistics._adguardSyncing)
                return;
            statistics.sensitive = false;
            setConfig(PRIVACY_SETTING.key, statistics.active, (value, result) => {
                statistics.sensitive = true;
                statistics._adguardSyncing = true;
                statistics.active = value === true;
                statistics._adguardSyncing = false;
                this._telemetry.on = value === true;
                this._paintTelemetry();
                if (!result.ok)
                    statistics.subtitle = result.stderr.trim() || PRIVACY_SETTING.subtitle;
            });
        });
        privacy.add(statistics);
        this._schedulePageLoad(page, () => readConfig([...PROTECTION.map(item => item.key), PRIVACY_SETTING.key], values => {
            for (let {item, row} of rows) {
                row._adguardSyncing = true;
                row.active = values[item.key] === true;
                row._adguardSyncing = false;
            }
            statistics._adguardSyncing = true;
            statistics.sensitive = values[PRIVACY_SETTING.key] !== null;
            statistics.active = values[PRIVACY_SETTING.key] === true;
            statistics._adguardSyncing = false;
            this._telemetry.on = values[PRIVACY_SETTING.key] === true;
            this._telemetry.safebrowsing = values['safebrowsing.enabled'] === true;
            this._paintTelemetry();
        }));

        let integration = new Adw.PreferencesGroup({title: 'Browser integration', description: 'The browser extension talks to AdGuard through the native messaging host.'});
        let row = this._addActionRow(integration, 'Native messaging', 'Install the manifests used by AdGuard browser extensions.', this._actionButton('Install', 'web-browser-symbolic', () => this._runAction(['install-browser-integration'], row, 'Browser integration installed.')));
        page.add(integration);
        page.add(privacy);
    }

    _buildFiltersPage() {
        let page = this._pages.get('filters');
        this._addFilterSearch(page);
        let settings = new Adw.PreferencesGroup({title: 'Automatic filters', description: 'What AdGuard changes in this list on its own. Read from ~/.local/share/adguard-cli/proxy.yaml.'});
        page._adguardReveal = settings;
        let auto = new Adw.SwitchRow({title: 'Add filters for languages you browse in', subtitle: 'Adds catalogue filters for the languages of the pages you visit and for your system language, and switches them on, without asking. A list you switched off stays off, but a list you removed can come back.', subtitle_lines: 2});
        settings.add(auto);
        page.add(settings);
        auto.connect('notify::active', () => {
            if (auto._adguardSyncing)
                return;
            setConfig('auto_enable_language_filters', auto.active, () => this._refreshStatus());
        });
        this._schedulePageLoad(page, () => {
            readConfig(['auto_enable_language_filters'], values => {
                auto._adguardSyncing = true;
                auto.active = values.auto_enable_language_filters === true;
                auto._adguardSyncing = false;
            });
            this._refreshFilterCatalogue(page, 'http');
        });
    }

    _addFilterSearch(page) {
        let group = new Adw.PreferencesGroup();
        let entry = new Gtk.SearchEntry({placeholder_text: 'Search filter lists', hexpand: true});
        group.add(entry);
        page.add(group);
        page._adguardSearch = entry;
        page._adguardSections = [];
        page._adguardEmpty = new Adw.PreferencesGroup({visible: false});
        let empty = new Adw.ActionRow({title: 'No filter lists found', subtitle: 'No list matches that search. Try a shorter one.'});
        empty.add_css_class('dim-label');
        page._adguardEmpty.add(empty);
        entry.connect('search-changed', () => this._applyFilterSearch(page));
    }

    _applyFilterSearch(page) {
        let terms = page._adguardSearch.text.toLowerCase().split(/\s+/).filter(Boolean);
        let any = false;
        for (let section of page._adguardSections) {
            if (terms.length === 0) {
                section.rows.forEach(item => item.row.visible = true);
                section.extras.forEach(extra => extra.visible = true);
                section.group.visible = true;
                any = true;
                continue;
            }
            let matched = false;
            for (let item of section.rows) {
                let hit = terms.every(term => item.hay.includes(term));
                item.row.visible = hit;
                matched ||= hit;
            }
            section.extras.forEach(extra => extra.visible = false);
            section.group.visible = matched;
            any ||= matched;
        }
        page._adguardEmpty.visible = terms.length > 0 && !any && page._adguardSections.length > 0;
    }

    _toast(text) {
        this._window.add_toast(new Adw.Toast({title: text}));
    }

    _confirmFilterConsent(set, filter, callback) {
        if (filter.groupId !== 4) {
            callback(true);
            return;
        }
        let name = filter.name || filter.title || `filter ${filter.id}`;
        let body = set === 'dns'
            ? `This list is not an annoyance filter, but AdGuard asks for this agreement before enabling it.\n\n${FILTER_CONSENT}`
            : FILTER_CONSENT;
        let dialog = new Adw.MessageDialog({
            transient_for: this._window,
            heading: `Enable ${name}?`,
            body,
        });
        dialog.add_response('cancel', 'Cancel');
        dialog.add_response('accept', 'I agree');
        dialog.set_response_appearance('accept', Adw.ResponseAppearance.SUGGESTED);
        dialog.set_default_response('cancel');
        dialog.connect('response', (_dialog, response) => callback(response === 'accept'));
        dialog.present();
    }

    _filterAction(set, action, id) {
        return [...filterSpec(set).args, action, String(id)];
    }

    _refreshFilterCatalogue(page, set) {
        for (let group of page._adguardDyn || [])
            page.remove(group);
        if (page._adguardEmptyAdded)
            page.remove(page._adguardEmpty);
        page._adguardEmptyAdded = false;
        page._adguardDyn = [];
        page._adguardSections = [];
        page._adguardRows = new Map();
        let token = page._adguardToken = (page._adguardToken || 0) + 1;
        let dns = set === 'dns';

        let loading = new Adw.PreferencesGroup();
        loading.add(new Adw.ActionRow({title: 'Loading filter catalogue...'}));
        page.add(loading);
        page._adguardDyn.push(loading);

        let addSection = (group, rows = [], extras = []) => {
            page.add(group);
            page._adguardDyn.push(group);
            page._adguardSections.push({group, rows, extras});
        };

        readCatalogue(set, catalogue => {
            if (page._adguardToken !== token)
                return;
            page.remove(loading);
            page._adguardDyn = page._adguardDyn.filter(group => group !== loading);
            if (!catalogue.ok) {
                let group = new Adw.PreferencesGroup({title: 'Filters unavailable', description: catalogue.error || 'Run adguard-cli configure first.'});
                addSection(group);
                return;
            }
            let home = GLib.get_home_dir();
            let short = path => path?.startsWith(home) ? `~${path.slice(home.length)}` : path;
            let filters = catalogue.filters || [];

            if (!dns && catalogue.userRules) {
                let group = new Adw.PreferencesGroup({title: 'Your rules'});
                let count = catalogue.rulesCount;
                let path = short(catalogue.rulesPath);
                let subtitle = count === 0 ? `No rules yet — edit ${path}` : count > 0 ? `${count} ${count === 1 ? 'rule' : 'rules'} in ${path}` : `Edit ${path} to add your own rules`;
                let row = this._filterRow(page, set, {...catalogue.userRules, name: 'User rules', description: subtitle});
                let edit = new Gtk.Button({label: 'Edit', valign: Gtk.Align.CENTER});
                edit.add_css_class('suggested-action');
                edit.connect('clicked', () => this._openRulesEditor(catalogue.rulesPath, 'Your HTTP rules', () => this._refreshFilterCatalogue(page, set)));
                row.add_suffix(edit);
                group.add(row);
                addSection(group, [{row, hay: 'your rules user rules'}]);
            }

            let customGroup = new Adw.PreferencesGroup({title: 'Custom filters', description: 'Lists that are not in AdGuard\'s catalogue. Add only ones you trust: a link that does not return a filter list is still added, holding no rules.'});
            let entry = new Adw.EntryRow({title: 'Add a filter list by URL', show_apply_button: true});
            let spinner = new Gtk.Spinner({visible: false});
            entry.add_suffix(spinner);
            entry.connect('apply', () => {
                let url = entry.text.trim();
                if (!url)
                    return;
                entry.sensitive = false;
                spinner.visible = true;
                spinner.start();
                runCli([...filterSpec(set).args, 'install', url], result => {
                    entry.sensitive = true;
                    spinner.stop();
                    spinner.visible = false;
                    if (result.ok) {
                        this._toast('Filter list added');
                        this._refreshFilterCatalogue(page, set);
                    } else
                        this._toast(result.stderr.trim() || result.stdout.trim() || 'AdGuard could not install the list');
                });
            });
            customGroup.add(entry);
            let customRows = [];
            for (let filter of filters.filter(item => item.custom)) {
                let row = this._filterRow(page, set, filter);
                let name = this._filterName(filter);
                let remove = new Gtk.Button({icon_name: 'user-trash-symbolic', valign: Gtk.Align.CENTER, tooltip_text: 'Remove this list'});
                remove.add_css_class('flat');
                remove.add_css_class('destructive-action');
                remove.connect('clicked', () => this._confirm(`Remove ${name}?`, 'The list is deleted from AdGuard. The only way back is to add its address again.', 'Remove', () => {
                    row.sensitive = false;
                    runCli(this._filterAction(set, 'remove', filter.id), result => {
                        if (!result.ok) {
                            row.sensitive = true;
                            this._toast(result.stderr.trim() || result.stdout.trim() || `Could not remove ${name}`);
                            return;
                        }
                        this._toast(`Removed ${name}`);
                        this._refreshFilterCatalogue(page, set);
                    });
                }));
                row.add_suffix(remove);
                customGroup.add(row);
                customRows.push({row, hay: this._filterHaystack(filter, 'Custom filters')});
            }
            addSection(customGroup, customRows, [entry]);

            let categories = new Map();
            for (let filter of filters.filter(item => !item.custom)) {
                let name = filter.group || 'AdGuard';
                if (!categories.has(name))
                    categories.set(name, {group: new Adw.PreferencesGroup({title: GLib.markup_escape_text(name, -1)}), rows: []});
                let category = categories.get(name);
                let row = this._filterRow(page, set, filter);
                category.group.add(row);
                category.rows.push({row, hay: this._filterHaystack(filter, name)});
            }
            for (let {group, rows} of categories.values())
                addSection(group, rows);
            page.add(page._adguardEmpty);
            page._adguardEmptyAdded = true;
            this._applyFilterSearch(page);
        });
    }

    _filterName(filter) {
        return filter.name || filter.title || filter.url || `Filter ${filter.id}`;
    }

    _filterHaystack(filter, group) {
        return [this._filterName(filter), filter.title, filter.description, filter.url, group].filter(Boolean).join(' ').toLowerCase();
    }

    _filterRow(page, set, filter) {
        let name = this._filterName(filter);
        let row = new Adw.SwitchRow();
        row.use_markup = false;
        row.title = name;
        if (filter.description) {
            row.subtitle = filter.description;
            row.subtitle_lines = 2;
        }
        row.active = !!filter.enabled;
        page._adguardRows.set(filter.id, {row, filter});
        let setActive = value => {
            row._sync = true;
            row.active = value;
            row._sync = false;
        };
        row.connect('notify::active', () => {
            if (row._sync)
                return;
            let want = row.active;
            let run = () => {
                row.sensitive = false;
                let command = want ? (filter.installed ? 'enable' : 'add') : 'disable';
                let args = this._filterAction(set, command, filter.id);
                let done = result => {
                    row.sensitive = true;
                    if (!result.ok) {
                        this._toast(result.stderr.trim() || result.stdout.trim() || `Could not change ${name}`);
                        setActive(!want);
                        return;
                    }
                    readCatalogue(set, catalogue => {
                        if (!catalogue.ok || page._adguardRows.get(filter.id)?.row !== row)
                            return;
                        for (let fresh of [...(catalogue.filters || []), ...(catalogue.userRules ? [catalogue.userRules] : [])]) {
                            let entry = page._adguardRows.get(fresh.id);
                            if (!entry)
                                continue;
                            entry.filter.enabled = fresh.enabled;
                            entry.filter.installed = fresh.installed;
                            entry.row._sync = true;
                            entry.row.active = fresh.enabled;
                            entry.row._sync = false;
                        }
                    });
                    runCli(['status'], status => {
                        if (parseStatus(status.stdout).running === true)
                            this._toast('Restart the proxy to apply this change');
                    });
                };
                if (want)
                    runCliWithInput(args, 'yes\n', done);
                else
                    runCli(args, done);
            };
            if (want)
                this._confirmFilterConsent(set, filter, accepted => accepted ? run() : setActive(false));
            else
                run();
        });
        return row;
    }

    _openRulesEditor(path, title, saved) {
        let file = Gio.File.new_for_path(path);
        let original = '';
        try {
            let [ok, bytes] = file.load_contents(null);
            if (ok)
                original = new TextDecoder().decode(bytes);
        } catch (error) {
            if (!error.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.NOT_FOUND)) {
                this._toast(`Could not open ${path}: ${error.message}`);
                return;
            }
        }

        let dialog = new Gtk.Window({
            title,
            transient_for: this._window,
            modal: true,
            default_width: 640,
            default_height: 520,
        });
        let root = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 8});
        let header = new Gtk.HeaderBar();
        let cancel = new Gtk.Button({label: 'Cancel'});
        let save = new Gtk.Button({label: 'Save', sensitive: false});
        save.add_css_class('suggested-action');
        header.pack_start(cancel);
        header.pack_end(save);
        root.append(header);

        let buffer = new Gtk.TextBuffer();
        buffer.set_text(original, -1);
        let text = new Gtk.TextView({
            buffer,
            monospace: true,
            wrap_mode: Gtk.WrapMode.WORD_CHAR,
            top_margin: 12,
            bottom_margin: 12,
            left_margin: 12,
            right_margin: 12,
            vexpand: true,
        });
        let scroller = new Gtk.ScrolledWindow({child: text, vexpand: true, hscrollbar_policy: Gtk.PolicyType.NEVER});
        root.append(scroller);
        let footer = new Gtk.Box({orientation: Gtk.Orientation.HORIZONTAL, spacing: 12, margin_top: 6, margin_bottom: 10, margin_start: 12, margin_end: 12});
        let hint = new Gtk.Label({label: 'One rule per line. Lines starting with ! are comments.', xalign: 0, wrap: true, hexpand: true});
        hint.add_css_class('dim-label');
        hint.add_css_class('caption');
        let count = new Gtk.Label({xalign: 1});
        count.add_css_class('dim-label');
        count.add_css_class('caption');
        footer.append(hint);
        footer.append(count);
        root.append(footer);
        dialog.set_child(root);

        let contents = () => {
            let [start, end] = buffer.get_bounds();
            return buffer.get_text(start, end, false);
        };
        let countRules = value => value.split('\n').filter(line => {
            let trimmed = line.trim();
            return trimmed.length > 0 && !trimmed.startsWith('!') && !trimmed.startsWith('#');
        }).length;
        let paint = value => {
            let n = countRules(value);
            count.label = `${n} ${n === 1 ? 'rule' : 'rules'} · ${path}`;
        };
        paint(original);

        let dirty = false;
        buffer.connect('changed', () => {
            let value = contents();
            dirty = value !== original;
            save.sensitive = dirty;
            paint(value);
        });
        let forceClose = false;
        dialog.connect('close-request', () => {
            if (!dirty || forceClose)
                return false;
            this._confirm('Discard unsaved rules?', 'The changes in the editor have not been saved.', 'Discard', () => {
                forceClose = true;
                dialog.close();
            });
            return true;
        });
        cancel.connect('clicked', () => dialog.close());
        save.connect('clicked', () => {
            let value = contents();
            if (value && !value.endsWith('\n'))
                value += '\n';
            try {
                file.replace_contents(new TextEncoder().encode(value), null, false, Gio.FileCreateFlags.REPLACE_DESTINATION, null);
                dirty = false;
                saved?.();
                dialog.close();
            } catch (error) {
                hint.label = `Not saved: ${error.message}`;
                hint.remove_css_class('dim-label');
                hint.add_css_class('error');
            }
        });
        dialog.present();
    }

    _buildDnsPage() {
        let page = this._pages.get('dns');
        this._addFilterSearch(page);
        let filtering = new Adw.PreferencesGroup({title: 'DNS filtering', description: 'The local DNS proxy always listens on 127.0.0.1, whatever the proxy\'s listen address is set to. A change takes effect when the proxy restarts.'});
        page._adguardReveal = filtering;
        let mode = new Adw.ComboRow({title: 'Local DNS proxy', subtitle: 'Disabled, automatic port, or a fixed port', model: new Gtk.StringList({strings: ['Disabled', 'Automatic port', 'Fixed port']})});
        let port = new Adw.SpinRow({title: 'Port', subtitle: 'The fixed port used by the local DNS proxy', adjustment: new Gtk.Adjustment({lower: 1, upper: 65535, step_increment: 1, page_increment: 10, value: 5353})});
        filtering.add(mode);
        filtering.add(port);
        page.add(filtering);
        mode.connect('notify::selected', () => {
            if (mode._adguardSyncing)
                return;
            let value = mode.selected === 0 ? -1 : mode.selected === 1 ? 0 : Math.round(port.value);
            setConfig('dns_filtering.listen_port', value, () => this._refreshStatus());
        });
        port.connect('notify::value', () => {
            if (!port._adguardSyncing && mode.selected === 2)
                setConfig('dns_filtering.listen_port', Math.round(port.value), () => this._refreshStatus());
        });

        let servers = new Adw.PreferencesGroup({title: 'DNS servers', description: '`default` uses the system resolver. Several servers may be given, separated by spaces.'});
        let serverRows = [];
        for (let spec of [
            ['dns_filtering.upstream', 'Upstream', 'An address or encrypted DNS URL'],
            ['dns_filtering.fallbacks', 'Fallbacks', 'Used when the upstream fails'],
            ['dns_filtering.bootstraps', 'Bootstraps', 'IP addresses used to resolve encrypted upstream names'],
        ]) {
            let row = new Adw.EntryRow({title: spec[1], text: ''});
            row.set_tooltip_text(spec[2]);
            row.connect('activate', () => setConfig(spec[0], row.text, () => this._refreshStatus()));
            servers.add(row);
            serverRows.push({key: spec[0], row});
        }
        page.add(servers);

        let rules = new Adw.PreferencesGroup({title: 'Your DNS rules'});
        let userRules = new Adw.SwitchRow({title: 'Use my own DNS rules', subtitle: 'Reading ~/.local/share/adguard-cli/dns_user.txt'});
        let editDnsRules = new Gtk.Button({label: 'Edit', valign: Gtk.Align.CENTER});
        editDnsRules.add_css_class('suggested-action');
        editDnsRules.connect('clicked', () => this._openRulesEditor(
            GLib.build_filenamev([adguardDataDir(), 'dns_user.txt']),
            'Your DNS rules',
            () => this._refreshFilterCatalogue(page, 'dns'),
        ));
        userRules.add_suffix(editDnsRules);
        rules.add(userRules);
        page.add(rules);
        userRules.connect('notify::active', () => {
            if (userRules._adguardSyncing)
                return;
            runCli(['config', 'show', 'dns_filtering'], current => {
                let present = current.ok && current.stdout.includes('dns_user.txt');
                if (present === userRules.active)
                    return;
                let command = userRules.active ? 'list-add' : 'list-remove';
                runCli(['config', command, 'dns_filtering.filters', 'dns_user.txt'], () => this._refreshStatus());
            });
        });

        let compatibility = new Adw.PreferencesGroup({title: 'Browser compatibility', description: 'Most browsers notice HTTPS filtering and turn Encrypted Client Hello off by themselves. Only reach for this if one does not.'});
        let blockEch = new Adw.SwitchRow({title: 'Block Encrypted Client Hello', subtitle: 'Browsers may use Encrypted Client Hello'});
        compatibility.add(blockEch);
        page.add(compatibility);
        blockEch.connect('notify::active', () => {
            if (!blockEch._adguardSyncing)
                setConfig('dns_filtering.block_ech', blockEch.active, () => this._refreshStatus());
        });

        this._schedulePageLoad(page, () => {
            readConfig(['dns_filtering.listen_port', 'dns_filtering.block_ech', ...serverRows.map(item => item.key)], values => {
                let value = Number(values['dns_filtering.listen_port']);
                mode._adguardSyncing = true;
                port._adguardSyncing = true;
                if (value < 0)
                    mode.selected = 0;
                else if (value === 0)
                    mode.selected = 1;
                else {
                    mode.selected = 2;
                    port.value = value;
                }
                mode._adguardSyncing = false;
                port._adguardSyncing = false;
                blockEch._adguardSyncing = true;
                blockEch.active = values['dns_filtering.block_ech'] === true;
                blockEch._adguardSyncing = false;
                for (let item of serverRows)
                    item.row.text = values[item.key] ?? '';
            });
            runCli(['config', 'show', 'dns_filtering'], result => {
                userRules._adguardSyncing = true;
                userRules.active = result.ok && result.stdout.includes('dns_user.txt');
                userRules._adguardSyncing = false;
            });
            this._refreshFilterCatalogue(page, 'dns');
        });
    }

    _buildSettingsPage(page, groups) {
        let controls = [];
        for (let definition of groups) {
            let group = new Adw.PreferencesGroup({title: definition.title});
            if (definition.description)
                group.description = definition.description;
            for (let setting of definition.settings) {
                let control = this._buildSettingControl(group, setting);
                controls.push({setting, control});
            }
            page.add(group);
        }
        this._schedulePageLoad(page, () => readConfig(settingKeys(groups), values => {
            for (let {setting, control} of controls)
                this._paintSetting(setting, control, values[setting.key]);
        }));
    }

    _buildSettingControl(group, setting) {
        let row;
        if (setting.type === 'switch') {
            row = new Adw.SwitchRow({title: setting.title, subtitle: setting.description});
            row.connect('notify::active', () => {
                if (!row._adguardSyncing)
                    this._writeSetting(setting, row, row.active);
            });
        } else if (setting.type === 'choice') {
            row = new Adw.ComboRow({title: setting.title, subtitle: setting.description, model: new Gtk.StringList({strings: setting.options})});
            row.connect('notify::selected', () => {
                if (!row._adguardSyncing)
                    this._writeSetting(setting, row, setting.options[row.selected]);
            });
        } else if (setting.type === 'number') {
            row = new Adw.SpinRow({title: setting.title, subtitle: setting.description, adjustment: new Gtk.Adjustment({lower: setting.min, upper: setting.max, step_increment: 1, page_increment: 10, value: setting.min})});
            row.connect('notify::value', () => {
                if (!row._adguardSyncing)
                    this._writeSetting(setting, row, Math.round(row.value));
            });
        } else if (setting.type === 'folder') {
            row = new Adw.ActionRow({title: setting.title, subtitle: setting.description});
            let choose = new Gtk.Button({label: 'Choose', icon_name: 'folder-open-symbolic', valign: Gtk.Align.CENTER});
            let apply = new Gtk.Button({label: 'Apply', icon_name: 'object-select-symbolic', valign: Gtk.Align.CENTER, sensitive: false});
            choose.connect('clicked', () => {
                let dialog = new Gtk.FileDialog({title: 'Choose a folder'});
                dialog.select_folder(this._window, null, (source, result) => {
                    try {
                        let folder = source.select_folder_finish(result);
                        let path = folder?.get_path();
                        if (!path)
                            return;
                        row._adguardPendingFolder = path;
                        row.subtitle = path;
                        apply.sensitive = true;
                    } catch (error) {
                        console.debug(`[AdGuard CLI] Folder selection cancelled: ${error}`);
                    }
                });
            });
            apply.connect('clicked', () => {
                if (row._adguardPendingFolder)
                    this._writeFolderSetting(setting, row, choose, apply);
            });
            row.add_suffix(choose);
            row.add_suffix(apply);
        } else {
            row = setting.type === 'secret' ? new Adw.PasswordEntryRow({title: setting.title}) : new Adw.EntryRow({title: setting.title});
            row.subtitle = setting.description;
            row.connect('activate', () => this._writeSetting(setting, row, row.text));
        }
        group.add(row);
        return row;
    }

    _paintSetting(setting, row, value) {
        row._adguardSyncing = true;
        if (value === null || value === undefined) {
            row.sensitive = false;
            row.subtitle = `${setting.description} (unavailable)`;
        } else if (setting.type === 'switch') {
            row.active = value === true;
        } else if (setting.type === 'choice') {
            let index = setting.options.findIndex(option => option.toLowerCase() === String(value).toLowerCase());
            row.selected = index >= 0 ? index : 0;
        } else if (setting.type === 'number') {
            let number = Number(value);
            if (Number.isFinite(number))
                row.value = Math.max(setting.min, Math.min(setting.max, number));
        } else if (setting.type === 'folder') {
            row._adguardFolderValue = String(value);
            row.subtitle = String(value);
        } else {
            row.text = setting.type === 'nullable' && String(value) === 'null' ? '' : String(value);
        }
        row._adguardSyncing = false;
    }

    _writeSetting(setting, row, value) {
        row.sensitive = false;
        let written = setting.type === 'nullable' && String(value).trim() === '' ? 'null' : value;
        setConfig(setting.key, written, (readBack, result) => {
            row.sensitive = true;
            this._refreshActivityView(true);
            if (result.ok)
                this._paintSetting(setting, row, readBack);
            else
                row.subtitle = `${setting.description} (${result.stderr.trim() || 'write failed'})`;
            this._refreshStatus();
        });
    }

    _writeFolderSetting(setting, row, choose, apply) {
        let path = row._adguardPendingFolder;
        row.sensitive = false;
        setConfig(setting.key, path, (readBack, result) => {
            row.sensitive = true;
            this._refreshActivityView(true);
            if (result.ok) {
                row._adguardPendingFolder = null;
                apply.sensitive = false;
                this._paintSetting(setting, row, readBack);
            } else {
                row.subtitle = result.stderr.trim() || 'The folder could not be applied.';
                choose.sensitive = true;
                apply.sensitive = true;
            }
            this._refreshStatus();
        });
    }

    _buildExtensionsPage() {
        let page = this._pages.get('extensions');
        let installGroup = new Adw.PreferencesGroup({title: 'Add an extension', description: 'AdGuard fetches userscripts over the web, so this takes an http or https address ending in .user.js — a file on this computer cannot be installed.'});
        let url = new Adw.EntryRow({show_apply_button: true});
        url.use_markup = false;
        url.title = 'Userscript URL';
        let spinner = new Gtk.Spinner({visible: false});
        url.add_suffix(spinner);
        url.connect('apply', () => {
            let address = url.text.trim();
            if (!address)
                return;
            if (!/^https?:\/\//i.test(address)) {
                this._toast('Use an http or https address ending in .user.js');
                return;
            }
            url.sensitive = false;
            spinner.visible = true;
            spinner.start();
            runCli(['userscripts', 'install', address], result => {
                url.sensitive = true;
                spinner.stop();
                spinner.visible = false;
                if (result.ok) {
                    url.text = '';
                    this._toast('Userscript added');
                    this._refreshUserscripts(page);
                } else
                    this._toast(result.stderr.trim() || result.stdout.trim() || 'AdGuard could not install the userscript');
            });
        });
        installGroup.add(url);
        page.add(installGroup);

        let browserGroup = new Adw.PreferencesGroup({
            title: 'From your browser',
            description: 'With this added, Install buttons on supported userscript sites can send scripts to AdGuard instead of opening them as text.',
        });
        let browserRow = new Adw.ActionRow({
            title: 'Install from your browser',
            subtitle: 'Adds the AdGuard browser-install links. Each script still asks for confirmation before it is added.',
            subtitle_lines: 2,
        });
        let installBrowser = new Gtk.Button({label: 'Add', valign: Gtk.Align.CENTER});
        installBrowser.add_css_class('suggested-action');
        installBrowser.connect('clicked', () => {
            installBrowser.sensitive = false;
            let action = page._adguardBrowserAction || (done => done({
                ok: false,
                message: 'Browser integration is not ready',
                stdout: '',
                stderr: '',
            }));
            action(result => {
                installBrowser.sensitive = true;
                if (result.ok)
                    this._toast(result.message || 'Browser integration updated');
                else
                    this._toast(result.stderr.trim() || result.stdout.trim() || 'Could not install browser integration');
                this._refreshUserscripts(page);
            });
        });
        browserRow.add_suffix(installBrowser);
        browserGroup.add(browserRow);
        page._adguardBrowserGroup = browserGroup;
        page._adguardBrowserRow = browserRow;
        page._adguardBrowserButton = installBrowser;
        page.add(browserGroup);

        let autoGroup = new Adw.PreferencesGroup();
        let autoUpdate = new Adw.SwitchRow({
            title: 'Update userscripts automatically',
            subtitle: 'After each AdGuard data check, about once a day. AdGuard controls which scripts are refreshed.',
            active: userscriptAutoUpdate(),
        });
        autoGroup.add(autoUpdate);
        page.add(autoGroup);
        autoUpdate.connect('notify::active', () => {
            if (autoUpdate._syncing)
                return;
            try {
                setUserscriptAutoUpdate(autoUpdate.active);
            } catch (error) {
                autoUpdate._syncing = true;
                autoUpdate.active = !autoUpdate.active;
                autoUpdate._syncing = false;
                this._toast(`Could not save the setting: ${error.message}`);
                return;
            }
            if (autoUpdate.active) {
                this._runSafeDataUpdate(result => {
                    if (!result.ok)
                        this._toast(result.message || result.stderr.trim() || 'Automatic update failed');
                    this._refreshUserscripts(page);
                });
            }
        });

        this._schedulePageLoad(page, () => this._refreshUserscripts(page));
    }

    _userscriptMeta(id) {
        try {
            let file = Gio.File.new_for_path(GLib.build_filenamev([GLib.get_home_dir(), '.local', 'share', 'adguard-cli', 'userscripts', `${id}.meta.json`]));
            let [ok, bytes] = file.load_contents(null);
            return ok ? JSON.parse(new TextDecoder().decode(bytes)) : {};
        } catch (error) {
            return {};
        }
    }

    _refreshUserscripts(page) {
        if (page._adguardRecommendedGroup)
            page.remove(page._adguardRecommendedGroup);
        if (page._adguardInstalledGroup)
            page.remove(page._adguardInstalledGroup);
        page._adguardRecommendedGroup = null;
        page._adguardInstalledGroup = null;

        runCli(['userscripts', 'list'], result => {
            let scripts = result.ok ? parseUserscripts(result.stdout) : [];
            let installed = new Set(scripts.map(script => script.id));
            let browserScript = scripts.find(script => script.id === 'adguard-ui-install-links');
            let browserGroup = page._adguardBrowserGroup;
            let browserRow = page._adguardBrowserRow;
            let browserButton = page._adguardBrowserButton;
            if (browserGroup && browserRow && browserButton) {
                if (!browserScript) {
                    browserGroup.visible = true;
                    browserRow.subtitle = 'Adds the AdGuard browser-install links. Each script still asks for confirmation before it is added.';
                    browserButton.label = 'Add';
                    page._adguardBrowserAction = done => runCli(['install-browser-integration'], integration => {
                        if (!integration.ok) {
                            done(integration);
                            return;
                        }
                        runCli(['userscripts', 'install', 'https://raw.githubusercontent.com/dominik-najberg/AdGuard-UI-Linux/main/data/userscripts/adguard-ui-install-links.user.js'], installedResult => {
                            done(installedResult.ok
                                ? {...installedResult, message: 'Browser integration installed'}
                                : installedResult);
                        });
                    });
                } else if (browserScript.enabled) {
                    browserGroup.visible = false;
                    page._adguardBrowserAction = null;
                } else {
                    browserGroup.visible = true;
                    browserRow.subtitle = 'AdGuard UI install links is switched off. Turn it on to send browser install links here.';
                    browserButton.label = 'Turn on';
                    page._adguardBrowserAction = done => runCli(['userscripts', 'enable', browserScript.id], done);
                }
            }
            let recommended = new Adw.PreferencesGroup({title: 'From AdGuard', description: 'AdGuard\'s own userscripts, which its Windows and Mac applications come with. AdGuard CLI ships only AdGuard Extra, so the rest are fetched on request.'});
            let offered = 0;
            for (let script of RECOMMENDED_USERSCRIPTS) {
                if (installed.has(script.id))
                    continue;
                offered++;
                let row = new Adw.ActionRow({subtitle_lines: 2});
                row.use_markup = false;
                row.title = script.title;
                row.subtitle = script.enabled ? script.subtitle : `${script.subtitle.replace(/\.$/, '')} — added switched off, as AdGuard ships it`;
                let add = new Gtk.Button({label: 'Add', valign: Gtk.Align.CENTER});
                add.add_css_class('suggested-action');
                add.connect('clicked', () => {
                    row.sensitive = false;
                    runCli(['userscripts', 'install', script.url], installResult => {
                        if (!installResult.ok) {
                            row.sensitive = true;
                            this._toast(installResult.stderr.trim() || installResult.stdout.trim() || `Could not add ${script.title}`);
                            return;
                        }
                        this._toast(`Added ${script.title}`);
                        if (!script.enabled)
                            runCli(['userscripts', 'disable', script.id], () => this._refreshUserscripts(page));
                        else
                            this._refreshUserscripts(page);
                    });
                });
                row.add_suffix(add);
                recommended.add(row);
            }
            if (offered > 0) {
                page._adguardRecommendedGroup = recommended;
                page.add(recommended);
            }

            let installedGroup = new Adw.PreferencesGroup();
            page._adguardInstalledGroup = installedGroup;
            if (!result.ok) {
                installedGroup.title = 'Extensions unavailable';
                installedGroup.description = result.stderr.trim() || 'Run adguard-cli configure first.';
            } else if (scripts.length === 0) {
                let empty = new Adw.ActionRow({title: 'No userscripts installed', subtitle: 'Add one above to extend what AdGuard does on the pages you visit.'});
                installedGroup.add(empty);
            } else {
                installedGroup.title = 'Installed';
                installedGroup.description = 'Userscripts run inside the pages you visit. AdGuard injects the ones switched on here.';
                let checkRow = new Adw.ActionRow({
                    title: 'Check for userscript updates',
                    subtitle: 'Refreshes installed userscripts and protection data now.',
                });
                let checked = new Gtk.Label({label: '', valign: Gtk.Align.CENTER});
                checked.add_css_class('dim-label');
                let check = new Gtk.Button({label: 'Check now', valign: Gtk.Align.CENTER});
                check.add_css_class('suggested-action');
                check.connect('clicked', () => {
                    check.sensitive = false;
                    check.label = 'Checking…';
                    this._runSafeDataUpdate(updateResult => {
                        check.sensitive = true;
                        check.label = 'Check now';
                        checked.label = `Checked at ${GLib.DateTime.new_now_local().format('%H:%M')}`;
                        if (!updateResult.ok)
                            this._toast(updateResult.message || updateResult.stderr.trim() || 'Userscript update failed');
                        else
                            this._toast('Userscript update finished');
                        this._refreshUserscripts(page);
                    });
                });
                checkRow.add_suffix(checked);
                checkRow.add_suffix(check);
                installedGroup.add(checkRow);
                for (let script of scripts) {
                    let meta = this._userscriptMeta(script.id);
                    let description = (meta.description || '').trim();
                    let subtitle = meta.version && description ? `${meta.version} — ${description}` : meta.version ? `Version ${meta.version}` : description || 'No description';
                    let row = new Adw.SwitchRow({subtitle_lines: 2});
                    row.use_markup = false;
                    row.title = script.title;
                    row.subtitle = subtitle;
                    row._adguardSyncing = true;
                    row.active = script.enabled;
                    row._adguardSyncing = false;
                    row.connect('notify::active', () => {
                        if (row._adguardSyncing)
                            return;
                        row.sensitive = false;
                        runCli(['userscripts', row.active ? 'enable' : 'disable', script.id], toggled => {
                            row.sensitive = true;
                            if (!toggled.ok)
                                this._toast(toggled.stderr.trim() || toggled.stdout.trim() || `Could not change ${script.title}`);
                            this._refreshUserscripts(page);
                        });
                    });
                    if (meta.homepageURL) {
                        let home = new Gtk.Button({icon_name: 'web-browser-symbolic', valign: Gtk.Align.CENTER, tooltip_text: 'Open the homepage'});
                        home.add_css_class('flat');
                        home.connect('clicked', () => Gio.AppInfo.launch_default_for_uri(meta.homepageURL, null));
                        row.add_suffix(home);
                    }
                    let remove = new Gtk.Button({icon_name: 'user-trash-symbolic', valign: Gtk.Align.CENTER, tooltip_text: 'Remove this userscript'});
                    remove.add_css_class('flat');
                    remove.add_css_class('destructive-action');
                    remove.connect('clicked', () => this._confirm('Remove this userscript?', `${script.title}\n\nIt will be deleted from AdGuard, not just switched off. To stop it running but keep it, switch it off instead.`, 'Remove', () => {
                        row.sensitive = false;
                        runCli(['userscripts', 'remove', script.id], removed => {
                            if (!removed.ok)
                                this._toast(removed.stderr.trim() || removed.stdout.trim() || `Could not remove ${script.title}`);
                            else
                                this._toast(`Removed ${script.title}`);
                            this._refreshUserscripts(page);
                        });
                    }));
                    row.add_suffix(remove);
                    installedGroup.add(row);
                }
            }
            page.add(installedGroup);
        });
    }

    _buildBackupGroup(page) {
        let group = new Adw.PreferencesGroup({title: 'Backup and restore', description: 'The backup holds your settings, custom rules and HTTP filter list. DNS filter choices and DNS user rules are not part of AdGuard\'s export.'});
        let choose = (title, action, done) => {
            let dialog = new Gtk.FileDialog({title});
            let handler = (source, result) => {
                try {
                    done(action === 'open' ? source.open_finish(result) : source.select_folder_finish(result));
                } catch (_e) {
                    // dialog dismissed
                }
            };
            if (action === 'open')
                dialog.open(this._window, null, handler);
            else
                dialog.select_folder(this._window, null, handler);
        };
        let exportRow = this._addActionRow(group, 'Export settings', 'Choose a folder to write the backup into.', this._actionButton('Export...', 'document-save-symbolic', () => {
            choose('Export settings to folder', 'folder', folder => {
                let path = GLib.build_filenamev([folder.get_path(), 'adguard-settings.zip']);
                this._runAction(['export-settings', '-o', path], exportRow, `Exported to ${path}`);
            });
        }));
        let restoreRow = this._addActionRow(group, 'Restore settings', 'Replaces your settings with a backup made here.', this._actionButton('Restore...', 'document-open-symbolic', () => {
            choose('Choose a settings backup', 'open', file => this._runAction(['import-settings', '-i', file.get_path()], restoreRow, 'Settings restored.'));
        }));
        page.add(group);
    }

    _buildDiagnosticsPage() {
        let page = this._pages.get('diagnostics');
        let dataDir = adguardDataDir();
        let home = GLib.get_home_dir();
        let short = path => path.startsWith(home) ? `~${path.slice(home.length)}` : path;

        let header = new Adw.PreferencesGroup({title: 'Diagnostics', description: 'Every check this application makes, each on its own line. Read when you open this page — press refresh to read again.'});
        let saveButton = new Gtk.Button({label: 'Save…', valign: Gtk.Align.CENTER, sensitive: false, tooltip_text: 'Saved as a plain text file for a bug report — the same text Copy report puts on the clipboard. Your home folder is shortened to ~, and the file never includes your licence key or e-mail.'});
        let copyButton = new Gtk.Button({label: 'Copy report', valign: Gtk.Align.CENTER, sensitive: false, tooltip_text: 'Copied as plain text for a bug report. Your home folder is shortened to ~, and the report never includes your licence key or e-mail.'});
        let headerBox = new Gtk.Box({orientation: Gtk.Orientation.HORIZONTAL, spacing: 6, valign: Gtk.Align.CENTER});
        headerBox.append(saveButton);
        headerBox.append(copyButton);
        header.set_header_suffix(headerBox);
        copyButton.connect('clicked', () => copyReport());
        saveButton.connect('clicked', () => saveReport());
        page.add(header);

        let siteEntry = new Adw.EntryRow();
        siteEntry.use_markup = false;
        siteEntry.title = 'Site, or a page\'s address';
        let siteButton = new Gtk.Button({label: 'Check', valign: Gtk.Align.CENTER});
        siteButton.add_css_class('suggested-action');
        siteEntry.add_suffix(siteButton);
        let SITE_INTRO = 'Name a site that does not load, or loads with ads, to check it from end to end: its name and a connection, what AdGuard\'s log says happened to it and which rules decided it, HTTPS and HTTP/3. It looks the name up and opens one connection to it, and changes nothing.';
        let siteGroup = new Adw.PreferencesGroup({title: 'Check a Website', description: SITE_INTRO});
        siteGroup.add(siteEntry);
        page.add(siteGroup);

        let sitePanel = new Adw.PreferencesGroup({visible: false});
        sitePanel.add_css_class('adguard-site-results');
        let siteBox = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 18});
        let siteHeading = new Gtk.Label({xalign: 0, wrap: true, hexpand: true});
        siteHeading.add_css_class('heading');
        let siteSummary = new Gtk.Label({xalign: 0, wrap: true});
        siteSummary.add_css_class('dim-label');
        let siteTitles = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 4, hexpand: true});
        siteTitles.append(siteHeading);
        siteTitles.append(siteSummary);
        let siteClear = new Gtk.Button({label: 'Clear', valign: Gtk.Align.CENTER, tooltip_text: 'Remove this check\'s results and the site\'s name from the page'});
        let siteTop = new Gtk.Box({orientation: Gtk.Orientation.HORIZONTAL, spacing: 12});
        siteTop.append(siteTitles);
        siteTop.append(siteClear);
        siteBox.append(siteTop);
        sitePanel.add(siteBox);
        page.add(sitePanel);

        let machineHeading = new Adw.PreferencesGroup({visible: false});
        let machineTitle = new Gtk.Label({label: 'Checks on This Computer', xalign: 0, wrap: true});
        machineTitle.add_css_class('title-4');
        machineHeading.add(machineTitle);
        page.add(machineHeading);

        let makeGroup = (title, names) => {
            let group = new Adw.PreferencesGroup({title});
            let rows = {};
            for (let name of names) {
                let row = new Adw.ActionRow({title: name, subtitle: 'Reading...', subtitle_selectable: true});
                let mark = new Gtk.Image({icon_name: 'content-loading-symbolic', pixel_size: 16});
                row.add_prefix(mark);
                row._mark = mark;
                group.add(row);
                rows[name] = row;
            }
            page.add(group);
            return rows;
        };
        let setRow = (row, value, level) => {
            row._set = true;
            row._level = level;
            row.subtitle = value;
            row._mark.remove_css_class('success');
            row._mark.remove_css_class('error');
            row._mark.remove_css_class('warning');
            row._mark.icon_name = level === 'ok' ? 'object-select-symbolic' : level === 'problem' ? 'dialog-warning-symbolic' : level === 'unknown' ? 'dialog-question-symbolic' : 'content-loading-symbolic';
            if (level === 'ok')
                row._mark.add_css_class('success');
            else if (level === 'problem')
                row._mark.add_css_class('error');
            row._mark.opacity = level ? 1 : 0;
            summarise?.();
        };

        let cli = makeGroup('AdGuard CLI', ['Version', 'Binary', 'Configuration', 'License']);
        let proxy = makeGroup('Proxy', ['State', 'Mode', 'HTTP proxy', 'SOCKS5 proxy', 'Proxy process', 'Root helper process', 'Traffic']);
        let helper = makeGroup('Root helper', ['Setup', 'Path']);
        let dynamic = [];
        let makeDynamic = (title, note) => {
            let group = new Adw.PreferencesGroup({title});
            if (note)
                group.description = note;
            page.add(group);
            let section = {title, group, rows: {}, ready: false, shown: []};
            dynamic.push(section);
            return section;
        };
        let fillDynamic = (section, findings) => {
            for (let row of section.shown)
                section.group.remove(row);
            section.shown = [];
            section.rows = {};
            findings.forEach((item, index) => {
                let row = new Adw.ActionRow();
                row.use_markup = false;
                row.title = item.label;
                row.subtitle_selectable = true;
                let mark = new Gtk.Image({icon_name: 'content-loading-symbolic', pixel_size: 16});
                row.add_prefix(mark);
                row._mark = mark;
                section.group.add(row);
                section.shown.push(row);
                section.rows[`${item.label}\u0000${index}`] = row;
                setRow(row, item.fix ? `${item.value}\n${item.fix}` : item.value, item.level === 'fact' ? null : item.level);
                row._plain = item.value;
                if (item.target) {
                    row.activatable = true;
                    row.add_suffix(new Gtk.Image({icon_name: 'go-next-symbolic'}));
                    row.connect('activated', () => this._goto(item.target));
                }
            });
            section.ready = true;
            summarise();
        };
        let allRows = () => [cli, proxy, helper, ...dynamic.map(section => section.rows)].flatMap(rows => Object.values(rows));
        let summarise = () => {
            let rows = allRows();
            if (!rows.every(row => row._set) || !dynamic.every(section => section.ready))
                return;
            let problems = rows.filter(row => row._level === 'problem').length;
            let found = problems === 0 ? 'nothing wrong found' : problems === 1 ? '1 problem found' : `${problems} problems found`;
            let now = GLib.DateTime.new_now_local().format('%H:%M');
            header.description = `Read at ${now} — ${found}. Press refresh to read again.`;
            copyButton.sensitive = true;
            saveButton.sensitive = true;
        };

        let httpsSection = makeDynamic('HTTPS filtering', 'Checks the system trust store, and the stores Firefox profiles and Chromium-based browsers keep of their own — the places AdGuard\'s installer writes to, and the Flatpak and newer Firefox locations it does not know.');
        let browserSection = makeDynamic('Browser integration', null);
        let dnsSection = makeDynamic('DNS', null);

        let report = () => {
            let lines = ['AdGuard CLI diagnostics'];
            for (let [title, rows] of [['AdGuard CLI', cli], ['Proxy', proxy], ['Root helper', helper], ...dynamic.map(section => [section.title, section.rows])]) {
                lines.push('', title);
                for (let row of Object.values(rows))
                    lines.push(`  ${row.title}: ${(row.subtitle || '').replace(/\n/g, ' ')}`);
            }
            return lines.join('\n');
        };
        let copyReport = () => {
            this._window.get_clipboard().set(report());
            this._toast('Report copied');
        };
        let saveReport = () => {
            let dialog = new Gtk.FileDialog({title: 'Save diagnostics report', initial_name: 'adguard-diagnostics.txt'});
            dialog.save(this._window, null, (source, result) => {
                try {
                    let file = source.save_finish(result);
                    file.replace_contents(new TextEncoder().encode(`${report()}\n`), null, false, Gio.FileCreateFlags.NONE, null);
                    this._toast('Report saved');
                } catch (error) {
                    if (!error.matches?.(Gtk.DialogError, Gtk.DialogError.DISMISSED))
                        this._toast(`Could not save the report: ${error.message}`);
                }
            });
        };

        let hostOf = input => {
            input = input.trim();
            if (!input)
                return null;
            try {
                let uri = GLib.Uri.parse(input.includes('://') ? input : `https://${input}`, GLib.UriFlags.NONE);
                let name = uri.get_host()?.toLowerCase().replace(/\.$/, '');
                return name && (name.includes('.') || name.includes(':')) ? name : null;
            } catch (_e) {
                return null;
            }
        };
        let exclusion = (name, list) => {
            for (let raw of list.split('\n')) {
                let line = raw.trim();
                if (!line || line.startsWith('!') || line.startsWith('#'))
                    continue;
                let entry = line.split('$')[0].trim().replace(/^"|"$/g, '').toLowerCase();
                if (!entry)
                    continue;
                let parts = entry.split('.');
                let labels = name.split('.');
                if (labels.length >= parts.length && labels.slice(labels.length - parts.length).every((label, index) => parts[index] === '*' || label === parts[index]))
                    return line;
            }
            return null;
        };
        let since = stamp => {
            let match = /^(\d\d)\.(\d\d)\.\d{4} (\d\d:\d\d)/.exec(stamp || '');
            if (!match)
                return '';
            let months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
            return ` since ${Number(match[1])} ${months[Number(match[2]) - 1]} ${match[3]}`;
        };
        let plural = count => count === 1 ? '' : 's';
        let fileLines = (path, name) => {
            try {
                let [ok, bytes] = GLib.file_get_contents(path);
                if (!ok)
                    return [];
                return new TextDecoder().decode(bytes).split('\n').map(line => line.trim()).filter(line => line && !line.startsWith('!') && !line.startsWith('#') && line.toLowerCase().includes(name)).slice(0, 3);
            } catch (_e) {
                return [];
            }
        };
        let ask = {
            cli: args => new Promise(resolve => runCli(args, resolve)),
            config: keys => new Promise(resolve => readConfig(keys, resolve)),
            catalogue: set => new Promise(resolve => readCatalogue(set, resolve)),
            activity: args => new Promise(resolve => runActivity(args, resolve)),
        };
        let lookup = async name => {
            try {
                let addresses = await new Promise((resolve, reject) => Gio.Resolver.get_default().lookup_by_name_async(name, null, (source, result) => {
                    try {
                        resolve(source.lookup_by_name_finish(result));
                    } catch (error) {
                        reject(error);
                    }
                }));
                return {ok: true, addresses};
            } catch (error) {
                return {ok: false, error: error.message};
            }
        };
        let connect = (address) => new Promise(resolve => {
            let client = new Gio.SocketClient({timeout: 5});
            client.connect_async(new Gio.InetSocketAddress({address, port: 443}), null, (source, result) => {
                try {
                    source.connect_finish(result).close(null);
                    resolve({ok: true});
                } catch (error) {
                    resolve({ok: false, error: error.message});
                }
            });
        });
        let find = (label, value, level, fix = null, target = null) => ({label, value, level, fix, target});

        let buildSite = (name, input) => {
            let {config, resolved, connected, seen, names, excluded, own, ownDns} = input;
            let dns = config['dns_filtering.enabled'];
            let blocked = list => list.length > 0 && list.every(address => address.get_is_any() || address.get_is_loopback());
            let shown = list => {
                let items = list.slice(0, 3).map(address => address.to_string());
                if (list.length > 3)
                    items.push(`${list.length - 3} more`);
                return items.join(', ');
            };
            let NO_ADDRESS = 'The name does not resolve. Check its spelling; a DNS filter set to answer that blocked names do not exist looks the same.';
            let sections = [];

            let machine = allRows().filter(row => row._level === 'problem').map(row => find(row.title, row.subtitle, 'problem'));
            if (machine.length === 0)
                machine.push(find('Protection', 'Nothing wrong found on this computer', 'ok'));
            sections.push({title: 'This computer', note: 'A problem here affects every site, so it comes first.', findings: machine});

            let lookups = [];
            if (!resolved.ok)
                lookups.push(find('Name lookup', `Failed: ${resolved.error}`, 'problem', NO_ADDRESS, dns === true ? 'dns' : null));
            else if (resolved.addresses.length === 0)
                lookups.push(find('Name lookup', 'No address came back', 'problem', NO_ADDRESS, dns === true ? 'dns' : null));
            else if (blocked(resolved.addresses))
                lookups.push(find('Name lookup', `Answered with ${shown(resolved.addresses)} — a blocked name, not a real address`, 'problem', dns === true ? 'A DNS filter or one of your DNS rules blocks this name. The DNS page lists both; an exception rule there (@@||name^) lets it through.' : 'AdGuard\'s DNS filtering is off, so something else answered with a block: another DNS filter, or the hosts file.', dns === true ? 'dns' : null));
            else
                lookups.push(find('Name lookup', shown(resolved.addresses), 'ok'));
            if (connected === null)
                lookups.push(find('Connection', 'Not tried — no address to try', 'unknown'));
            else if (connected.ok)
                lookups.push(find('Connection', 'Port 443 answered', 'ok'));
            else
                lookups.push(find('Connection', `Port 443 did not answer: ${connected.error}`, 'problem', 'The site, or the network between here and it, did not answer. A firewall or a site that is down looks the same from here.'));
            lookups.push(dns === true ? find('DNS filtering', 'On', 'fact') : dns === false ? find('DNS filtering', 'Off', 'fact') : find('DNS filtering', 'Could not be read', 'unknown'));
            for (let rule of ownDns)
                lookups.push(find('Your DNS rule', rule, 'fact', 'Your own DNS rules are on the DNS page.', 'dns'));
            sections.push({title: 'Name and connection', note: 'Looked up through this computer\'s resolver, as a browser would, and one connection opened to port 443 and closed. Nothing was sent over it.', findings: lookups});

            let filtering = [];
            if (!seen.ok)
                filtering.push(find('Requests', 'AdGuard\'s log could not be found', 'unknown'));
            else if (seen.total === 0)
                filtering.push(find('Requests', `None in AdGuard's log${since(seen.since)}. Nothing has asked for this site since, or its traffic does not pass through AdGuard — an app set to bypass it, or a browser using its own proxy.`, 'unknown'));
            else {
                let [passed, blockedCount, modified, allowed, uninspected] = seen.counts;
                let parts = [`${passed} passed`];
                for (let [count, word] of [[blockedCount, 'blocked'], [modified, 'modified'], [allowed, 'allowed by an exception'], [uninspected, 'logged with no action']]) {
                    if (count > 0)
                        parts.push(`${count} ${word}`);
                }
                filtering.push(find('Requests', `${seen.total}${since(seen.since)}: ${parts.join(', ')}`, 'fact', 'Every one of them is on the Activity page.', 'activity'));
                for (let item of seen.rules) {
                    let verb = {1: 'blocked', 2: 'modified', 3: 'allowed'}[item.action] || 'matched';
                    let finding = find('Rule', `${item.rule} — ${names.get(item.filter) || `filter list ${item.filter}`}, ${verb} ${item.count} time${plural(item.count)}`, 'fact');
                    if (item.action === 1 || item.action === 2) {
                        finding.fix = 'If this is what breaks the site, an exception rule in your own rules on the Filters page lets it through: @@||name^ allows the whole site.';
                        finding.target = 'filters';
                    }
                    filtering.push(finding);
                }
            }
            for (let rule of own)
                filtering.push(find('Your rule', rule, 'fact', 'Your own rules are on the Filters page.', 'filters'));
            sections.push({title: 'Filtering', note: 'From AdGuard\'s own log, which keeps a few days. The site and every name under it are counted.', findings: filtering});

            let https = config['https_filtering.enabled'];
            let secure = [https === true ? find('HTTPS filtering', 'On', 'fact') : https === false ? find('HTTPS filtering', 'Off', 'fact') : find('HTTPS filtering', 'Could not be read', 'unknown')];
            if (excluded === undefined)
                secure.push(find('Exclusions', 'AdGuard\'s exclusion list could not be read', 'unknown'));
            else if (excluded)
                secure.push(find('Exclusions', `Listed as ${excluded}, so AdGuard does not decrypt it — only its name can be filtered`, 'fact'));
            else
                secure.push(find('Exclusions', 'Not listed', 'fact'));
            if (seen.ok && seen.decrypted > 0)
                secure.push(find('Decrypted', `Yes — AdGuard saw the full address of ${seen.decrypted} request${plural(seen.decrypted)}`, 'ok'));
            else if (seen.ok && seen.tls > 0)
                secure.push(find('Decrypted', `No — AdGuard saw ${seen.tls} encrypted connection${plural(seen.tls)} and never a full address, so it filtered them by name only. An exclusion, an app set to bypass HTTPS filtering, or a site AdGuard declines to decrypt does that.`, 'fact'));
            sections.push({title: 'HTTPS', note: null, findings: secure});

            let h3 = config['https_filtering.http3_filtering_enabled'];
            let quic = [h3 === true ? find('HTTP/3 filtering', 'On', 'fact') : h3 === false ? find('HTTP/3 filtering', 'Off', 'fact') : find('HTTP/3 filtering', 'Could not be read', 'unknown')];
            if (seen.ok && seen.quic > 0) {
                let finding = find('QUIC', `${seen.quic} connection${plural(seen.quic)}: ${seen.quicBlocked} blocked, ${seen.quicUninspected} logged with no action`, 'fact');
                if (h3 === false) {
                    finding.fix = 'With HTTP/3 filtering off, AdGuard lets QUIC through unfiltered, so ads and trackers reached over it are not blocked. The switch is on Advanced.';
                    finding.target = 'advanced';
                } else if (seen.quicUninspected > 0)
                    finding.fix = 'What AdGuard means by a QUIC line with no action is not documented. If ads still show on this site, a browser setting that turns QUIC off makes it use a connection AdGuard filters.';
                quic.push(finding);
            } else if (seen.ok)
                quic.push(find('QUIC', 'None to this site in the log', 'fact'));
            sections.push({title: 'HTTP/3', note: 'Browsers reach many sites over QUIC, the transport HTTP/3 runs on, and switch to it without asking.', findings: quic});
            return sections;
        };

        let renderSite = (name, sections) => {
            let child = siteTop.get_next_sibling();
            while (child) {
                let next = child.get_next_sibling();
                siteBox.remove(child);
                child = next;
            }
            let problems = 0;
            for (let section of sections) {
                let block = new Gtk.Box({orientation: Gtk.Orientation.VERTICAL, spacing: 6});
                let title = new Gtk.Label({label: section.title, xalign: 0});
                title.add_css_class('heading');
                block.append(title);
                if (section.note) {
                    let note = new Gtk.Label({label: section.note, xalign: 0, wrap: true});
                    note.add_css_class('dim-label');
                    block.append(note);
                }
                let list = new Gtk.ListBox({selection_mode: Gtk.SelectionMode.NONE});
                list.add_css_class('boxed-list');
                for (let item of section.findings) {
                    if (item.level === 'problem')
                        problems++;
                    let row = new Adw.ActionRow();
                    row.use_markup = false;
                    row.title = item.label;
                    row.subtitle = item.fix ? `${item.value}\n${item.fix}` : item.value;
                    row.subtitle_selectable = true;
                    let mark = new Gtk.Image({icon_name: item.level === 'ok' ? 'object-select-symbolic' : item.level === 'problem' ? 'dialog-warning-symbolic' : item.level === 'unknown' ? 'dialog-question-symbolic' : 'content-loading-symbolic', pixel_size: 16, opacity: item.level === 'fact' ? 0 : 1});
                    if (item.level === 'ok')
                        mark.add_css_class('success');
                    else if (item.level === 'problem')
                        mark.add_css_class('error');
                    row.add_prefix(mark);
                    if (item.target) {
                        row.activatable = true;
                        row.add_suffix(new Gtk.Image({icon_name: 'go-next-symbolic'}));
                        row.connect('activated', () => this._goto(item.target));
                    }
                    list.append(row);
                }
                block.append(list);
                siteBox.append(block);
            }
            siteHeading.label = name;
            siteSummary.label = problems === 0 ? 'Nothing wrong found' : problems === 1 ? '1 problem found' : `${problems} problems found`;
            sitePanel.visible = true;
            machineHeading.visible = true;
        };

        let siteBusy = false;
        let checkSite = async () => {
            let name = hostOf(siteEntry.text);
            if (!name) {
                this._toast('That is not a site\'s name or address');
                return;
            }
            if (siteBusy)
                return;
            siteBusy = true;
            siteButton.sensitive = false;
            siteButton.label = 'Checking…';
            siteGroup.description = `Checking ${name}…`;
            try {
                let [config, resolved, catalogue, seen] = await Promise.all([
                    ask.config(['dns_filtering.enabled', 'https_filtering.enabled', 'https_filtering.http3_filtering_enabled', 'https_filtering.exclusions']),
                    lookup(name),
                    ask.catalogue('http'),
                    ask.activity(['site', name]),
                ]);
                let usable = resolved.ok ? resolved.addresses.find(address => !address.get_is_any() && !address.get_is_loopback()) : null;
                let connected = usable ? await connect(usable) : null;
                let names = new Map();
                for (let filter of catalogue.filters || [])
                    names.set(filter.id, filter.name);
                if (catalogue.userRules)
                    names.set(catalogue.userRules.id, 'Your rules');
                let excluded;
                let exclusionFile = config['https_filtering.exclusions'];
                if (exclusionFile) {
                    try {
                        let [ok, bytes] = GLib.file_get_contents(GLib.build_filenamev([dataDir, String(exclusionFile).trim()]));
                        if (ok)
                            excluded = exclusion(name, new TextDecoder().decode(bytes));
                    } catch (_e) {
                        excluded = undefined;
                    }
                }
                renderSite(name, buildSite(name, {
                    config, resolved, connected, seen, names, excluded,
                    own: fileLines(GLib.build_filenamev([dataDir, 'user.txt']), name),
                    ownDns: fileLines(GLib.build_filenamev([dataDir, 'dns_user.txt']), name),
                }));
            } catch (error) {
                this._toast(`The check failed: ${error.message}`);
            }
            siteBusy = false;
            siteButton.sensitive = true;
            siteButton.label = 'Check';
            siteGroup.description = SITE_INTRO;
        };
        siteButton.connect('clicked', () => checkSite());
        siteEntry.connect('entry-activated', () => checkSite());
        siteClear.connect('clicked', () => {
            sitePanel.visible = false;
            machineHeading.visible = false;
            siteEntry.text = '';
        });

        let readFile = path => {
            try {
                let [ok, bytes] = GLib.file_get_contents(path);
                return ok ? new TextDecoder().decode(bytes).trim() : null;
            } catch (_e) {
                return null;
            }
        };
        let uptimeSeconds = pid => {
            let stat = readFile(`/proc/${pid}/stat`);
            let up = readFile('/proc/uptime');
            if (!stat || !up)
                return null;
            let ticks = Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]);
            if (!Number.isFinite(ticks))
                return null;
            return Math.max(0, Math.floor(Number(up.split(' ')[0]) - ticks / 100));
        };
        let uptime = pid => {
            let seconds = uptimeSeconds(pid);
            if (seconds === null)
                return null;
            let h = Math.floor(seconds / 3600), m = Math.floor(seconds % 3600 / 60);
            return h > 0 ? `${h} h ${m} min` : `${m} min`;
        };
        let children = dir => {
            try {
                let names = [];
                let enumerator = Gio.File.new_for_path(dir).enumerate_children('standard::name', 0, null);
                let info;
                while ((info = enumerator.next_file(null)))
                    names.push(info.get_name());
                return names;
            } catch (_e) {
                return [];
            }
        };
        let procEntries = () => children('/proc').filter(name => /^\d+$/.test(name)).map(Number);
        let procStat = pid => {
            let stat = readFile(`/proc/${pid}/stat`);
            if (!stat)
                return null;
            let open = stat.indexOf('('), close = stat.lastIndexOf(')');
            if (open < 0 || close < open)
                return null;
            let fields = stat.slice(close + 2).split(' ');
            return {comm: stat.slice(open + 1, close), state: fields[0], ppid: Number(fields[1])};
        };
        let daemonProcess = () => {
            let recorded = readFile(GLib.build_filenamev([dataDir, 'adguard.pid']));
            if (recorded && /^\d+$/.test(recorded)) {
                let stat = procStat(recorded);
                if (stat && stat.state !== 'Z' && stat.comm === 'adguard-cli')
                    return {pid: Number(recorded), stat};
            }
            for (let pid of procEntries()) {
                let stat = procStat(pid);
                if (!stat || stat.state === 'Z' || stat.comm !== 'adguard-cli')
                    continue;
                let cmdline = readFile(`/proc/${pid}/cmdline`);
                let args = cmdline ? cmdline.split('\u0000') : [];
                if (args.includes('start') && args.includes('--no-fork'))
                    return {pid, stat};
            }
            return null;
        };
        let tailOf = (path, want) => {
            try {
                let file = Gio.File.new_for_path(path);
                let length = file.query_info('standard::size', 0, null).get_size();
                let from = Math.max(0, length - want);
                let stream = file.read(null);
                if (from > 0)
                    stream.seek(from, GLib.SeekType.SET, null);
                let bytes = stream.read_bytes(want, null);
                stream.close(null);
                let data = bytes.get_data();
                let text = new TextDecoder().decode(data ?? new Uint8Array());
                if (from > 0) {
                    let newline = text.indexOf('\n');
                    if (newline < 0)
                        return {text: '', size: 0};
                    text = text.slice(newline + 1);
                }
                return {text, size: Number(bytes.get_size())};
            } catch (_e) {
                return {text: '', size: 0};
            }
        };
        let TAIL = 4 * 1024 * 1024;
        let logTail = (path, previous, want) => {
            let live = tailOf(path, want);
            let shortfall = want - live.size;
            if (shortfall <= 0)
                return live.text;
            let earlier = tailOf(GLib.build_filenamev([GLib.path_get_dirname(path), previous]), shortfall);
            if (!earlier.text)
                return live.text;
            return `${earlier.text.endsWith('\n') ? earlier.text : `${earlier.text}\n`}${live.text}`;
        };
        let epochOf = (date, clock) => {
            let day = /^(\d{1,2})\.(\d{1,2})\.(\d{4})$/.exec(date);
            let time = /^(\d{1,2}):(\d{1,2}):(\d{1,2})(?:\.\d+)?$/.exec(clock);
            if (!day || !time)
                return null;
            let [d, month, year] = day.slice(1).map(Number);
            let [hour, minute, second] = time.slice(1).map(Number);
            if (month < 1 || month > 12 || d < 1 || d > 31 || hour > 23 || minute > 59 || second > 60)
                return null;
            let at = new Date(year, month - 1, d, hour, minute, second).getTime();
            return Number.isFinite(at) ? Math.floor(at / 1000) : null;
        };
        let internalEntry = line => {
            if (!line.includes('"internal_proxy_client"'))
                return null;
            let fields = line.trim().split(/\s+/);
            if (fields.length !== 16 || fields[2] !== '"internal_proxy_client"' || !/^\d+$/.test(fields[7]))
                return null;
            let status = Number(fields[7]);
            if (status < 100 || status > 599)
                return null;
            let at = epochOf(fields[0], fields[1]);
            return at === null ? null : {at, status};
        };
        let trafficVerdict = (text, since) => {
            let reached = false;
            let failures = [];
            let others = 0;
            for (let line of text.split('\n')) {
                let entry = internalEntry(line);
                if (!entry) {
                    if (failures.length > 0 && line.trim() !== '')
                        others++;
                    continue;
                }
                if (entry.at < since)
                    continue;
                if (entry.status >= 200 && entry.status < 300) {
                    reached = true;
                    failures = [];
                    others = 0;
                } else {
                    if (failures.length === 0)
                        others = 0;
                    failures.push(entry.at);
                }
            }
            let span = failures.length > 1 ? Math.max(0, failures[failures.length - 1] - failures[0]) : 0;
            if (failures.length >= 3 && span >= 2 * 60 * 60 && others <= Math.floor(span / 60) * 2)
                return 'bypassed';
            return reached ? 'reaching' : 'unseen';
        };
        let refusedCertificates = (text, since) => {
            const MARKER = 'TLS connection may not be filtered due to TLS error, adding \'';
            let found = {count: 0, apps: [], last: null};
            for (let line of text.split('\n')) {
                let marker = line.indexOf(MARKER);
                if (marker < 0)
                    continue;
                let rest = line.slice(marker + MARKER.length);
                let hash = rest.indexOf('#');
                let app = hash < 0 ? '' : rest.slice(0, hash);
                if (!app || /[\s']/.test(app))
                    continue;
                let fields = line.trim().split(/\s+/);
                if (fields.length < 2)
                    continue;
                let at = epochOf(fields[0], fields[1]);
                if (at === null || at < since)
                    continue;
                found.count++;
                found.last = at;
                if (!found.apps.includes(app))
                    found.apps.push(app);
            }
            found.apps.sort();
            return found;
        };
        let pemDer = text => {
            try {
                let body = normalise(text);
                return body ? GLib.base64_decode(body) : null;
            } catch (_e) {
                return null;
            }
        };
        let sameBytes = (one, other) => one.length === other.length && one.every((value, index) => value === other[index]);
        let fileBytes = path => {
            try {
                let [ok, bytes] = GLib.file_get_contents(path);
                return ok ? bytes : null;
            } catch (_e) {
                return null;
            }
        };
        let modifiedAt = path => {
            try {
                return Gio.File.new_for_path(path).query_info('time::modified', 0, null).get_attribute_uint64('time::modified');
            } catch (_e) {
                return null;
            }
        };
        let hexOf = bytes => {
            let out = '';
            for (let index = 0; index < bytes.length; index++)
                out += bytes[index].toString(16).padStart(2, '0');
            return out;
        };
        let duration = seconds => {
            let days = Math.floor(seconds / 86400), hours = Math.floor(seconds / 3600) % 24, minutes = Math.floor(seconds / 60) % 60;
            if (days > 0)
                return `${days} d ${hours} h`;
            if (hours > 0)
                return `${hours} h ${minutes} min`;
            if (minutes > 0)
                return `${minutes} min`;
            return `${seconds} s`;
        };

        let onOff = (label, value) => ({label, value: value === true ? 'On' : value === false ? 'Off' : 'Could not be read', level: value === null || value === undefined ? 'unknown' : 'fact'});
        let normalise = text => text.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, '');
        let currentDaemon = null;
        let loadMachine = () => {
            currentDaemon = daemonProcess();
            let up = currentDaemon ? uptimeSeconds(currentDaemon.pid) : null;
            let runStarted = up === null ? null : Math.floor(Date.now() / 1000 - up);
            readConfig(['https_filtering.enabled', 'https_filtering.http3_filtering_enabled', 'https_filtering.root_certificate_name', 'dns_filtering.enabled', 'dns_filtering.listen_port', 'proxy_mode'], config => {
                let enabled = config['https_filtering.enabled'];
                let failing = enabled === false ? 'fact' : 'problem';
                let http3 = config['https_filtering.http3_filtering_enabled'];
                let findings = [];

                let certName = String(config['https_filtering.root_certificate_name'] || 'AdGuard CLI CA').replace(/^['"]|['"]$/g, '');
                let certFile = GLib.build_filenamev([dataDir, `${certName}.pem`]);
                let pem = readFile(certFile);
                let generated = pem !== null && normalise(pem) !== '';
                let bundles = ['/etc/ssl/certs/ca-certificates.crt', '/etc/pki/tls/certs/ca-bundle.crt', '/etc/ssl/ca-bundle.pem', '/etc/ssl/cert.pem'];
                let anchors = ['/usr/local/share/ca-certificates', '/usr/share/pki/trust/anchors', '/etc/pki/ca-trust/source/anchors', '/etc/ca-certificates/trust-source/anchors'];
                let bundleFile = bundles.find(path => GLib.file_test(path, GLib.FileTest.IS_REGULAR));
                let anchorDir = anchors.find(path => GLib.file_test(path, GLib.FileTest.IS_DIR));
                let bundled = generated && bundleFile ? (readFile(bundleFile) || '').replace(/\s+/g, '').includes(normalise(pem)) : false;
                let anchorText = anchorDir ? readFile(GLib.build_filenamev([anchorDir, `${certName}.crt`])) : null;
                let anchored = generated && anchorText !== null && normalise(anchorText) === normalise(pem);
                let stale = generated && anchorText !== null && !anchored;
                let unmet = bundled ? null : !generated ? 'No certificate has been generated' : stale ? 'A different certificate of the same name is already installed' : !anchored ? 'It has not been installed into the system trust store' : 'The trust store has not been rebuilt since it was installed';
                let certFix = !generated ? 'Protection shows AdGuard\'s own command that generates one.' : 'Protection shows AdGuard\'s own command that installs it, and the browsers\' stores along with it.';
                if (!unmet)
                    findings.push({label: 'Certificate', value: 'Trusted by the system', level: 'ok'});
                else if (failing === 'problem')
                    findings.push({label: 'Certificate', value: unmet, level: 'problem', fix: certFix, target: 'protection'});
                else
                    findings.push({label: 'Certificate', value: unmet, level: 'fact'});
                findings.push({label: 'Certificate file', value: short(certFile), level: 'fact'});

                let der = generated ? pemDer(pem) : null;
                let inUseFile = GLib.build_filenamev([dataDir, 'SSL', `${certName}.cer`]);
                let exported = fileBytes(inUseFile);
                if (!der || der.length === 0 || !exported || exported.length === 0) {
                    findings.push({label: 'Certificate in use', value: 'AdGuard has not exported one to compare', level: 'unknown'});
                } else if (sameBytes(der, exported)) {
                    findings.push({label: 'Certificate in use', value: 'The certificate file above', level: 'ok'});
                } else {
                    let pemAt = modifiedAt(certFile), cerAt = modifiedAt(inUseFile);
                    if (pemAt !== null && cerAt !== null && pemAt > cerAt) {
                        findings.push({label: 'Certificate in use', value: 'The certificate file is newer than the one AdGuard signs with; restarting protection may take it up', level: 'unknown'});
                    } else {
                        let since = cerAt === null ? '' : `, since ${duration(Math.max(0, Math.floor(Date.now() / 1000) - cerAt))} ago`;
                        findings.push({label: 'Certificate in use', value: `A different certificate from the file above${since} — what is installed is not what AdGuard signs with`, level: failing, fix: failing === 'problem' ? 'Protection shows AdGuard\'s own command that installs the certificate the proxy signs with, and the browsers\' stores along with it.' : null, target: failing === 'problem' ? 'protection' : null});
                    }
                }

                if (runStarted === null) {
                    findings.push({label: 'Refused certificates', value: 'This run could not be dated', level: 'unknown'});
                } else {
                    let since = Math.max(runStarted, Math.floor(Date.now() / 1000) - 24 * 60 * 60);
                    let refused = refusedCertificates(logTail(GLib.build_filenamev([dataDir, 'logs', 'proxy.log']), 'proxy.log.1', TAIL), since);
                    if (refused.count === 0)
                        findings.push({label: 'Refused certificates', value: 'None in this run', level: 'ok'});
                    else if (refused.count < 10)
                        findings.push({label: 'Refused certificates', value: `${refused.count} in this run (${refused.apps.join(', ')}), as an application that pins its own certificates produces`, level: 'ok'});
                    else {
                        let latest = refused.last === null ? '' : `, the latest ${duration(Math.max(0, Math.floor(Date.now() / 1000) - refused.last))} ago`;
                        findings.push({label: 'Refused certificates', value: `${refused.count} connections in this run${latest}: ${refused.apps.join(', ')} refused AdGuard's certificate, showed a warning, and then got the site unfiltered`, level: 'problem', fix: 'Protection\'s certificate group shows which store is missing the certificate AdGuard signs with. Once it is fixed, restart the browsers, and restart protection so AdGuard filters the refused sites again.', target: 'protection'});
                    }
                }

                let stores = [];
                let firefoxRoots = [['Firefox', GLib.build_filenamev([home, '.mozilla/firefox'])]];
                for (let snap of children(GLib.build_filenamev([home, 'snap'])).filter(name => name.startsWith('firefox')).sort())
                    firefoxRoots.push(['Firefox (snap)', GLib.build_filenamev([home, 'snap', snap, 'common/.mozilla/firefox'])]);
                firefoxRoots.push(['Firefox', GLib.build_filenamev([home, '.config/mozilla/firefox'])]);
                firefoxRoots.push(['Firefox (Flatpak)', GLib.build_filenamev([home, '.var/app/org.mozilla.firefox/.mozilla/firefox'])]);
                firefoxRoots.push(['Firefox (Flatpak)', GLib.build_filenamev([home, '.var/app/org.mozilla.firefox/config/mozilla/firefox'])]);
                for (let [browser, root] of firefoxRoots) {
                    let listed = [];
                    let ini = readFile(GLib.build_filenamev([root, 'profiles.ini']));
                    if (ini !== null) {
                        let sections = [], current = null;
                        for (let raw of ini.split('\n')) {
                            let line = raw.trim();
                            if (!line || line.startsWith('#') || line.startsWith(';'))
                                continue;
                            if (line.startsWith('[') && line.endsWith(']')) {
                                current = {name: line.slice(1, -1), values: {}};
                                sections.push(current);
                            } else if (current) {
                                let at = line.indexOf('=');
                                if (at > 0)
                                    current.values[line.slice(0, at).trim()] = line.slice(at + 1).trim();
                            }
                        }
                        sections.filter(section => /^Profile\d+$/.test(section.name)).forEach((section, index) => {
                            let path = section.values.Path || '';
                            let dir = path && ((section.values.IsRelative ?? '1') === '1' ? GLib.build_filenamev([root, path]) : path);
                            if (dir && GLib.file_test(GLib.build_filenamev([dir, 'cert9.db']), GLib.FileTest.EXISTS))
                                listed.push({number: index + 1, dir, default: section.values.Default === '1'});
                        });
                    }
                    if (listed.length === 0) {
                        for (let name of children(root).sort()) {
                            let dir = GLib.build_filenamev([root, name]);
                            if (GLib.file_test(GLib.build_filenamev([dir, 'cert9.db']), GLib.FileTest.EXISTS))
                                listed.push({number: listed.length + 1, dir, default: false});
                        }
                    }
                    for (let profile of listed)
                        stores.push({label: profile.default ? `${browser} profile ${profile.number} (default)` : `${browser} profile ${profile.number}`, path: GLib.build_filenamev([profile.dir, 'cert9.db'])});
                }
                let chromium = [
                    ['Chromium-based browsers', '.pki/nssdb'],
                    ['Chromium (snap)', 'snap/chromium/current/.pki/nssdb'],
                    ['Chrome (Flatpak)', '.var/app/com.google.Chrome/.pki/nssdb'],
                    ['Brave (Flatpak)', '.var/app/com.brave.Browser/.pki/nssdb'],
                    ['Edge (Flatpak)', '.var/app/com.microsoft.Edge/.pki/nssdb'],
                    ['Vivaldi (Flatpak)', '.var/app/com.vivaldi.Vivaldi/.pki/nssdb'],
                    ['Ungoogled Chromium (Flatpak)', '.var/app/io.github.ungoogled_software.ungoogled_chromium/.pki/nssdb'],
                ];
                for (let [label, dir] of chromium) {
                    let database = GLib.build_filenamev([home, dir, 'cert9.db']);
                    if (GLib.file_test(database, GLib.FileTest.EXISTS))
                        stores.push({label, path: database});
                }

                let storeFinding = (store, state) => {
                    if (state.state === 'trusted')
                        return {label: store.label, value: 'Trusted', level: 'ok'};
                    if (state.state === 'unreadable')
                        return {label: store.label, value: `Could not be read: ${state.why || 'the store could not be opened'}`, level: 'unknown'};
                    if (state.state === 'missing')
                        return {label: store.label, value: 'Does not have the certificate', level: failing, fix: failing === 'problem' ? 'Protection can add it to this store for you, and shows AdGuard\'s own installer command, which does the same.' : null, target: failing === 'problem' ? 'protection' : null};
                    return {label: store.label, value: 'Has the certificate, but does not trust it to identify websites', level: failing};
                };

                let quicReady = false, quicFinding = null;
                let storesReady = false;
                let storeFindings = [];
                let deliver = () => {
                    if (!quicReady || !storesReady)
                        return;
                    let all = [onOff('HTTPS filtering', enabled), onOff('HTTP/3 filtering', http3)];
                    if (quicFinding)
                        all.push(quicFinding);
                    all.push(...findings);
                    all.push(...storeFindings);
                    fillDynamic(httpsSection, all);
                };
                let finishStores = states => {
                    if (der) {
                        if (stores.length === 0)
                            storeFindings.push({label: 'Browser stores', value: 'None found', level: 'fact'});
                        else
                            stores.forEach((store, index) => storeFindings.push(storeFinding(store, states?.[index] ?? {state: 'unreadable', why: 'no reading came back'})));
                    }
                    storesReady = true;
                    deliver();
                };
                runActivity(['quic'], result => {
                    if (result.ok && result.lines > 0) {
                        let value = result.quic === 0 ? 'None' : `${result.quic} of ${result.lines} requests (${(result.quic * 100 / result.lines).toFixed(1)}%): ${result.blocked} blocked, ${result.uninspected} logged with no action`;
                        quicFinding = {label: 'QUIC in the log', value, level: 'fact'};
                        if (result.quic > 0 && http3 === false) {
                            quicFinding.fix = 'With HTTP/3 filtering off, AdGuard lets these through unfiltered. The switch is on Advanced.';
                            quicFinding.target = 'advanced';
                        }
                    }
                    quicReady = true;
                    deliver();
                });
                if (!der || stores.length === 0) {
                    finishStores(null);
                } else {
                    runExternal([systemProgram('python3') ?? 'python3', '-c', NSS_SCRIPT, JSON.stringify({nickname: certName, der: hexOf(der), stores: stores.map(({label, path}) => ({label, path}))})], result => {
                        let states = null;
                        if (result.ok) {
                            try {
                                states = JSON.parse(result.stdout.trim());
                            } catch (_e) {
                                states = null;
                            }
                        }
                        finishStores(states ?? stores.map(() => ({state: 'unreadable', why: result.stderr.trim() || 'the store could not be read'})));
                    });
                }

                let dnsOn = config['dns_filtering.enabled'];
                let dnsFindings = [onOff('DNS filtering', dnsOn)];
                let manual = String(config.proxy_mode ?? '').trim().toLowerCase() !== 'auto';
                if (dnsOn === true && manual && config['dns_filtering.listen_port'] === -1)
                    dnsFindings.push({label: 'Listener', value: 'None — in manual mode DNS filtering needs a listen port, so it filters nothing', level: 'problem', fix: 'Give the local DNS proxy a port on the DNS page.', target: 'dns'});
                runCli(['status'], result => {
                    let status = parseStatus(result.stdout);
                    if (result.ok && status.running)
                        dnsFindings.push({label: 'System DNS filtering', value: status.systemDns ? 'On' : 'Off', level: 'fact'});
                    fillDynamic(dnsSection, dnsFindings);
                });
            });

            let integration = {browsers: [], hostPresent: false};
            let cliPath = cliBinary();
            let cliReal = cliPath ? (Gio.File.new_for_path(cliPath).query_info('standard::symlink-target', 0, null).get_symlink_target() || cliPath) : null;
            let hostBinary = cliReal ? GLib.build_filenamev([GLib.path_get_dirname(cliReal.startsWith('/') ? cliReal : cliPath), 'adguard_cli_nm']) : null;
            let KNOWN = [
                ['Google Chrome', '.config/google-chrome', '.config/google-chrome/NativeMessagingHosts'],
                ['Chromium', '.config/chromium', '.config/chromium/NativeMessagingHosts'],
                ['Microsoft Edge', '.config/microsoft-edge', '.config/microsoft-edge/NativeMessagingHosts'],
                ['Brave', '.config/BraveSoftware/Brave-Browser', '.config/BraveSoftware/Brave-Browser/NativeMessagingHosts'],
                ['Vivaldi', '.config/vivaldi', '.config/vivaldi/NativeMessagingHosts'],
            ];
            let MANIFEST = 'com.adguard.browser_extension_host.nm.json';
            let subdirs = dir => {
                try {
                    let names = [];
                    let enumerator = Gio.File.new_for_path(dir).enumerate_children('standard::name', 0, null);
                    let info;
                    while ((info = enumerator.next_file(null)))
                        names.push(info.get_name());
                    return names;
                } catch (_e) {
                    return [];
                }
            };
            let installed = dir => {
                try {
                    let names = [];
                    let enumerator = Gio.File.new_for_path(dir).enumerate_children('standard::name', 0, null);
                    let info;
                    while ((info = enumerator.next_file(null)))
                        names.push(info.get_name());
                    return !(names.length === 1 && names[0] === 'NativeMessagingHosts');
                } catch (_e) {
                    return false;
                }
            };
            integration.hostPresent = hostBinary !== null && GLib.file_test(hostBinary, GLib.FileTest.IS_REGULAR);
            let INTEGRATE = 'Protection shows AdGuard\'s own command that installs the integration for every browser it finds.';
            let browserFindings = [];
            if (!integration.hostPresent)
                browserFindings.push({label: 'Native host', value: 'adguard_cli_nm is missing beside adguard-cli', level: 'problem', fix: 'Reinstalling AdGuard CLI restores it.'});
            let targets = KNOWN.filter(([, marker]) => installed(GLib.build_filenamev([home, marker])))
                .map(([name, , hosts]) => ({name, manifests: [GLib.build_filenamev([home, hosts, MANIFEST])]}));
            let legacyManifest = GLib.build_filenamev([home, '.mozilla/native-messaging-hosts', MANIFEST]);
            let profiles = [];
            for (let root of ['.config/mozilla/firefox', '.mozilla/firefox']) {
                let rootPath = GLib.build_filenamev([home, root]);
                for (let name of subdirs(rootPath).sort()) {
                    let dir = GLib.build_filenamev([rootPath, name]);
                    if (['prefs.js', 'cert9.db'].some(file => GLib.file_test(GLib.build_filenamev([dir, file]), GLib.FileTest.EXISTS)))
                        profiles.push(dir);
                }
            }
            profiles.forEach((dir, index) => targets.push({
                name: profiles.length > 1 ? `Firefox profile ${index + 1}` : 'Firefox',
                manifests: [GLib.build_filenamev([dir, 'native-messaging-hosts', MANIFEST]), legacyManifest],
            }));
            if (profiles.length === 0 && installed(GLib.build_filenamev([home, '.mozilla/firefox'])))
                targets.push({name: 'Firefox', manifests: [legacyManifest]});
            if (targets.length === 0)
                browserFindings.push({label: 'Browsers', value: 'None of the six AdGuard supports were found', level: 'fact'});
            for (let {name, manifests} of targets) {
                let manifest = manifests.find(path => GLib.file_test(path, GLib.FileTest.EXISTS)) ?? manifests[0];
                let text = readFile(manifest);
                if (text === null) {
                    browserFindings.push({label: name, value: 'Not integrated', level: 'problem', fix: INTEGRATE, target: 'protection'});
                    continue;
                }
                let named = null;
                try {
                    named = JSON.parse(text).path ?? null;
                } catch (_e) {
                    named = null;
                }
                if (named === null)
                    browserFindings.push({label: name, value: 'Manifest could not be read: no "path" in it', level: 'unknown'});
                else if (named === hostBinary)
                    browserFindings.push({label: name, value: 'Integrated', level: 'ok'});
                else
                    browserFindings.push({label: name, value: `Points at ${short(named)}, not this AdGuard`, level: 'problem', fix: INTEGRATE, target: 'protection'});
            }
            fillDynamic(browserSection, browserFindings);
        };

        let load = () => {
            for (let row of allRows())
                row._set = false;
            for (let section of dynamic)
                section.ready = false;
            loadMachine();
            let binary = cliBinary();
            let resolved = binary ? (Gio.File.new_for_path(binary).query_info('standard::symlink-target', 0, null).get_symlink_target() || binary) : null;
            setRow(cli.Binary, binary ? short(resolved.startsWith('/') ? resolved : binary) : 'Not found in PATH', binary ? 'ok' : 'problem');
            let config = GLib.build_filenamev([dataDir, 'proxy.yaml']);
            let configExists = GLib.file_test(config, GLib.FileTest.EXISTS);
            setRow(cli.Configuration, short(config), configExists ? 'ok' : 'problem');
            runCli(['--version'], result => setRow(cli.Version, result.ok ? result.stdout.trim().replace(/^AdGuard CLI v?/, '') : 'Unavailable', result.ok ? 'ok' : 'problem'));
            runCli(['license'], result => {
                let license = result.ok ? parseLicense(result.stdout) : null;
                setRow(cli.License, license ? license.status : 'Not active or unavailable', license && /active/i.test(license.status) ? 'ok' : 'problem');
            });
            readConfig(['proxy_mode'], values => setRow(proxy.Mode, String(values.proxy_mode ?? 'Unavailable'), values.proxy_mode ? null : 'unknown'));
            runCli(['status'], result => {
                let status = parseStatus(result.stdout);
                let unknown = !result.ok || status.running === null;
                setRow(proxy.State, unknown ? 'Unavailable' : status.running ? 'Running' : 'Stopped', unknown ? 'unknown' : status.running ? 'ok' : 'problem');
                setRow(proxy['HTTP proxy'], status.http, status.http === 'Unavailable' ? 'unknown' : 'ok');
                setRow(proxy['SOCKS5 proxy'], status.socks5, status.socks5 === 'Unavailable' ? 'unknown' : 'ok');
            });
            let daemon = currentDaemon;
            setRow(proxy['Proxy process'], daemon ? `PID ${daemon.pid}, up ${uptime(daemon.pid) ?? 'unknown'}` : 'Not running', daemon ? 'ok' : 'problem');
            let run = daemon ? uptimeSeconds(daemon.pid) : null;
            let started = run === null ? null : Math.floor(Date.now() / 1000 - run);
            if (started === null) {
                setRow(proxy.Traffic, 'This run could not be dated', 'unknown');
            } else {
                let verdict = trafficVerdict(logTail(GLib.build_filenamev([dataDir, 'logs', 'access.log']), 'access.log.1', TAIL), started);
                if (verdict === 'reaching')
                    setRow(proxy.Traffic, 'AdGuard\'s own requests are getting through', 'ok');
                else if (verdict === 'bypassed')
                    setRow(proxy.Traffic, 'AdGuard\'s own requests have been failing for hours, and nothing else is reaching the proxy', 'problem');
                else
                    setRow(proxy.Traffic, 'Not enough in the access log to tell yet', 'unknown');
            }
            let helperState = null;
            if (daemon) {
                for (let candidate of procEntries()) {
                    let stat = procStat(candidate);
                    if (!stat || stat.comm !== 'adguard_root_he' || stat.ppid !== daemon.pid)
                        continue;
                    if (stat.state !== 'Z') {
                        helperState = 'running';
                        break;
                    }
                    helperState = 'defunct';
                }
            }
            if (helperState === 'running')
                setRow(proxy['Root helper process'], 'Running', 'ok');
            else if (helperState === 'defunct')
                setRow(proxy['Root helper process'], 'Exited — traffic is no longer reaching the proxy', 'problem');
            else
                setRow(proxy['Root helper process'], 'Not seen', 'unknown');

            let helperPath = binary ? GLib.build_filenamev([GLib.path_get_dirname(resolved.startsWith('/') ? resolved : binary), 'adguard_root_helper']) : '';
            setRow(helper.Path, helperPath ? short(helperPath) : 'Unavailable', null);
            try {
                let info = Gio.File.new_for_path(helperPath).query_info('owner::user,unix::mode', 0, null);
                let mode = info.get_attribute_uint32('unix::mode');
                let setuid = (mode & 0o4000) !== 0;
                let root = info.get_attribute_string('owner::user') === 'root';
                setRow(helper.Setup, root && setuid ? 'Owned by root, setuid, executable' : 'Not set up: needs root ownership and the setuid bit', root && setuid ? 'ok' : 'problem');
            } catch (_e) {
                setRow(helper.Setup, 'Root helper not found', 'problem');
            }
        };
        this._schedulePageLoad(page, load);
    }

    _buildAboutPage() {
        let page = this._pages.get('about');
        let row = (group, title, subtitle) => {
            let item = new Adw.ActionRow({subtitle_lines: 3});
            item.use_markup = false;
            item.title = title;
            item.subtitle = subtitle;
            group.add(item);
            return item;
        };
        let link = (group, title, uri) => {
            let item = row(group, title, uri);
            item.activatable = true;
            item.add_suffix(new Gtk.Image({icon_name: 'adw-external-link-symbolic'}));
            item.connect('activated', () => Gio.AppInfo.launch_default_for_uri(uri, null));
        };
        let home = GLib.get_home_dir();
        let short = path => path?.startsWith(home) ? `~${path.slice(home.length)}` : path;
        let CHANNELS = [
            ['release', 'Release', 'Stable builds — what AdGuard recommends'],
            ['beta', 'Beta', 'Release candidates, ahead of the next stable build'],
            ['nightly', 'Nightly', 'Built daily from current development — newest, least tested'],
        ];

        let versions = new Adw.PreferencesGroup({title: 'Versions'});
        let extensionVersion = row(versions, 'AdGuard Assistant extension', `Version ${this.metadata?.version ?? 'unknown'}`);
        extensionVersion.subtitle_selectable = true;
        link(versions, 'What\'s New', 'https://github.com/nilocnt/adguard-settings/commits/main');
        let cliVersion = row(versions, 'AdGuard CLI', 'Reading version...');
        let channel = new Adw.ComboRow({title: 'AdGuard CLI channel', subtitle: CHANNELS[0][2], model: new Gtk.StringList({strings: CHANNELS.map(item => item[1])}), sensitive: false});
        channel.connect('notify::selected', () => {
            if (channel._adguardSyncing)
                return;
            channel.sensitive = false;
            setConfig('update_channel', CHANNELS[channel.selected][0], (value, result) => {
                channel.sensitive = true;
                if (!result.ok)
                    this._toast(result.stderr.trim() || 'Could not change the channel');
                let index = CHANNELS.findIndex(item => item[0] === value);
                channel._adguardSyncing = true;
                channel.selected = index >= 0 ? index : 0;
                channel._adguardSyncing = false;
                channel.subtitle = CHANNELS[channel.selected][2];
            });
        });
        versions.add(channel);
        let binary = row(versions, 'AdGuard CLI binary', 'Reading...');
        page.add(versions);

        let cliNotice = new Adw.PreferencesGroup({
            title: 'AdGuard CLI update',
            description: 'AdGuard CLI updates are run by you in a terminal because the installer may need your password and changes a privileged helper.',
            visible: false,
        });
        let cliRelease = row(cliNotice, 'AdGuard reports', 'No update available');
        let cliPath = cliBinary();
        let cliBinaryText = GLib.shell_quote(cliPath || 'adguard-cli');
        let cliCommandText = `${cliBinaryText} update`;
        let cliCommand = row(cliNotice, 'To update, run', cliCommandText);
        cliCommand.subtitle_selectable = true;
        let copyUpdate = new Gtk.Button({icon_name: 'edit-copy-symbolic', valign: Gtk.Align.CENTER, tooltip_text: 'Copy the command'});
        copyUpdate.add_css_class('flat');
        copyUpdate.connect('clicked', () => {
            Gdk.Display.get_default().get_clipboard().set_text(cliCommandText);
            this._toast('Command copied');
        });
        cliCommand.add_suffix(copyUpdate);
        let runUpdate = new Gtk.Button({label: 'Run in Terminal', valign: Gtk.Align.CENTER});
        runUpdate.add_css_class('suggested-action');
        cliCommand.add_suffix(runUpdate);
        runUpdate.connect('clicked', () => {
            runUpdate.sensitive = false;
            runCli(['status'], statusResult => {
                let running = statusResult.ok && parseStatus(statusResult.stdout).running === true;
                let updateScript = running
                    ? `${cliBinaryText} stop; ${cliCommandText}; setsid -w ${cliBinaryText} start </dev/null >/dev/null 2>&1; ${cliBinaryText} status`
                    : cliCommandText;
                let command = `${updateScript}; status=$?; printf "\\nPress Enter to close..."; read -r; exit $status`;
                let terminals = [
                    ['ptyxis', ['-s', '--', 'bash', '-lc', command]],
                    ['gnome-terminal', ['--', 'bash', '-lc', command]],
                    ['kgx', ['--', 'bash', '-lc', command]],
                    ['konsole', ['-e', 'bash', '-lc', command]],
                    ['xterm', ['-e', 'bash', '-lc', command]],
                ];
                let terminal = terminals.find(([name]) => GLib.find_program_in_path(name));
                if (!terminal) {
                    runUpdate.sensitive = true;
                    this._toast('No supported terminal was found. Copy the command and run it in a terminal.');
                    return;
                }
                try {
                    let process = Gio.Subprocess.new([terminal[0], ...terminal[1]],
                        Gio.SubprocessFlags.STDOUT_SILENCE | Gio.SubprocessFlags.STDERR_SILENCE);
                    process.wait_check_async(null, (subprocess, result) => {
                        runUpdate.sensitive = true;
                        let completed = false;
                        try {
                            completed = subprocess.wait_check_finish(result);
                        } catch (error) {
                            this._toast(`AdGuard CLI update failed: ${error.message}`);
                        }
                        runCli(['--version'], result => {
                            let output = result.stdout.trim();
                            cliVersion.subtitle = result.ok ? output.replace(/^AdGuard CLI\s+v?/i, '').split('\n')[0] : 'Unavailable';
                            let available = output.match(/AdGuard CLI\s+v?([0-9][0-9A-Za-z.-]*)\s+is now available/i);
                            cliNotice.visible = !!available;
                            if (available)
                                cliRelease.subtitle = `AdGuard CLI v${available[1]} is now available`;
                            else if (completed && result.ok)
                                this._toast('AdGuard CLI updated successfully');
                            else if (!completed)
                                this._toast('AdGuard CLI update did not complete successfully');
                        });
                    });
                } catch (error) {
                    runUpdate.sensitive = true;
                    this._toast(`Could not open a terminal: ${error.message}`);
                }
            });
        });
        cliNotice.add(cliRelease);
        cliNotice.add(cliCommand);
        page.add(cliNotice);

        let updates = new Adw.PreferencesGroup({title: 'Updates', description: 'Downloads the current filter lists, DNS filter lists, userscripts, Safe Browsing data and certificate revocation data, then asks whether a newer AdGuard CLI has been released. AdGuard does this on its own as well — this is for when you would rather not wait.'});
        let freshness = row(updates, 'Filter data last changed', 'AdGuard refreshes on its own every few hours. This is when something last changed, so a long gap means the lists have not been revised — not that nothing has looked.');
        let freshnessValue = new Gtk.Label({label: '—', valign: Gtk.Align.CENTER});
        freshnessValue.add_css_class('dim-label');
        freshness.add_suffix(freshnessValue);
        let action = row(updates, 'Filters and protection data', 'Filters, DNS filters, userscripts, Safe Browsing, certificate revocation');
        let update = new Gtk.Button({label: 'Update now', valign: Gtk.Align.CENTER});
        update.add_css_class('suggested-action');
        action.add_suffix(update);
        action.activatable_widget = update;
        update.connect('clicked', () => {
            update.sensitive = false;
            update.label = 'Updating…';
            this._runSafeDataUpdate(result => {
                update.sensitive = true;
                update.label = 'Update now';
                this._renderUpdateResults(updateResults, result);
                this._refreshFreshness(freshnessValue);
            });
        });
        page.add(updates);

        let updateResults = new Adw.PreferencesGroup({visible: false});
        page.add(updateResults);

        let project = new Adw.PreferencesGroup({title: 'Project'});
        link(project, 'Project page', 'https://github.com/dominik-najberg/AdGuard-UI-Linux');
        link(project, 'Report an issue', 'https://github.com/dominik-najberg/AdGuard-UI-Linux/issues');
        row(project, 'Licence', 'GPL-3.0-or-later');
        page.add(project);

        this._schedulePageLoad(page, () => {
            runCli(['--version'], result => {
                let output = result.stdout.trim();
                cliVersion.subtitle = result.ok ? output.replace(/^AdGuard CLI\s+v?/i, '').split('\n')[0] : 'Unavailable';
                let available = output.match(/AdGuard CLI\s+v?([0-9][0-9A-Za-z.-]*)\s+is now available/i);
                if (available) {
                    cliRelease.subtitle = `AdGuard CLI v${available[1]} is now available`;
                    cliNotice.visible = true;
                } else {
                    cliNotice.visible = false;
                }
            });
            let path = cliBinary();
            binary.subtitle = path ? short(path) : 'Not found';
            readConfig(['update_channel'], values => {
                let index = CHANNELS.findIndex(item => item[0] === String(values.update_channel || '').toLowerCase());
                channel._adguardSyncing = true;
                channel.selected = index >= 0 ? index : 0;
                channel._adguardSyncing = false;
                channel.subtitle = CHANNELS[channel.selected][2];
                channel.sensitive = index >= 0;
            });
            this._refreshFreshness(freshnessValue);
        });
    }

    _buildAutoStartGroup(page) {
        let group = new Adw.PreferencesGroup({
            title: 'This extension',
            description: 'Controls whether the extension runs `adguard-cli start` when it is activated. Turning this off does not stop protection that is already running.',
        });
        let start = new Adw.SwitchRow({
            title: 'Start AdGuard automatically',
            subtitle: 'Run the command whenever this extension is enabled',
            active: autoStartEnabled(),
        });
        group.add(start);
        page.add(group);
        start.connect('notify::active', () => {
            if (start._syncing)
                return;
            try {
                setAutoStart(start.active);
            } catch (error) {
                start._syncing = true;
                start.active = !start.active;
                start._syncing = false;
                this._toast(`Could not save the setting: ${error.message}`);
                return;
            }
            if (start.active) {
                runCli(['start'], result => {
                    if (!result.ok)
                        this._toast(result.message || result.stderr.trim() || 'Automatic start failed');
                });
            }
        });
    }

    _renderUpdateResults(group, result) {
        for (let row of group._adguardRows || [])
            group.remove(row);
        group._adguardRows = [];

        let rows = parseUpdateReport(result.stdout);
        if (!result.ok || rows.length === 0) {
            let message = result.stderr.trim() || result.stdout.trim() || 'The update failed';
            let crashed = result.code === 139 || result.code === -1;
            let row = new Adw.ActionRow({
                title: crashed ? 'AdGuard crashed during the update' : 'AdGuard could not be asked',
                subtitle: crashed ? `${message}. Some components may not have been updated. Try again.` : message,
                subtitle_lines: 6,
            });
            row.add_prefix(new Gtk.Image({icon_name: 'dialog-error-symbolic'}));
            group.add(row);
            group._adguardRows.push(row);
            group.title = 'Last tried';
            group.visible = true;
            this._toast(crashed ? 'AdGuard crashed during the update' : message);
            return;
        }

        let failed = false;
        for (let item of rows) {
            let verdict = item.verdict;
            let row = new Adw.ActionRow({title: item.title, subtitle_lines: 1});
            let value = new Gtk.Label({label: verdict, valign: Gtk.Align.CENTER, xalign: 1});
            let lower = verdict.toLowerCase();
            if (lower.includes('failed')) {
                value.add_css_class('error');
                row.subtitle = 'Temporary — try again';
                row.add_prefix(new Gtk.Image({icon_name: 'dialog-warning-symbolic'}));
                failed = true;
            } else if (lower === 'updated' || /\bupdated\b/.test(lower)) {
                value.add_css_class('success');
            } else if (lower === 'up to date') {
                value.add_css_class('dim-label');
            } else {
                value.add_css_class('warning');
            }
            row.add_suffix(value);
            group.add(row);
            group._adguardRows.push(row);
        }
        group.title = `Last updated ${new Date().toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'})}`;
        group.visible = true;
        this._toast(failed ? 'Update finished — some parts did not update' : 'Update finished');
    }

    _runSafeDataUpdate(callback) {
        runCli(['status'], statusResult => {
            let status = parseStatus(statusResult.stdout);
            if (!statusResult.ok || status.running === null) {
                callback({
                    ok: false,
                    code: statusResult.code,
                    message: 'Update stopped because AdGuard protection status could not be determined.',
                    stdout: statusResult.stdout,
                    stderr: statusResult.stderr,
                });
                return;
            }

            let restart = status.running;
            let finish = result => {
                if (!restart) {
                    callback(result);
                    return;
                }
                runCli(['start'], startResult => {
                    if (!startResult.ok) {
                        let detail = result.message || result.stderr.trim() || 'The data update failed';
                        callback({
                            ...result,
                            ok: false,
                            message: `${detail}\nUpdate completed, but AdGuard could not be started again: ${startResult.message || startResult.stderr.trim() || 'unknown error'}`,
                            stderr: `${result.stderr}\n${startResult.stderr}`,
                        });
                        return;
                    }
                    callback(result);
                });
            };
            let checkUserscripts = () => runCli(['userscripts', 'list'], list => {
                if (list.ok) {
                    let unsafe = unsafeUserscripts(list.stdout);
                    if (unsafe.length > 0) {
                        finish({
                            ok: false,
                            code: 0,
                            message: `Update stopped because these enabled userscripts have no @updateURL or @downloadURL: ${unsafe.join(', ')}`,
                            stdout: '',
                            stderr: '',
                        });
                        return;
                    }
                }
                runCli(['check-update'], finish);
            });

            if (!restart) {
                checkUserscripts();
                return;
            }
            runCli(['stop'], stopResult => {
                if (!stopResult.ok) {
                    callback({
                        ok: false,
                        code: stopResult.code,
                        message: `Update stopped because AdGuard could not be stopped: ${stopResult.message || stopResult.stderr.trim()}`,
                        stdout: stopResult.stdout,
                        stderr: stopResult.stderr,
                    });
                    return;
                }
                checkUserscripts();
            });
        });
    }

    _refreshFreshness(label) {
        let count = 0;
        let newest = 0;
        for (let set of ['http', 'dns']) {
            readCatalogue(set, catalogue => {
                count++;
                for (let filter of catalogue.filters || []) {
                    if (filter.enabled && filter.installed && filter.lastDownload > newest)
                        newest = filter.lastDownload;
                }
                if (count < 2 || newest <= 0)
                    return;
                let seconds = Math.max(0, Math.floor(Date.now() / 1000) - newest);
                let unit = (value, name) => `${value} ${name}${value === 1 ? '' : 's'} ago`;
                label.label = seconds < 60 ? 'just now' : seconds < 3600 ? unit(Math.floor(seconds / 60), 'minute') : seconds < 86400 ? unit(Math.floor(seconds / 3600), 'hour') : unit(Math.floor(seconds / 86400), 'day');
            });
        }
    }
}
