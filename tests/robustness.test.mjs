// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 nilocnt (GNOME Shell extension)
// Ported from AdGuard UI for Linux (https://github.com/dominik-najberg/AdGuard-UI-Linux),
// whose logic and wording this file reimplements; that code is Copyright (C) its
// authors and is GPL-3.0-or-later. See LICENSE.

import {classify, timeoutFor, Runner, COLLECT_GRACE, TIMEOUTS, commandName, stripAnsi, Utf8Collector} from '../cli_core.js';
import {parseScalars, boolAt, stringAt} from '../config.js';
import {StatusMonitor, HEARTBEAT, FAILING_EVERY, SETTLE} from '../monitor.js';
let fails = 0;
const ok = (c, m) => { console.log(c ? 'PASS' : 'FAIL', m); if (!c) { fails++; process.exitCode = 1; } };

// ---------- classification (cases are the ones the app documents)
ok(timeoutFor(['status']) === 15000 && timeoutFor(['config', 'get', 'x']) === 15000, 'local commands: 15 s');
ok(timeoutFor(['start']) === 90000 && timeoutFor(['restart']) === 90000, 'start/restart: 90 s');
ok(timeoutFor(['check-update']) === 120000 && timeoutFor(['filters', 'update']) === 120000 && timeoutFor(['activate', 'KEY']) === 120000, 'network commands: 120 s');
ok(timeoutFor(['export-settings', 'a']) === 300000, 'export: 300 s');
ok(commandName(['activate', 'SECRET-KEY']) === 'activate' && commandName(['config', 'set', '--', 'k', 'pw']) === 'config set', 'messages never carry a value');

let offline = classify({args: ['status'], code: 1, stdout: 'Error while checking license status: Unable to connect, please check your internet connection\n', stderr: 'Usage: adguard-cli [options]\n  --help ...\n'});
ok(offline.kind === 'licence-check-failed' && offline.message.startsWith('Error while checking license status'), 'network down is not "rejected status"');
let unl = classify({args: ['status'], code: 1, stdout: '', stderr: 'License is not activated.\nYou can activate it by running adguard-cli activate\n'});
ok(unl.kind === 'unlicensed' && unl.message.includes('—'), 'inactive licence is its own kind, with the CLI advice');
ok(classify({args: ['status'], code: 1, stdout: 'Filter manager initialization failed\n', stderr: ''}).kind === 'refused', 'empty stderr: the last stdout line is the reason');
let bad = classify({args: ['config', 'set', '--', 'k', 'hunter2'], code: 2, stdout: '', stderr: 'Unknown option\n'});
ok(bad.kind === 'bad-invocation' && !bad.message.includes('hunter2') && bad.message.includes('config set'), 'bad invocation does not leak arguments');
let sf = classify({args: ['start'], code: 0, stdout: 'Failed to start proxy server: No certificate\n', stderr: ''});
ok(sf.kind === 'start-failed' && sf.ok === false, 'start that says it failed is a failure despite exit 0');
ok(classify({args: ['status'], code: 0, stdout: 'The AdGuard proxy server is running\n', stderr: ''}).ok === true, 'plain success');
let already = classify({args: ['start'], code: 0, stdout: 'Failed to start the AdGuard proxy server: It is already running\n', stderr: ''});
ok(already.ok === true && already.alreadyRunning === true, 'start against a running proxy is a success, not a failure');
ok(classify({args: ['restart'], code: 0, stdout: 'Failed to start the AdGuard proxy server: It is already running\n', stderr: ''}).ok === false, 'but restart never says that, so it still counts as a failure');
ok(classify({args: ['start'], code: 0, stdout: 'Failed to start the AdGuard proxy server: An unknown error has occurred\n', stderr: ''}).kind === 'start-failed', 'a real start failure is still a failure');
ok(classify({args: ['status'], code: 0, stdout: 'Failed to start proxy server\n', stderr: ''}).ok === true, 'only start/restart look for a start refusal');
ok(stripAnsi('\u001b[32mgreen\u001b[0m') === 'green', 'ANSI stripped');

// ---------- config reader
const SAMPLE = `
# AdGuard CLI configuration file
proxy_mode: 'manual'
listen_address: '127.0.0.1'   # trailing comment
listen_auth:
  enabled: false
  username: 'admin'
ad_blocking_enabled: true

filters:
  - 'flm://'
  - name: other
    enabled: true

https_filtering:
  enabled: true
  root_certificate_name: 'AdGuard CLI CA'
dns_filtering:
  enabled: false
  filters:
    - 'dns_user.txt'
  listen_port: -1
safebrowsing:
  enabled: true
stealthmode:
  enabled: false
  anti_dpi:
    enabled: false
`;
let v = parseScalars(SAMPLE);
ok(boolAt(v, 'ad_blocking_enabled') === true, 'top-level bool');
ok(boolAt(v, 'https_filtering.enabled') === true && boolAt(v, 'dns_filtering.enabled') === false, 'nested bools');
ok(boolAt(v, 'stealthmode.anti_dpi.enabled') === false, 'two levels deep');
ok(stringAt(v, 'https_filtering.root_certificate_name') === 'AdGuard CLI CA' && stringAt(v, 'listen_address') === '127.0.0.1', 'quoted strings, trailing comment stripped');
ok(v.get('dns_filtering.listen_port') === -1, 'negative integer');
ok(!v.has('filters.enabled') && !v.has('filters.name') && boolAt(v, 'safebrowsing.enabled') === true, 'list items and their keys are not mistaken for settings');
ok(boolAt(v, 'crlite.enabled') === null, 'missing key is null, not false');
ok(parseScalars('') === null && parseScalars('\n\n# only a comment\n') === null && parseScalars(null) === null, 'empty or interrupted file: null');

// ---------- runner with a fake launcher and fake clock
function makeClock() {
    let t = 0, id = 0, timers = new Map();
    return {
        now: () => t,
        set(ms, fn) { let i = ++id; timers.set(i, {at: t + ms, fn}); return i; },
        clear(i) { timers.delete(i); },
        advance(ms) {
            let target = t + ms;
            for (;;) {
                let next = [...timers.entries()].filter(([, x]) => x.at <= target).sort((a, b) => a[1].at - b[1].at)[0];
                if (!next) break;
                timers.delete(next[0]); t = Math.max(t, next[1].at); next[1].fn();
            }
            t = target;
        },
    };
}
function makeRunner(binary = '/usr/bin/adguard-cli') {
    let clock = makeClock(); let spawned = [];
    let launcher = {spawn(argv, h) { let p = {argv, h, abandoned: false, abandon() { p.abandoned = true; }}; spawned.push(p); return p; }};
    let runner = new Runner({launcher, timers: clock, resolveBinary: () => binary});
    return {runner, clock, spawned};
}
{
    let {runner, spawned} = makeRunner(null);
    let got; runner.run(['status'], r => { got = r; });
    ok(got.kind === 'not-found' && got.message.includes('install adguard-cli'), 'no binary: a clear message, nothing spawned');
}
{
    let {runner, clock, spawned} = makeRunner();
    let a, b;
    runner.run(['status'], r => { a = r; });
    runner.run(['config', 'get', 'x'], r => { b = r; });
    ok(spawned.length === 1, 'single flight: the second command waits');
    spawned[0].h.stdout('The AdGuard proxy server is running\n'); spawned[0].h.exit(0); spawned[0].h.eof();
    ok(a?.ok === true && spawned.length === 2, 'first finishes (exit + eof), second then starts');
    ok(spawned[0].abandoned === true, 'pipes are let go of when a command is over');
    spawned[1].h.exit(0); clock.advance(COLLECT_GRACE - 1);
    ok(b === undefined, 'waits for the output until the grace period ends');
    clock.advance(2);
    ok(b?.ok === true, 'exit without end-of-file (daemon holding the pipe): finishes after the grace period');
}
{
    let {runner, clock, spawned} = makeRunner();
    let r1, r2;
    runner.run(['status'], r => { r1 = r; });
    runner.run(['status'], r => { r2 = r; });
    clock.advance(TIMEOUTS.LOCAL + 1);
    ok(r1?.kind === 'timed-out', 'a command past its deadline is reported');
    ok(r2?.kind === 'busy', 'the one waiting behind it is not run: busy');
    ok(spawned.length === 1 && spawned[0].abandoned === false, 'the slow command is NOT killed, and nothing else was spawned');
    let r3; runner.run(['status'], r => { r3 = r; });
    ok(spawned.length === 1, 'still no second process while the slow one runs');
    spawned[0].h.exit(0); spawned[0].h.eof();
    ok(r1.kind === 'timed-out', 'a late finish does not deliver a second answer');
    ok(spawned.length === 2, 'once it has really exited, the queue moves on');
}
{
    let {runner, spawned} = makeRunner();
    let got; runner.run(['start'], r => { got = r; });
    spawned[0].h.stdout('Failed to start proxy server: No certificate\n'); spawned[0].h.exit(0); spawned[0].h.eof();
    ok(got.kind === 'start-failed', 'runner reports a refused start');
}
{
    let clock = makeClock();
    let launcher = {spawn() { throw new Error('boom'); }};
    let runner = new Runner({launcher, timers: clock, resolveBinary: () => '/x'});
    let got; runner.run(['status'], r => { got = r; });
    ok(got.kind === 'spawn' && got.message.includes('boom'), 'spawn failure is reported, not thrown');
}
{
    let {runner, spawned} = makeRunner();
    let calls = 0; runner.run(['status'], () => { calls++; });
    runner.shutdown();
    spawned[0].h.exit(0); spawned[0].h.eof();
    ok(calls === 0, 'after shutdown nothing is delivered');
    let more; runner.run(['status'], () => { more = true; });
    ok(!more && spawned.length === 1, 'after shutdown nothing new runs');
}
{
    let {runner, spawned} = makeRunner();
    runner.run(['status'], () => { throw new Error('callback bug'); });
    let b; runner.run(['status'], r => { b = r; });
    spawned[0].h.exit(0); spawned[0].h.eof();
    ok(spawned.length === 2, 'a throwing callback does not stall the queue');
}

// ---------- status monitor
function makeMonitor(opts = {}) {
    let clock = makeClock(); let state = {config: 'a: 1\nb:\n  enabled: true\n', procs: '123:1', asks: 0, configs: [], open: opts.open ?? true};
    let reps = [];
    let timers = {...clock, now: clock.now, set: clock.set.bind(clock), clear: clock.clear.bind(clock), repeat(ms, fn) { reps.push([ms, fn]); return reps.length; }};
    let answer = {ok: true};
    let monitor = new StatusMonitor({
        timers, readConfigText: () => state.config, daemons: () => state.procs,
        runStatus: done => { state.asks++; state.pending = done; },
        onConfig: raw => state.configs.push(raw), menuOpen: () => state.open,
    });
    let finish = ok => { let d = state.pending; state.pending = null; d(ok); };
    let tick = () => { monitor.tick(); clock.advance(30); };
    return {monitor, clock, state, finish, tick, advance: ms => clock.advance(ms)};
}
{
    let m = makeMonitor();
    m.monitor.tick(true); m.advance(30);
    ok(m.state.asks === 1, 'first tick asks for status once');
    ok(m.state.configs.length === 1, 'first proxy.yaml reading is confirmed and delivered');
    m.finish(true);
    for (let i = 0; i < 20; i++) { m.advance(2000); m.monitor.tick(); }
    ok(m.state.asks === 1, '40 s of quiet ticks: no further `status`');
    ok(m.state.configs.length === 1, 'unchanged proxy.yaml is not delivered again');
    m.advance(HEARTBEAT); m.monitor.tick();
    ok(m.state.asks === 2, 'after the heartbeat it asks again');
    m.finish(true);
}
{
    let m = makeMonitor();
    m.monitor.tick(true); m.advance(30); m.finish(true);
    m.advance(5000);
    m.state.config = 'a: 1\nb:\n  enabled: false\n';
    m.monitor.tick(); m.advance(30);
    ok(m.state.configs.length === 2 && m.state.configs[1].includes('false'), 'a changed proxy.yaml is delivered after the 25 ms confirmation');
    ok(m.state.asks === 2, 'and status is asked for');
    m.finish(true);
}
{
    let m = makeMonitor();
    m.monitor.tick(true); m.advance(30); m.finish(true);
    m.advance(5000);
    m.state.config = 'a: 1\nb:\n  enab';  // half-written
    m.monitor.tick(); m.advance(30);
    ok(m.state.configs.length === 2, 'a file that reads the same twice is accepted, as in AdGuard UI');
}
{
    let m = makeMonitor();
    m.monitor.tick(true); m.advance(30); m.finish(true);
    m.advance(5000);
    let reads = 0; let texts = ['a: 1\nb:\n  enabled: false\n', 'a: 1\nb:\n  enabled: false\nc: 2\n'];
    m.monitor._readConfigText = () => texts[Math.min(reads++, 1)];
    m.monitor.tick(); m.advance(30);
    ok(m.state.configs.length === 1, 'content that changed between the two reads is dropped (caught mid-write)');
}
{
    let m = makeMonitor();
    m.monitor.tick(true); m.advance(30); m.finish(true);
    m.advance(15000);
    m.state.procs = '123:1,456:9';   // a daemon appeared
    m.monitor.tick();
    ok(m.state.asks === 2, 'a daemon appearing is a reason to ask');
    m.finish(true);
    for (let i = 0; i < 4; i++) { m.advance(2000); m.monitor.tick(); if (m.state.pending) m.finish(true); }
    ok(m.state.asks >= 4, 'while it settles it asks on every tick');
    m.advance(SETTLE + 2000); let before = m.state.asks; m.monitor.tick();
    ok(m.state.asks === before, 'and stops asking once it has settled');
}
{
    let m = makeMonitor();
    m.monitor.tick(true); m.advance(30); m.finish(false);
    m.advance(FAILING_EVERY - 1000); m.monitor.tick();
    ok(m.state.asks === 1, 'a failed answer is reused for a while');
    m.advance(2000); m.monitor.tick();
    ok(m.state.asks === 2, 'and asked again after 10 s, not 60');
}
{
    let m = makeMonitor({open: false});
    m.monitor.tick(true); m.advance(30); m.finish(true);
    m.state.procs = 'changed';
    let asksBefore = m.state.asks;
    for (let i = 0; i < 4; i++) { m.advance(2000); m.monitor.tick(); }
    ok(m.state.asks === asksBefore, 'menu closed: four ticks out of five are skipped');
    m.advance(2000); m.monitor.tick();
    ok(m.state.asks === asksBefore + 1, 'the fifth looks');
}
{
    let m = makeMonitor();
    m.monitor.tick(true); m.advance(30);
    m.monitor.settle();
    ok(m.state.asks === 1, 'no second `status` while one is already running');
    m.finish(true);
    m.monitor.settle();
    ok(m.state.asks === 2, 'settle() asks at once after an action');
}
console.log(fails === 0 ? '\nALL PASSED' : `\n${fails} FAILED`);

// A monitor that has been stopped does nothing more.
{
    let m = makeMonitor();
    m.monitor.tick(true); m.advance(30); m.finish(true);
    m.monitor.stop();
    m.state.procs = 'changed'; m.advance(HEARTBEAT * 2);
    let before = m.state.asks;
    m.monitor.tick(); m.monitor.settle();
    ok(m.state.asks === before, 'after stop() nothing is asked');
}
console.log(fails === 0 ? '\nALL PASSED (with stop test)' : `\n${fails} FAILED`);

// The pipe's chunks are decoded without TextDecoder's `stream` option, which GJS lacks.
{
    const enc = new TextEncoder();
    let c = new Utf8Collector();
    let bytes = enc.encode('Proteção ligada ✓ 🛡');
    let out = '';
    for (let i = 0; i < bytes.length; i += 3)       // awkward 3-byte chunks split every multi-byte character
        out += c.push(bytes.subarray(i, i + 3));
    out += c.flush();
    ok(out === 'Proteção ligada ✓ 🛡', 'characters split across chunks come out whole');
    let one = new Utf8Collector();
    ok(one.push(enc.encode('é').subarray(0, 1)) === '' && one.push(enc.encode('é').subarray(1)) === 'é', 'a 2-byte character in two chunks');
    let broken = new Utf8Collector();
    broken.push(enc.encode('ok').subarray(0)); broken.push(new Uint8Array([0xE2, 0x9C]));
    ok(broken.flush() === '\uFFFD', 'a truncated character at end of pipe becomes the replacement character, no throw');
    ok(new Utf8Collector().push(new Uint8Array(0)) === '' && new Utf8Collector().flush() === '', 'empty chunks');
    let thrown = false;
    try { new TextDecoder().decode(new Uint8Array([65]), {}); } catch (_) { thrown = true; }
    ok(!thrown, 'plain TextDecoder.decode without options is all that is used');
}
console.log(fails === 0 ? '\nALL PASSED (with decoder tests)' : `\n${fails} FAILED`);

// ---------- leftover daemon: the rules that keep clearing it safe
import {isDaemon, positivelyStopped, terminate, clearAll, clearedNote, couldntClear, strandedSummary, REAPED_WITHIN} from '../orphan.js';
import {lastFailedLicenceCheck, offlineAdvice} from '../licence.js';
{
    const args = s => s.split(' ');
    ok(isDaemon(args('/opt/adguard-cli start --no-fork --log-to-file')) && isDaemon(args('/opt/adguard-cli start --no-fork')), 'the daemon: `start --no-fork`');
    ok(!isDaemon(args('/opt/adguard-cli start')), 'the `start` that forks it is not one');
    ok(!isDaemon(args('/opt/adguard-cli status')) && !isDaemon(args('/opt/adguard-cli filters install -- https://e.org/start--no-fork.txt')), 'other subcommands, or a URL containing the words, are not');

    ok(positivelyStopped({ok: true}, {running: false}) === true, 'stopped, positively read');
    ok(positivelyStopped({ok: true}, {running: true}) === false && positivelyStopped({ok: true}, {running: null}) === false, 'running or unreadable is not "stopped"');
    ok(positivelyStopped({ok: false, kind: 'unlicensed'}, {running: false}) === false, 'a REFUSED status is never permission to signal anything');
    ok(positivelyStopped({ok: false, kind: 'licence-check-failed'}, {running: null}) === false && positivelyStopped(null, null) === false, 'nor is a failed check or no reading at all');

    function world() {
        let clock = makeClock(); let state = {alive: new Map(), killed: []};
        return {state, clock,
            deps: {alive: d => state.alive.get(d.pid) === d.started, kill: pid => state.killed.push(pid)},
            timers: {set: (ms, fn) => clock.set(ms, fn)}};
    }
    {
        let w = world(); let result;
        w.state.alive.set(100, 5);
        terminate({pid: 100, started: 5}, w.deps, w.timers, r => { result = r; });
        ok(w.state.killed.join() === '100' && result === undefined, 'SIGTERM is sent to the listed daemon');
        w.state.alive.delete(100); w.clock.advance(60);
        ok(result === true, 'and it succeeds once the process has gone');
    }
    {
        let w = world(); let result;
        terminate({pid: 200, started: 7}, w.deps, w.timers, r => { result = r; });
        ok(result === true && w.state.killed.length === 0, 'already gone: nothing is signalled');
    }
    {
        let w = world(); let result;
        w.state.alive.set(300, 99);   // same pid, different start time: the pid was reused
        terminate({pid: 300, started: 7}, w.deps, w.timers, r => { result = r; });
        ok(result === true && w.state.killed.length === 0, 'a REUSED pid (different start time) is never signalled');
    }
    {
        let w = world(); let result;
        w.state.alive.set(400, 1);
        terminate({pid: 400, started: 1}, w.deps, w.timers, r => { result = r; });
        w.clock.advance(REAPED_WITHIN + 100);
        ok(result === false && w.state.killed.length === 1, 'a process that will not go is reported, after 5 s, signalled once');
    }
    {
        let w = world(); let result;
        w.state.alive.set(10, 1); w.state.alive.set(11, 2);
        clearAll([{pid: 10, started: 1}, {pid: 11, started: 2}], w.deps, w.timers, r => { result = r; });
        w.state.alive.delete(10);
        w.clock.advance(60);
        ok(result === undefined, 'waits for every daemon, not just the first');
        w.state.alive.delete(11); w.clock.advance(60);
        ok(JSON.stringify(result) === '[10,11]', 'all gone: the pids come back');
    }
    {
        let w = world(); let result;
        w.state.alive.set(20, 1); w.state.alive.set(21, 2);
        clearAll([{pid: 20, started: 1}, {pid: 21, started: 2}], w.deps, w.timers, r => { result = r; });
        w.state.alive.delete(20);
        w.clock.advance(REAPED_WITHIN + 100);
        ok(result === null && w.state.killed.join() === '20,21', 'one survivor: reported as a failure, and BOTH were asked (not stopped at the first)');
    }
    ok(clearedNote([12]).includes('Cleared a stopped proxy process') && clearedNote([12, 13]).includes('pids 12, 13'), 'wording: one or several');
    ok(couldntClear([{pid: 5}]).includes('did not exit when asked (pid 5)'), 'wording: could not clear');
    ok(strandedSummary([{pid: 5}]).includes('so starting it fails'), 'wording: what the panel says');
}
{
    const LOG = [
        '03.10.2026 07:30:00.000001 INFO  [8970] AdGuardCli status_command: start',
        '03.10.2026 07:38:21.468998 ERROR [8977] AUTH get_app_status: Failed to get app status: Unable to connect',
        '03.10.2026 07:38:21.469004 ERROR [8977] AdGuardCli get_app_state: Failed to get application status: Unable to connect, please check your internet connection',
        '03.10.2026 07:40:00.000000 INFO  [8980] AdGuardCli something else',
    ].join('\n');
    ok(lastFailedLicenceCheck(LOG) === 'Unable to connect, please check your internet connection', 'the reason is the sentence written for a person, not the AUTH line');
    ok(lastFailedLicenceCheck(LOG + '\n03.10.2026 07:41:00 INFO [1] AdGuardCli status_command: ok') === null, 'a licensed command after the failure: a check has passed, so the failure explains nothing');
    ok(lastFailedLicenceCheck(LOG + '\n03.10.2026 07:41:00 INFO [1] AdGuardCli activate_command: start') === 'Unable to connect, please check your internet connection', '`activate` runs on an unlicensed install, so it does not clear the reason');
    ok(lastFailedLicenceCheck('') === null && lastFailedLicenceCheck(null) === null && lastFailedLicenceCheck('nothing of the kind\n') === null, 'no log, or nothing in it: no reason (and no guess)');
    ok(lastFailedLicenceCheck('x get_app_state: Failed to get application status:   \n') === null, 'an empty reason is not a reason');
    ok(offlineAdvice('Unable to connect').includes('not a lapsed licence') && offlineAdvice('x').includes('check the connection first'), 'advice says what is and is not known');
}
console.log(fails === 0 ? '\nALL PASSED (with orphan + licence tests)' : `\n${fails} FAILED`);
