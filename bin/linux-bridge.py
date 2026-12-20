#!/usr/bin/env python3
"""Forward local Tetragon and nftables events using the dashboard's signed API."""
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.request

UID = 965
COUNTER = Path('/run/ac-netlog/blocked')
OPERATIONS = {
    'security_inode_rename': 'RENAME',
    'security_path_unlink': 'UNLINK',
    'security_task_kill': 'SIGNAL',
    'sched_process_fork': 'FORK',
}


def event(kind, binary, detail, policy, stamp=None):
    moment = datetime.fromisoformat(stamp.replace('Z', '+00:00')) if stamp else datetime.now(timezone.utc)
    if moment.tzinfo is None:
        raise ValueError('missing timezone')
    moment = moment.astimezone(timezone.utc).isoformat(timespec='milliseconds')
    # Keep the API's source identifiers so existing ring queries, process DB
    # isolation and trace exclusion also apply to Linux.
    return dict(time=moment.replace('+00:00', 'Z'), type=kind, uid=UID,
                binary=binary, args=detail[:500], policy=policy, is_agent=True,
                source='pf' if kind == 'BLOCK' else 'eslogger')


def process_event(record):
    for name in ('process_exec', 'process_exit', 'process_kprobe', 'process_tracepoint'):
        if name in record:
            data = record[name]
            break
    else:
        return
    proc = data.get('process', {})
    if proc.get('uid') != UID:
        return
    # Omit command lines and parent arguments. They can contain credentials.
    if name == 'process_exec':
        kind, detail = 'EXEC', f"pid={proc.get('pid')}"
    elif name == 'process_exit':
        kind, detail = 'EXIT', f"status={data.get('status', 0)}"
    else:
        kind = OPERATIONS.get(data.get('function_name') or data.get('event'))
        if not kind:
            return
        args = data.get('args', [])
        if kind in ('RENAME', 'UNLINK'):
            detail = ' → '.join(a.get('path_arg', {}).get('path', '') for a in args)
        else:
            value = args[0].get('int_arg') if args else None
            detail = f'child_pid={value}' if kind == 'FORK' else f'sig={value}'
    return event(kind, proc.get('binary', ''), detail, 'tetragon', record.get('time'))


def network_event(line):
    fields = dict(re.findall(r'\b(UID|PROTO|DST|DPT)=(\S+)', line))
    if fields.get('UID') != str(UID) or 'ac-drop ' not in line:
        return
    target = fields.get('DST', '?')
    if 'DPT' in fields:
        target += ':' + fields['DPT']
    return event('BLOCK', 'nftables', f"{fields.get('PROTO', '?')} → {target}", 'nftables')


def verified_count(table):
    objects = table['nftables']
    rules = [obj['rule'] for obj in objects if 'rule' in obj]
    match = {'match': {'op': '==', 'left': {'meta': {'key': 'skuid'}}, 'right': UID}}
    attached = any(o.get('chain', {}).get('name') == 'output' and
                   o['chain'].get('hook') == 'output' for o in objects)
    routed = any(r['chain'] == 'output' and r['expr'] == [match, {'jump': {'target': 'agent'}}]
                 for r in rules)
    agent = [r['expr'] for r in rules if r['chain'] == 'agent']
    if not (attached and routed and agent and agent[-1] and
            agent[-1][-1] == {'drop': None} and {'counter': 'blocked'} in agent[-1]):
        raise ValueError('agent filtering is inactive')
    return next(o['counter']['packets'] for o in objects if o.get('counter', {}).get('name') == 'blocked')


def update_counter():
    while True:
        try:
            output = subprocess.check_output(
                ['nft', '-j', 'list', 'table', 'inet', 'aetherclaude'], timeout=5)
            count = verified_count(json.loads(output))
            temporary = COUNTER.with_suffix('.new')
            temporary.write_text(str(int(count)) + '\n')
            temporary.replace(COUNTER)
        except (OSError, ValueError, KeyError, StopIteration, subprocess.SubprocessError) as error:
            COUNTER.unlink(missing_ok=True)
            print(f'counter unavailable: {error}', file=sys.stderr, flush=True)
        time.sleep(10)


def stream(command, pending):
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True, errors='replace') as child:
        for line in child.stdout:
            pending.put(line)
    pending.put(None)


def main(mode):
    secret = os.environ['WEBHOOK_SECRET'].encode()
    if not secret:
        raise ValueError('missing ingest secret')
    if mode == 'process':
        command = ['tail', '-n0', '-F', '/var/log/tetragon/tetragon.log']
    elif mode == 'network':
        command = ['journalctl', '-k', '-n0', '-f', '-o', 'cat', '--grep=ac-drop ']
        threading.Thread(target=update_counter, daemon=True).start()
    else:
        raise ValueError(mode)
    pending = queue.Queue(maxsize=1000)
    threading.Thread(target=stream, args=(command, pending), daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    while True:
        batch = []
        deadline = time.monotonic() + 2
        while len(batch) < 10:
            try:
                line = pending.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty:
                break
            if line is None:
                raise RuntimeError('event source stopped')
            try:
                entry = process_event(json.loads(line)) if mode == 'process' else network_event(line)
            except (ValueError, AttributeError, TypeError):
                print('malformed event skipped', file=sys.stderr)
                continue
            if entry:
                batch.append(entry)
        if not batch:
            continue
        body = json.dumps({'events': batch}).encode()
        signature = hmac.new(secret, body, hashlib.sha256).hexdigest()
        request = urllib.request.Request('http://127.0.0.1:8080/api/ingest', data=body,
            headers={'Content-Type': 'application/json', 'X-Ingest-Signature': signature})
        for attempt in range(5):
            try:
                with opener.open(request, timeout=5) as response:
                    if json.load(response)['accepted'] != len(batch):
                        raise RuntimeError('partial event batch')
                break
            except OSError as exc:
                print(f'ingest unavailable: {exc}', file=sys.stderr, flush=True)
                time.sleep(2 ** attempt)
        else:
            print(f'dropped {len(batch)} events after retries', file=sys.stderr, flush=True)


if __name__ == '__main__':
    main(sys.argv[1])
