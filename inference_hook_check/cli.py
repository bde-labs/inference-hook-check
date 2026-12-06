from __future__ import annotations

import base64
import hashlib
import hmac
import re
import sys
from pathlib import Path
from typing import Callable, Optional

from .core import Findings, Pairs, UINT, decode64
from .schema import frame, verdict

USAGE = 'usage: inference-hook-check [--mode capture|frame|verdict] [--secret KEY ...] [--now INT] [--status INT] <path>\n'


def body(f, obj, path):
    if 'body' in obj and 'body_base64' in obj:
        f.error('ambiguous-body', path)
        return None
    if 'body' not in obj and 'body_base64' not in obj:
        f.error('missing-field', path + '.body')
        return None
    key = 'body' if 'body' in obj else 'body_base64'
    value = obj[key]
    if not isinstance(value, str):
        f.error('invalid-field-type', path + '.' + key)
        return None
    if key == 'body':
        try:
            return value.encode('utf-8')
        except UnicodeEncodeError:
            f.error('invalid-utf8', path + '.body')
            return None
    decoded = decode64(value, True)
    if decoded is None:
        f.error('invalid-body-base64', path + '.body_base64')
    return decoded


def headers(f, value, path):
    if not isinstance(value, (dict, Pairs)):
        f.error('invalid-field-type', path)
        return {}
    result = {}
    seen_duplicates = set()
    for key, val in (value.items() if isinstance(value, dict) else value):
        low = key.lower()
        if low in result:
            if low not in seen_duplicates:
                f.error('duplicate-header', path + '.' + low)
                seen_duplicates.add(low)
        else:
            result[low] = val
        if not isinstance(val, str):
            f.error('invalid-header-value', path + '.' + low)
    return result


def capture(f, raw, secrets, now):
    keys = []
    for i, key in enumerate(secrets):
        decoded = decode64(key[6:] if key.startswith('whsec_') else key)
        if decoded is None:
            f.error('invalid-secret', f'cli.secret[{i}]')
        else:
            keys.append(decoded)
    obj = f.parse(raw, 'capture', True)
    if obj is None:
        return
    if not isinstance(obj, dict):
        f.error('invalid-json-root', 'capture')
        return
    for key in obj:
        if key not in {'request', 'response'}:
            f.error('invalid-capture-field', 'capture.' + key)
    if not any(key in obj for key in ('request', 'response')):
        f.error('empty-capture', 'capture')
        return
    if (secrets or now is not None) and 'request' not in obj:
        f.error('missing-request', 'request')
    if 'request' in obj:
        req = obj['request']
        if not isinstance(req, dict):
            f.error('invalid-field-type', 'request')
        else:
            for key in req:
                if key not in {'headers', 'body', 'body_base64'}:
                    f.error('invalid-capture-field', 'request.' + key)
            if 'headers' not in req:
                f.error('missing-field', 'request.headers')
                h = {}
            else:
                h = headers(f, req['headers'], 'request.headers')
            for key, expected in [('content-type', 'application/json'), ('user-agent', 'anthropic-dlp/1'), ('accept-encoding', 'identity')]:
                if key not in h:
                    f.error('missing-header', 'request.headers.' + key)
                elif isinstance(h[key], str) and h[key] != expected:
                    f.error('invalid-header-value', 'request.headers.' + key)
            if isinstance(h.get('content-encoding'), str) and h['content-encoding'].lower() != 'identity':
                f.error('request-compressed', 'request.headers.content-encoding')
            wid = h.get('webhook-id')
            if 'webhook-id' not in h:
                f.error('missing-header', 'request.headers.webhook-id')
            elif isinstance(wid, str) and not wid:
                f.error('invalid-header-value', 'request.headers.webhook-id')
            elif isinstance(wid, str):
                try:
                    wid.encode('utf-8')
                except UnicodeEncodeError:
                    f.error('invalid-header-value', 'request.headers.webhook-id')
                    wid = None
            timestamp = h.get('webhook-timestamp')
            if 'webhook-timestamp' not in h:
                f.error('missing-header', 'request.headers.webhook-timestamp')
            elif isinstance(timestamp, str):
                if not re.fullmatch(UINT, timestamp):
                    f.error('invalid-timestamp', 'request.headers.webhook-timestamp')
                    timestamp = None
                elif now is not None and abs(now - int(timestamp)) > 300:
                    f.error('timestamp-out-of-window', 'request.headers.webhook-timestamp')
            signature = h.get('webhook-signature')
            tokens = []
            p = 'request.headers.webhook-signature'
            if 'webhook-signature' not in h:
                f.error('missing-header', p)
            elif isinstance(signature, str):
                if not signature or not signature.isascii() or any(c in signature for c in '\t\r\n') or '' in signature.split(' '):
                    f.error('invalid-signature-header', p)
                else:
                    invalid = False
                    for token in signature.split(' '):
                        match = re.fullmatch(r'v([0-9]+),([A-Za-z0-9+/]+={0,2})', token)
                        decoded = decode64(match.group(2)) if match else None
                        if decoded is None or (match.group(1) == '1' and len(decoded) != 32):
                            invalid = True
                        elif match.group(1) == '1':
                            tokens.append(token)
                        else:
                            f.note('unknown-signature-version', p)
                    if invalid:
                        f.error('invalid-signature-token', p)
                    if not tokens:
                        f.error('missing-v1-signature', p)
            if not secrets and tokens:
                f.note('signature-unverified', p)
            raw_body = body(f, req, 'request')
            if raw_body is not None:
                if len(raw_body) > 67108864:
                    f.error('request-body-too-large', 'request.body')
                else:
                    if keys and isinstance(wid, str) and wid and isinstance(timestamp, str) and tokens:
                        payload = (wid + '.' + timestamp + '.').encode('utf-8') + raw_body
                        matches = [hmac.compare_digest(b'v1,' + base64.b64encode(hmac.new(key, payload, hashlib.sha256).digest()), token.encode('ascii')) for key in keys for token in tokens]
                        if not any(matches):
                            f.error('signature-mismatch', p)
                    parsed = frame(f, raw_body, 'request.body')
                    if parsed is not None and isinstance(wid, str) and wid and isinstance(parsed.get('request_id'), str) and parsed['request_id'] and wid != parsed['request_id']:
                        f.error('webhook-id-mismatch', 'request.headers.webhook-id')
    if 'response' in obj:
        resp = obj['response']
        if not isinstance(resp, dict):
            f.error('invalid-field-type', 'response')
        else:
            for key in resp:
                if key not in {'status', 'headers', 'body', 'body_base64'}:
                    f.error('invalid-capture-field', 'response.' + key)
            if 'status' not in resp:
                f.error('missing-field', 'response.status')
            elif type(resp['status']) is not int or not 100 <= resp['status'] <= 599:
                f.error('invalid-field-type', 'response.status')
            elif resp['status'] != 200:
                f.error('non-200-status', 'response.status')
            if 'headers' in resp:
                h = headers(f, resp['headers'], 'response.headers')
                if isinstance(h.get('content-encoding'), str) and h['content-encoding'].lower() != 'identity':
                    f.error('response-compressed', 'response.headers.content-encoding')
            raw_body = body(f, resp, 'response')
            if raw_body is not None:
                verdict(f, raw_body)


def run(argv: list[str], read_path: Optional[Callable[[str], bytes]] = None) -> tuple[int, str, str]:
    def fail(message):
        return 2, '', message + '\n'
    if not isinstance(argv, (list, tuple)) or any(not isinstance(v, str) for v in argv):
        return 2, '', USAGE
    mode, secrets, now, status, paths = 'capture', [], None, None, []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ('--mode', '--secret', '--now', '--status'):
            if i + 1 == len(argv) or argv[i + 1].startswith('--'):
                return fail('missing value for ' + arg)
            i += 1
            value = argv[i]
            if arg == '--mode':
                if value not in ('capture', 'frame', 'verdict'):
                    return fail('invalid --mode: ' + value)
                mode = value
            elif arg == '--secret':
                secrets.append(value)
            elif arg == '--now':
                if not re.fullmatch(UINT, value):
                    return fail('invalid --now: ' + value)
                now = int(value)
            else:
                if not re.fullmatch(r'[1-5][0-9]{2}', value):
                    return fail('invalid --status: ' + value)
                status = int(value)
        elif arg.startswith('-'):
            return fail('unknown option: ' + arg)
        else:
            paths.append(arg)
        i += 1
    if len(paths) != 1:
        return 2, '', USAGE
    if mode != 'capture' and (secrets or now is not None):
        return fail('--secret and --now are only valid in capture mode')
    if secrets and now is None:
        return fail('--now is required when --secret is provided')
    if status is not None and mode != 'verdict':
        return fail('--status is only valid in verdict mode')
    if not paths[0]:
        return fail('not-found')
    try:
        raw = (read_path or (lambda p: Path(p).read_bytes()))(paths[0])
    except FileNotFoundError:
        return fail('not-found')
    except IsADirectoryError:
        return fail('not-file')
    except OSError:
        return fail('not-readable')
    f = Findings()
    if mode == 'capture':
        capture(f, raw, secrets, now)
    elif mode == 'frame':
        frame(f, raw, 'frame')
    else:
        if status is not None and status != 200:
            f.error('non-200-status', 'response.status')
        verdict(f, raw)
    return f.output()


def main() -> int:
    code, out, err = run(sys.argv[1:])
    sys.stdout.write(out)
    sys.stderr.write(err)
    return code
