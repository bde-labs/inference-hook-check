from __future__ import annotations

import base64
import binascii
import json
import re

UINT = r'(?:0|[1-9][0-9]{0,18})'
GUID = r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'


def decode64(value, allow_empty=False):
    if not isinstance(value, str):
        return None
    if not value:
        return b'' if allow_empty else None
    if len(value) % 4 or not re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', value):
        return None
    try:
        decoded = base64.b64decode(value, validate=True)
        return decoded if base64.b64encode(decoded).decode('ascii') == value else None
    except (ValueError, binascii.Error):
        return None


class Pairs(list):
    pass


class Findings:
    def __init__(self):
        self.errors = []
        self.notes = []

    def error(self, code, path):
        self.errors.append('error: ' + code + ' ' + path.encode('utf-8', 'backslashreplace').decode('utf-8'))

    def note(self, code, path):
        self.notes.append('note: ' + code + ' ' + path.encode('utf-8', 'backslashreplace').decode('utf-8'))

    def output(self):
        lines = self.errors + self.notes
        if not self.errors:
            lines.append('ok')
        return (1 if self.errors else 0, '\n'.join(lines) + '\n', '')

    def parse(self, raw, root, capture=False):
        if raw.startswith(b'\xef\xbb\xbf'):
            self.error('utf8-bom', root)
            return None
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError:
            self.error('invalid-utf8', root)
            return None
        depth = 0
        quoted = escaped = False
        for c in text:
            if quoted:
                if escaped:
                    escaped = False
                elif c == '\\':
                    escaped = True
                elif c == '"':
                    quoted = False
            elif c == '"':
                quoted = True
            elif c in '[{':
                depth += 1
                if depth > 64:
                    self.error('json-too-deep', root)
                    return None
            elif c in ']}':
                depth -= 1
        def bad_constant(_):
            raise ValueError()
        try:
            value = json.loads(text, object_pairs_hook=Pairs, parse_constant=bad_constant)
        except (ValueError, RecursionError):
            self.error('invalid-json', root)
            return None
        duplicate = False
        def convert(obj, path):
            nonlocal duplicate
            if isinstance(obj, Pairs):
                if capture and path in (('request', 'headers'), ('response', 'headers')):
                    return Pairs((key, convert(val, path + (key,))) for key, val in obj)
                result = {}
                for key, val in obj:
                    if key in result:
                        duplicate = True
                    result[key] = convert(val, path + (key,))
                return result
            if isinstance(obj, list):
                return [convert(v, path + (index,)) for index, v in enumerate(obj)]
            return obj
        value = convert(value, ())
        if duplicate:
            self.error('duplicate-json-key', root)
            return None
        return object() if value is None else value

    def field(self, obj, key, path, kind, nullable=False, nonempty=False):
        p = path + '.' + key
        if key not in obj:
            self.error('missing-field', p)
            return None
        value = obj[key]
        if value is None and nullable:
            return None
        if not isinstance(value, kind) or (kind is int and isinstance(value, bool)) or (nonempty and not value):
            self.error('invalid-field-type', p)
            return None
        return object() if value is None else value

    def extras(self, obj, allowed, path):
        for key in obj:
            if key not in allowed:
                self.note('unknown-field', path + '.' + key)

    def size(self, obj, key, path):
        if key not in obj:
            self.error('missing-field', path + '.' + key)
        else:
            v = obj[key]
            if v is not None and (type(v) is not int or v < 0):
                self.error('invalid-field-value', path + '.' + key)

    def object(self, obj, key, path):
        return self.field(obj, key, path, dict)
