from __future__ import annotations

import re
from .core import GUID, decode64


def verdict(f, raw):
    p = 'response.body'
    if len(raw) > 65536:
        f.error('response-body-too-large', p)
        return
    v = f.parse(raw, p)
    if v is None:
        return
    if not isinstance(v, dict):
        f.error('invalid-json-root', p)
        return
    action = f.field(v, 'action', p, str)
    if action is not None and action not in ('allow', 'deny'):
        f.error('invalid-verdict-action', p + '.action')
    if v.get('deny_reason') is not None:
        reason = v['deny_reason']
        if not isinstance(reason, str):
            f.error('invalid-field-type', p + '.deny_reason')
        else:
            if action == 'allow':
                f.error('deny-reason-on-allow', p + '.deny_reason')
            if len(reason) > 500:
                f.error('deny-reason-too-long', p + '.deny_reason')
    if v.get('reference_id') is not None:
        ref = v['reference_id']
        if not isinstance(ref, str):
            f.error('invalid-field-type', p + '.reference_id')
        else:
            if len(ref) > 50:
                f.error('reference-id-too-long', p + '.reference_id')
            if not re.fullmatch(r'[A-Za-z0-9._:/-]+', ref):
                f.error('invalid-reference-id', p + '.reference_id')
    f.extras(v, {'action', 'deny_reason', 'reference_id'}, p)


def typed(f, obj, path, known, note):
    value = f.field(obj, 'type', path, str, nonempty=True)
    if value is not None and value not in known:
        f.note(note, path + '.type')
    return value


def tool_info(f, info, path):
    if not isinstance(info, dict):
        f.error('invalid-field-type', path)
        return
    for key, val in info.items():
        if val is None:
            f.error('null-tool-info-field', path + '.' + key)
    if info.get('type') is not None or 'type' not in info:
        typed(f, info, path, {'platform', 'application', 'third_party', 'client'}, 'unknown-tool-info-type')
    for key, kind, nonempty in [('tool_type', str, True), ('toolset_name', str, False), ('origin', str, True), ('verified_origin', bool, False)]:
        if key in info and info[key] is not None:
            f.field(info, key, path, kind, nonempty=nonempty)
    if 'origin' in info and 'verified_origin' not in info:
        f.error('missing-verified-origin', path + '.verified_origin')
    if 'verified_origin' in info and 'origin' not in info:
        f.error('unexpected-verified-origin', path + '.verified_origin')
    for key, val in info.items():
        if key not in {'type', 'tool_type', 'toolset_name', 'origin', 'verified_origin'} and val is not None:
            f.note('unknown-field', path + '.' + key)


def messages(f, arr, path, frame_type):
    if frame_type == 'tool_call' and not arr:
        f.error('empty-tool-call-messages', path)
    for i, msg in enumerate(arr):
        p = f'{path}[{i}]'
        last = frame_type == 'tool_call' and i == len(arr) - 1
        if not isinstance(msg, dict):
            f.error('invalid-field-type', p)
            if last:
                f.error('invalid-tool-call-last-role', p + '.role')
                f.error('missing-tool-use-block', p + '.content')
            continue
        role = f.field(msg, 'role', p, str, nonempty=True)
        if role is not None and role not in ('user', 'assistant'):
            f.note('unknown-message-role', p + '.role')
        content = f.field(msg, 'content', p, list)
        if last and role != 'assistant':
            f.error('invalid-tool-call-last-role', p + '.role')
        if last and not any(isinstance(b, dict) and b.get('type') == 'tool_use' for b in (content or [])):
            f.error('missing-tool-use-block', p + '.content')
        if content is not None:
            for j, block in enumerate(content):
                bp = f'{p}.content[{j}]'
                if not isinstance(block, dict):
                    f.error('invalid-field-type', bp)
                    continue
                typ = typed(f, block, bp, {'text', 'tool_use', 'tool_result', 'attachment'}, 'unknown-content-block-type')
                if typ == 'text':
                    f.field(block, 'text', bp, str)
                    f.extras(block, {'type', 'text'}, bp)
                elif typ == 'tool_use':
                    for key in ('id', 'tool_name'):
                        f.field(block, key, bp, str, nullable=True)
                    if 'input' not in block:
                        f.error('missing-field', bp + '.input')
                    if frame_type == 'prompt' and 'tool_info' in block:
                        f.error('forbidden-field', bp + '.tool_info')
                    elif frame_type == 'tool_call':
                        if 'tool_info' in block:
                            tool_info(f, block['tool_info'], bp + '.tool_info')
                        else:
                            f.error('missing-field', bp + '.tool_info')
                    f.extras(block, {'type', 'id', 'tool_name', 'input', 'tool_info'}, bp)
                elif typ == 'tool_result':
                    f.field(block, 'content', bp, str)
                    f.field(block, 'is_error', bp, bool)
                    for key in ('tool_name', 'tool_use_id'):
                        f.field(block, key, bp, str, nullable=True)
                    f.extras(block, {'type', 'content', 'is_error', 'tool_name', 'tool_use_id'}, bp)
                elif typ == 'attachment':
                    for key in ('file_name', 'media_type', 'text'):
                        f.field(block, key, bp, str, nullable=True)
                    f.size(block, 'size_bytes', bp)
                    f.extras(block, {'type', 'file_name', 'media_type', 'text', 'size_bytes'}, bp)
        f.extras(msg, {'role', 'content'}, p)


def reason(f, obj, path, known):
    if 'reason' not in obj:
        f.error('missing-field', path + '.reason')
    elif obj['reason'] is not None:
        v = obj['reason']
        if not isinstance(v, str):
            f.error('invalid-field-type', path + '.reason')
        elif not v:
            f.error('invalid-field-value', path + '.reason')
        elif v not in known:
            f.note('unknown-reason', path + '.reason')


def file_schema(f, obj, path):
    for key in ('file_name', 'media_type'):
        f.field(obj, key, path, str, nonempty=True)
    f.size(obj, 'size_bytes', path)
    labels = f.object(obj, 'sensitivity_labels', path)
    if labels is not None:
        p = path + '.sensitivity_labels'
        typ = typed(f, labels, p, {'found', 'unreadable', 'not_applicable', 'not_checked'}, 'unknown-sensitivity-labels-type')
        if typ == 'found':
            if 'reason' in labels:
                f.error('forbidden-field', p + '.reason')
            arr = f.field(labels, 'labels', p, list)
            if arr is not None:
                if len(arr) > 16:
                    f.error('too-many-sensitivity-labels', p + '.labels')
                for i, label in enumerate(arr):
                    lp = f'{p}.labels[{i}]'
                    if not isinstance(label, dict):
                        f.error('invalid-field-type', lp)
                        continue
                    lt = typed(f, label, lp, {'mip'}, 'unknown-label-type')
                    if lt == 'mip':
                        for key in ('label_id', 'entra_tenant_id'):
                            if key not in label:
                                f.error('missing-field', lp + '.' + key)
                            elif not (key == 'entra_tenant_id' and label[key] is None) and (not isinstance(label[key], str) or not re.fullmatch(GUID, label[key])):
                                f.error('invalid-guid', lp + '.' + key)
                        f.extras(label, {'type', 'label_id', 'entra_tenant_id'}, lp)
            f.extras(labels, {'type', 'labels', 'reason'}, p)
        elif typ in ('unreadable', 'not_checked'):
            reason(f, labels, p, {'encrypted', 'legacy_binary', 'damaged', 'too_large'} if typ == 'unreadable' else {'time_limit', 'failed', 'not_supported'})
            f.extras(labels, {'type', 'reason'}, p)
        elif typ == 'not_applicable':
            if 'reason' in labels:
                f.error('forbidden-field', p + '.reason')
            f.extras(labels, {'type', 'reason'}, p)
    content = f.object(obj, 'content', path)
    if content is not None:
        p = path + '.content'
        typ = typed(f, content, p, {'base64', 'not_sent'}, 'unknown-content-type')
        if typ == 'base64':
            data = f.field(content, 'data', p, str)
            if data is not None and decode64(data, True) is None:
                f.error('invalid-content-base64', p + '.data')
            f.extras(content, {'type', 'data'}, p)
        elif typ == 'not_sent':
            reason(f, content, p, {'not_supported', 'not_enabled'})
            f.extras(content, {'type', 'reason'}, p)
    f.extras(obj, {'file_name', 'media_type', 'size_bytes', 'sensitivity_labels', 'content'}, path)


def frame(f, raw, path):
    if len(raw) > 67108864:
        f.error('request-body-too-large', path)
        return None
    obj = f.parse(raw, path)
    if obj is None:
        return None
    if not isinstance(obj, dict):
        f.error('invalid-json-root', path)
        return None
    typ = typed(f, obj, path, {'prompt', 'tool_call', 'file'}, 'unknown-frame-type')
    f.field(obj, 'request_id', path, str, nonempty=True)
    for key in ('tenant_id', 'session_id'):
        f.field(obj, key, path, str, nullable=True)
    actor = f.object(obj, 'actor', path)
    if actor is not None:
        ap = path + '.actor'
        at = typed(f, actor, ap, {'user'}, 'unknown-actor-type')
        if at == 'user':
            for key in ('id', 'email_address'):
                f.field(actor, key, ap, str, nullable=True)
            f.extras(actor, {'type', 'id', 'email_address'}, ap)
    source = f.object(obj, 'source', path)
    if source is not None:
        sp = path + '.source'
        app = f.field(source, 'application', sp, str, nonempty=True)
        if app is not None and app not in {'claude-ai', 'claude-code', 'cowork', 'config-test'}:
            f.note('unknown-source-application', sp + '.application')
        f.extras(source, {'application'}, sp)
    if 'metadata' in obj:
        metadata = f.object(obj, 'metadata', path)
        if metadata is not None:
            for key, value in metadata.items():
                if not isinstance(value, str):
                    f.error('invalid-metadata-value', path + '.metadata.' + key)
                else:
                    f.note('unknown-metadata-key', path + '.metadata.' + key)
    if typ in ('prompt', 'tool_call'):
        if 'file' in obj:
            f.error('forbidden-field', path + '.file')
        f.field(obj, 'model', path, str, nullable=True)
        arr = f.field(obj, 'messages', path, list)
        if arr is not None:
            messages(f, arr, path + '.messages', typ)
        f.extras(obj, {'type', 'request_id', 'tenant_id', 'session_id', 'actor', 'source', 'metadata', 'model', 'messages', 'file'}, path)
    elif typ == 'file':
        for key in ('messages', 'model'):
            if key in obj:
                f.error('forbidden-field', path + '.' + key)
        file = f.object(obj, 'file', path)
        if file is not None:
            file_schema(f, file, path + '.file')
        f.extras(obj, {'type', 'request_id', 'tenant_id', 'session_id', 'actor', 'source', 'metadata', 'file', 'messages', 'model'}, path)
    return obj
