from __future__ import annotations

import base64
import copy
import json
import io
import unittest
from pathlib import Path
from unittest.mock import patch
from inference_hook_check import cli
from inference_hook_check.cli import run

TEST_WHSEC = 'whsec_+/+/ECAwQFBgcICQoLDA0PvvvgECAwQFBgcICQoLDA0='
ROTATION_WHSEC = 'whsec_/ty6mP7cupj+3LqY/ty6mP7cupj+3LqY/ty6mP7cupg='
REF_NOW = '1764950400'
SAMPLES = Path(__file__).resolve().parent.parent / 'samples'


def encode(value):
    return json.dumps(value, separators=(',', ':')).encode()


def base_frame():
    return {'type': 'prompt', 'request_id': 'req-1', 'tenant_id': None, 'session_id': None, 'actor': {'type': 'user', 'id': None, 'email_address': None}, 'source': {'application': 'claude-ai'}, 'model': None, 'messages': []}


class Tests(unittest.TestCase):
    def check(self, raw, mode='frame', args=()):
        return run(['--mode', mode, *args, 'memory'], lambda _: raw)

    def frame(self, value):
        return self.check(encode(value))

    def sample(self, name, signed=True):
        args = ['--secret', TEST_WHSEC, '--now', REF_NOW] if signed else []
        return self.check((SAMPLES / name).read_bytes(), 'capture', args)

    def test_cli_missing_path(self):
        self.assertEqual(run([])[0], 2)

    def test_cli_extra_positional_path(self):
        self.assertEqual(run(['a', 'b'])[0], 2)

    def test_cli_unknown_option(self):
        self.assertEqual(run(['--wat', 'x']), (2, '', 'unknown option: --wat\n'))

    def test_cli_missing_mode_value(self):
        self.assertEqual(run(['--mode'])[2], 'missing value for --mode\n')

    def test_cli_invalid_mode_value(self):
        self.assertEqual(run(['--mode', 'bad', 'x'])[2], 'invalid --mode: bad\n')

    def test_cli_missing_secret_value(self):
        self.assertEqual(run(['--secret'])[2], 'missing value for --secret\n')

    def test_cli_missing_now_value(self):
        self.assertEqual(run(['--now'])[2], 'missing value for --now\n')

    def test_cli_invalid_now_value(self):
        for value in ('x', '+1', '01', '1\n', '-1'):
            self.assertEqual(run(['--now', value, 'x'])[0], 2)
            self.assertTrue(run(['--now', value, 'x'])[2].startswith('invalid --now:'))

    def test_cli_missing_status_value(self):
        self.assertEqual(run(['--status'])[2], 'missing value for --status\n')

    def test_cli_invalid_status_value(self):
        for value in ('99', '600', 'abc', '200\n'):
            self.assertTrue(run(['--status', value, 'x'])[2].startswith('invalid --status:'))

    def test_cli_secret_without_now(self):
        self.assertEqual(run(['--secret', 'x', 'p'])[2], '--now is required when --secret is provided\n')

    def test_cli_secret_or_now_outside_capture_mode(self):
        for flag in ('--secret', '--now'):
            self.assertEqual(run(['--mode', 'frame', flag, '1', 'p'])[2], '--secret and --now are only valid in capture mode\n')

    def test_cli_status_outside_verdict_mode(self):
        self.assertEqual(run(['--status', '200', 'p'])[2], '--status is only valid in verdict mode\n')

    def test_io_not_found_directory_unreadable_and_empty_path(self):
        for exc, message in [(FileNotFoundError, 'not-found'), (IsADirectoryError, 'not-file'), (OSError, 'not-readable')]:
            def read(_):
                raise exc()
            self.assertEqual(run(['x'], read), (2, '', message + '\n'))
        self.assertEqual(run(['']), (2, '', 'not-found\n'))

    def test_strict_json_rejects_utf8_bom(self):
        self.assertIn('utf8-bom', self.check(b'\xef\xbb\xbf{}')[1])

    def test_strict_json_rejects_invalid_utf8(self):
        self.assertIn('invalid-utf8', self.check(b'\xff')[1])

    def test_strict_json_rejects_nan_and_infinity(self):
        for value in (b'NaN', b'Infinity', b'-Infinity'):
            self.assertIn('invalid-json', self.check(value)[1])

    def test_strict_json_rejects_duplicate_json_key(self):
        self.assertIn('duplicate-json-key', self.check(b'{"x":1,"x":2}')[1])
        for section in ('request', 'response'):
            raw = ('{"' + section + '.headers":{"x":1,"x":2}}').encode()
            self.assertEqual(self.check(raw, 'capture'), (1, 'error: duplicate-json-key capture\n', ''))

    def test_strict_json_depth_64_allowed_and_65_rejected(self):
        self.assertNotIn('json-too-deep', self.check(b'[' * 64 + b']' * 64)[1])
        self.assertIn('json-too-deep', self.check(b'[' * 65 + b']' * 65)[1])

    def test_capture_rejects_non_object_root_and_empty_capture(self):
        self.assertIn('invalid-json-root', self.check(b'[]', 'capture')[1])
        self.assertIn('empty-capture', self.check(b'{}', 'capture')[1])

    def test_capture_rejects_unknown_wrapper_fields(self):
        self.assertIn('invalid-capture-field capture.x', self.check(b'{"x":1}', 'capture')[1])

    def test_capture_secret_or_now_on_response_only_fails_closed(self):
        self.assertIn('missing-request', self.sample('bad-non-200-deny.json')[1])

    def test_capture_ambiguous_body_and_body_base64(self):
        obj = {'response': {'status': 200, 'body': '{}', 'body_base64': 'e30='}}
        self.assertIn('ambiguous-body response', self.check(encode(obj), 'capture')[1])

    def test_capture_body_base64_valid_and_invalid(self):
        obj = {'response': {'status': 200, 'body_base64': base64.b64encode(b'{"action":"allow"}').decode()}}
        self.assertEqual(self.check(encode(obj), 'capture')[0], 0)
        obj['response']['body_base64'] = 'AB=='
        self.assertIn('invalid-body-base64', self.check(encode(obj), 'capture')[1])

    def capture_obj(self):
        return json.loads((SAMPLES / 'clean-prompt.json').read_text())

    def capture_check(self, obj, args=()):
        return self.check(encode(obj), 'capture', args)

    def test_headers_case_insensitive_lookup_passes(self):
        obj = self.capture_obj(); obj['request']['headers'] = {k.upper(): v for k, v in obj['request']['headers'].items()}
        self.assertEqual(self.capture_check(obj, ['--secret', TEST_WHSEC, '--now', REF_NOW])[0], 0)

    def test_headers_rejects_exact_and_case_duplicate_headers(self):
        raw = b'{"response":{"status":200,"headers":{"X":"1","x":"2","X":"3"},"body":"{\\"action\\":\\"allow\\"}"}}'
        self.assertEqual(self.check(raw, 'capture')[1].count('duplicate-header response.headers.x'), 1)
        for section in ('request', 'response'):
            for value in ('{"a":1,"a":2}', '[{"a":1,"a":2}]'):
                raw = ('{"' + section + '":{"headers":{"X":' + value + '}}}').encode()
                self.assertEqual(self.check(raw, 'capture'), (1, 'error: duplicate-json-key capture\n', ''))

    def test_headers_rejects_non_string_header_value(self):
        obj = self.capture_obj(); obj['request']['headers']['x'] = 4
        self.assertIn('invalid-header-value request.headers.x', self.capture_check(obj)[1])

    def test_headers_missing_and_wrong_fixed_headers(self):
        obj = self.capture_obj(); del obj['request']['headers']['content-type']; obj['request']['headers']['user-agent'] = 'x'
        out = self.capture_check(obj)[1]
        self.assertIn('missing-header request.headers.content-type', out); self.assertIn('invalid-header-value request.headers.user-agent', out)

    def test_headers_rejects_compressed_request_and_allows_identity(self):
        obj = self.capture_obj(); obj['request']['headers']['content-encoding'] = 'gzip'
        self.assertIn('request-compressed', self.capture_check(obj)[1]); obj['request']['headers']['content-encoding'] = 'IDENTITY'
        self.assertNotIn('request-compressed', self.capture_check(obj)[1])

    def test_request_body_64mib_limit_boundary(self):
        obj = self.capture_obj()
        frame_body = obj['request']['body'].encode()
        prefix = b'{"request":{"headers":' + encode(obj['request']['headers']) + b',"body":'
        # Spaces after the frame are valid JSON and count toward the raw body size.
        quoted_body = encode(obj['request']['body'])
        for size in (67108864, 67108865):
            raw = prefix + quoted_body[:-1] + b' ' * (size - len(frame_body)) + b'"}}'
            code, out, err = self.check(raw, 'capture')
            if size == 67108864:
                self.assertEqual((code, out, err), (0, 'note: signature-unverified request.headers.webhook-signature\nok\n', ''))
            else:
                self.assertEqual((code, out, err), (1, 'error: request-body-too-large request.body\nnote: signature-unverified request.headers.webhook-signature\n', ''))

    def test_webhook_id_mismatch_and_empty(self):
        obj = self.capture_obj(); obj['request']['headers']['webhook-id'] = 'different'
        self.assertIn('webhook-id-mismatch', self.capture_check(obj)[1]); obj['request']['headers']['webhook-id'] = ''
        self.assertIn('invalid-header-value request.headers.webhook-id', self.capture_check(obj)[1])
        obj['request']['headers']['webhook-id'] = '\ud800'
        self.assertEqual(self.capture_check(obj, ['--secret', TEST_WHSEC, '--now', REF_NOW]),
                         (1, 'error: invalid-header-value request.headers.webhook-id\n', ''))

    def test_webhook_timestamp_strict_digits_rejects_spaces_signs_underscores_newline(self):
        obj = self.capture_obj()
        for v in (' 1', '+1', '-1', '1_0', '1\n'):
            obj['request']['headers']['webhook-timestamp'] = v
            self.assertIn('invalid-timestamp', self.capture_check(obj)[1])

    def test_webhook_timestamp_tolerance_300_passes_and_301_fails(self):
        obj = self.capture_obj()
        for delta in (-301, -300, 300, 301):
            obj['request']['headers']['webhook-timestamp'] = str(int(REF_NOW) + delta)
            self.assertEqual('timestamp-out-of-window' in self.capture_check(obj, ['--now', REF_NOW])[1], abs(delta) > 300)

    def test_signing_key_standard_base64_with_plus_slash_and_optional_prefix(self):
        for key in (TEST_WHSEC, TEST_WHSEC[6:]):
            self.assertEqual(self.sample('clean-prompt.json')[0], 0)
            self.assertEqual(self.capture_check(self.capture_obj(), ['--secret', key, '--now', REF_NOW])[0], 0)

    def test_signing_key_rejects_urlsafe_unpadded_noncanonical_and_empty(self):
        for key in ('-_==', 'YQ', 'AB==', ''):
            self.assertIn('invalid-secret', self.capture_check(self.capture_obj(), ['--secret', key, '--now', REF_NOW])[1])

    def test_signing_key_rotation_list_matches_second_key(self):
        self.assertEqual(self.capture_check(self.capture_obj(), ['--secret', ROTATION_WHSEC, '--secret', TEST_WHSEC, '--now', REF_NOW])[0], 0)

    def test_signing_key_mixed_valid_and_invalid_reports_invalid_secret(self):
        out = self.capture_check(self.capture_obj(), ['--secret', 'bad', '--secret', TEST_WHSEC, '--now', REF_NOW])[1]
        self.assertIn('invalid-secret cli.secret[0]', out); self.assertNotIn('signature-mismatch', out)

    def test_signature_header_rejects_tabs_double_space_non_ascii_and_bad_tokens(self):
        obj = self.capture_obj()
        for sig in ('a\tb', 'a  b', 'é', 'bad'):
            obj['request']['headers']['webhook-signature'] = sig
            self.assertIn('invalid-signature-', self.capture_check(obj)[1])

    def test_signature_header_missing_v1_and_unknown_version_note(self):
        obj = self.capture_obj(); obj['request']['headers']['webhook-signature'] = 'v2,YQ=='
        out = self.capture_check(obj)[1]
        self.assertIn('missing-v1-signature', out); self.assertIn('unknown-signature-version', out)

    def test_signature_raw_body_whitespace_tamper_fails(self):
        self.assertEqual(self.sample('bad-raw-body-tamper.json')[1], 'error: signature-mismatch request.headers.webhook-signature\n')

    def test_capture_without_secret_emits_signature_unverified_note(self):
        self.assertIn('note: signature-unverified request.headers.webhook-signature', self.capture_check(self.capture_obj())[1])
        missing = self.capture_obj()
        del missing['request']['body']
        self.assertIn('note: signature-unverified request.headers.webhook-signature', self.capture_check(missing)[1])
        ambiguous = self.capture_obj()
        ambiguous['request']['body_base64'] = 'e30='
        self.assertIn('note: signature-unverified request.headers.webhook-signature', self.capture_check(ambiguous)[1])
        invalid_b64 = self.capture_obj()
        del invalid_b64['request']['body']
        invalid_b64['request']['body_base64'] = 'AB=='
        self.assertIn('note: signature-unverified request.headers.webhook-signature', self.capture_check(invalid_b64)[1])

    def test_common_fields_missing_and_bad_types(self):
        out = self.frame({'type': 1, 'request_id': '', 'tenant_id': 4, 'session_id': False, 'actor': [], 'source': None})[1]
        for name in ('type', 'request_id', 'tenant_id', 'session_id', 'actor', 'source'):
            self.assertIn('invalid-field-type frame.' + name, out)

    def test_actor_user_nullable_fields_and_unknown_actor_type_note(self):
        obj = base_frame(); self.assertEqual(self.frame(obj)[0], 0)
        obj['actor'] = {'type': 'future'}; self.assertIn('unknown-actor-type', self.frame(obj)[1])

    def test_metadata_optional_string_values_rejects_null_and_non_string(self):
        obj = base_frame(); obj['metadata'] = None; self.assertIn('invalid-field-type frame.metadata', self.frame(obj)[1])
        obj['metadata'] = {'good': 'x', 'bad': 1}; out = self.frame(obj)[1]
        self.assertIn('invalid-metadata-value', out); self.assertIn('unknown-metadata-key', out)

    def test_prompt_frame_all_content_blocks_valid_and_empty_messages(self):
        obj = base_frame(); self.assertEqual(self.frame(obj)[0], 0)
        obj['messages'] = [{'role':'user','content':[{'type':'text','text':''},{'type':'tool_use','id':None,'tool_name':None,'input':None},{'type':'tool_result','content':'','is_error':False,'tool_name':None,'tool_use_id':None},{'type':'attachment','file_name':None,'media_type':None,'text':None,'size_bytes':0}]}]
        self.assertEqual(self.frame(obj)[0], 0)

    def test_prompt_frame_forbids_file_and_tool_info_even_when_null(self):
        obj = base_frame(); obj['file'] = None; obj['messages'] = [{'role':'user','content':[{'type':'tool_use','id':None,'tool_name':None,'input':None,'tool_info':None}]}]
        out = self.frame(obj)[1]; self.assertIn('forbidden-field frame.file', out); self.assertIn('forbidden-field frame.messages[0].content[0].tool_info', out)

    def test_prompt_frame_text_and_tool_result_reject_null_and_int_is_error(self):
        obj = base_frame(); obj['messages'] = [{'role':'user','content':[{'type':'text','text':None},{'type':'tool_result','content':None,'is_error':1,'tool_name':None,'tool_use_id':None}]}]
        self.assertEqual(self.frame(obj)[1].count('invalid-field-type'), 3)

    def test_prompt_frame_attachment_rejects_negative_and_bool_size_bytes(self):
        obj = base_frame(); b = {'type':'attachment','file_name':None,'media_type':None,'text':None,'size_bytes':-1}; obj['messages'] = [{'role':'user','content':[b]}]
        for value in (-1, True):
            b['size_bytes'] = value; self.assertIn('invalid-field-value', self.frame(obj)[1])

    def tool_frame(self):
        obj = base_frame(); obj['type'] = 'tool_call'; obj['messages'] = [{'role':'assistant','content':[{'type':'tool_use','id':None,'tool_name':None,'input':None,'tool_info':{'type':'client'}}]}]
        return obj

    def test_tool_call_frame_valid_with_earlier_messages_and_minimal_tool_info(self):
        obj = self.tool_frame(); obj['messages'].insert(0, {'role':'user','content':[]}); self.assertEqual(self.frame(obj)[0], 0)

    def test_tool_call_frame_rejects_empty_messages_non_assistant_last_and_no_tool_use(self):
        obj = self.tool_frame(); obj['messages'] = []; self.assertIn('empty-tool-call-messages', self.frame(obj)[1])
        obj['messages'] = [{'role':'user','content':[]}]; out = self.frame(obj)[1]
        self.assertIn('invalid-tool-call-last-role', out); self.assertIn('missing-tool-use-block', out)

    def test_tool_call_frame_rejects_missing_tool_info_and_null_tool_info_fields(self):
        obj = self.tool_frame(); b = obj['messages'][0]['content'][0]; del b['tool_info']
        self.assertIn('missing-field', self.frame(obj)[1]); b['tool_info'] = {'type':'client','extra':None}
        self.assertIn('null-tool-info-field', self.frame(obj)[1])
        earlier = self.tool_frame()
        earlier['messages'].insert(0, {'role': 'assistant', 'content': [{'type': 'tool_use', 'id': None, 'tool_name': None, 'input': None}]})
        self.assertEqual(self.frame(earlier), (1, 'error: missing-field frame.messages[0].content[0].tool_info\n', ''))

    def test_tool_call_frame_origin_verified_origin_coupling(self):
        obj = self.tool_frame(); info = obj['messages'][0]['content'][0]['tool_info']; info['origin'] = 'x'
        self.assertIn('missing-verified-origin', self.frame(obj)[1]); del info['origin']; info['verified_origin'] = True
        self.assertIn('unexpected-verified-origin', self.frame(obj)[1])

    def test_tool_call_frame_unknown_tool_info_type_emits_note(self):
        obj = self.tool_frame(); obj['messages'][0]['content'][0]['tool_info']['type'] = 'future'
        self.assertIn('unknown-tool-info-type', self.frame(obj)[1])

    def file_frame(self):
        obj = base_frame(); obj['type'] = 'file'; del obj['messages']; del obj['model']
        obj['file'] = {'file_name':'x','media_type':'text/plain','size_bytes':None,'sensitivity_labels':{'type':'found','labels':[]},'content':{'type':'base64','data':''}}
        return obj

    def test_file_frame_forbids_messages_and_model_even_when_null(self):
        obj = self.file_frame(); obj['messages'] = None; obj['model'] = None
        self.assertEqual(self.frame(obj)[1].count('forbidden-field'), 2)

    def test_file_frame_size_bytes_allows_null_and_caller_mismatch_rejects_negative_bool(self):
        obj = self.file_frame(); self.assertEqual(self.frame(obj)[0], 0); obj['file']['size_bytes'] = 123; self.assertEqual(self.frame(obj)[0], 0)
        for v in (-1, True):
            obj['file']['size_bytes'] = v; self.assertIn('invalid-field-value', self.frame(obj)[1])

    def test_file_frame_sensitivity_labels_found_0_and_16_pass_17_fails_forbids_reason(self):
        obj = self.file_frame(); labels = obj['file']['sensitivity_labels']; label = {'type':'mip','label_id':'01234567-89ab-cdef-0123-456789abcdef','entra_tenant_id':None}
        for n in (0, 16):
            labels['labels'] = [label] * n; self.assertEqual(self.frame(obj)[0], 0)
        labels['labels'] = [label] * 17; labels['reason'] = None; out = self.frame(obj)[1]
        self.assertIn('too-many-sensitivity-labels', out); self.assertIn('forbidden-field', out)

    def test_file_frame_mip_guid_strict_lowercase_no_braces_no_newline_nullable_tenant(self):
        obj = self.file_frame(); label = {'type':'mip','label_id':'01234567-89ab-cdef-0123-456789abcdef','entra_tenant_id':None}; obj['file']['sensitivity_labels']['labels'] = [label]
        self.assertEqual(self.frame(obj)[0], 0)
        for v in (label['label_id'].upper(), '{'+label['label_id']+'}', label['label_id']+'\n'):
            label['label_id'] = v; self.assertIn('invalid-guid', self.frame(obj)[1])

    def test_file_frame_sensitivity_labels_unreadable_not_applicable_not_checked_and_unknown_reasons(self):
        obj = self.file_frame()
        for typ in ('unreadable','not_checked'):
            obj['file']['sensitivity_labels'] = {'type':typ,'reason':'future'}; self.assertIn('unknown-reason', self.frame(obj)[1])
        obj['file']['sensitivity_labels'] = {'type':'not_applicable','reason':None}; self.assertIn('forbidden-field', self.frame(obj)[1])

    def test_file_frame_content_base64_empty_and_canonical_rejects_urlsafe_and_noncanonical(self):
        obj = self.file_frame(); content = obj['file']['content']
        for v in ('', 'YQ=='):
            content['data'] = v; self.assertEqual(self.frame(obj)[0], 0)
        for v in ('-_==', 'AB=='):
            content['data'] = v; self.assertIn('invalid-content-base64', self.frame(obj)[1])

    def test_file_frame_content_not_sent_and_unknown_types_emit_notes(self):
        obj = self.file_frame(); obj['file']['content'] = {'type':'not_sent','reason':'future'}; self.assertIn('unknown-reason', self.frame(obj)[1])
        obj['file']['content'] = {'type':'future'}; self.assertIn('unknown-content-type', self.frame(obj)[1])

    def test_unknown_top_level_frame_type_validates_common_fields_and_emits_note(self):
        obj = base_frame(); obj['type'] = 'future'; del obj['request_id']; out = self.frame(obj)[1]
        self.assertIn('unknown-frame-type', out); self.assertIn('missing-field frame.request_id', out)

    def test_verdict_non_200_status_and_bool_status_rejected(self):
        obj = {'response': {'status': True, 'body':'{"action":"deny"}'}}
        self.assertIn('invalid-field-type response.status', self.capture_check(obj)[1]); obj['response']['status'] = 403
        self.assertIn('non-200-status', self.capture_check(obj)[1])

    def test_verdict_compressed_response_header_rejected_and_identity_allowed(self):
        obj = {'response': {'status':200, 'body':'{"action":"allow"}', 'headers':{'content-encoding':'gzip'}}}
        self.assertIn('response-compressed', self.capture_check(obj)[1]); obj['response']['headers']['content-encoding'] = 'identity'; self.assertEqual(self.capture_check(obj)[0], 0)

    def test_verdict_response_64kib_exact_passes_and_plus_one_fails(self):
        raw = b'{"action":"allow"}' + b' ' * (65536 - len(b'{"action":"allow"}'))
        self.assertEqual(self.check(raw, 'verdict')[0], 0); self.assertIn('response-body-too-large', self.check(raw + b' ', 'verdict')[1])

    def test_verdict_action_missing_wrong_type_and_invalid_value(self):
        for obj, code in [({}, 'missing-field'), ({'action':None}, 'invalid-field-type'), ({'action':'later'}, 'invalid-verdict-action')]:
            self.assertIn(code, self.check(encode(obj), 'verdict')[1])

    def test_verdict_deny_reason_length_500_passes_501_fails_and_rejected_on_allow(self):
        obj = {'action':'deny','deny_reason':'x'*500}; self.assertEqual(self.check(encode(obj), 'verdict')[0], 0)
        obj['deny_reason'] += 'x'; self.assertIn('deny-reason-too-long', self.check(encode(obj), 'verdict')[1]); obj['action'] = 'allow'; self.assertIn('deny-reason-on-allow', self.check(encode(obj), 'verdict')[1])

    def test_verdict_reference_id_length_50_passes_51_fails_empty_and_bad_chars_and_newline_fail(self):
        obj = {'action':'deny','reference_id':'x'*50}; self.assertEqual(self.check(encode(obj), 'verdict')[0], 0)
        obj['reference_id'] += 'x'; self.assertIn('reference-id-too-long', self.check(encode(obj), 'verdict')[1])
        for value in ('', 'bad space', 'x\n'):
            obj['reference_id'] = value; self.assertIn('invalid-reference-id', self.check(encode(obj), 'verdict')[1])

    def test_standalone_frame_mode_clean_and_oversized(self):
        self.assertEqual(self.frame(base_frame())[0], 0); self.assertIn('request-body-too-large', self.check(b' '*67108865)[1])

    def test_standalone_verdict_mode_default_200_and_custom_status_403(self):
        self.assertEqual(self.check(b'{"action":"allow"}', 'verdict')[0], 0)
        self.assertIn('non-200-status', self.check(b'{"action":"allow"}', 'verdict', ['--status','403'])[1])
        raw = b'{"action":"allow","\\ud800":1}'
        expected = 'note: unknown-field response.body.\\ud800\nok\n'
        self.assertEqual(self.check(raw, 'verdict'), (0, expected, ''))
        output = io.BytesIO()
        stdout = io.TextIOWrapper(output, encoding='utf-8', errors='strict')
        with patch.object(cli.sys, 'argv', ['inference-hook-check', '--mode', 'verdict', 'memory']), \
             patch.object(cli.Path, 'read_bytes', return_value=raw), \
             patch.object(cli.sys, 'stdout', stdout):
            self.assertEqual(cli.main(), 0)
            stdout.flush()
        self.assertEqual(output.getvalue(), expected.encode('utf-8'))

    def test_sample_clean_prompt_matches_expected_output(self):
        self.assertEqual(self.sample('clean-prompt.json'), (0, 'ok\n', ''))

    def test_sample_clean_tool_call_matches_expected_output(self):
        self.assertEqual(self.sample('clean-tool-call.json'), (0, 'ok\n', ''))

    def test_sample_clean_file_mip_matches_expected_output(self):
        self.assertEqual(self.sample('clean-file-mip.json'), (0, 'ok\n', ''))

    def test_sample_forward_compat_matches_expected_output(self):
        expected = 'note: unknown-signature-version request.headers.webhook-signature\nnote: unknown-actor-type request.body.actor.type\nnote: unknown-source-application request.body.source.application\nnote: unknown-metadata-key request.body.metadata.trace_env\nnote: unknown-message-role request.body.messages[0].role\nnote: unknown-content-block-type request.body.messages[0].content[0].type\nnote: unknown-field request.body.future_top_field\nnote: unknown-field response.body.policy_version\nok\n'
        self.assertEqual(self.sample('forward-compat.json'), (0, expected, ''))

    def test_sample_bad_raw_body_tamper_and_expired_timestamp_match_expected_output(self):
        self.assertEqual(self.sample('bad-raw-body-tamper.json')[1], 'error: signature-mismatch request.headers.webhook-signature\n')
        self.assertEqual(self.sample('bad-expired-timestamp.json')[1], 'error: timestamp-out-of-window request.headers.webhook-timestamp\n')

    def test_sample_bad_non_200_deny_and_verdict_limits_match_expected_output(self):
        self.assertEqual(self.sample('bad-non-200-deny.json', False)[1], 'error: non-200-status response.status\n')
        self.assertEqual(self.sample('bad-verdict-limits.json', False)[1], 'error: deny-reason-too-long response.body.deny_reason\nerror: invalid-reference-id response.body.reference_id\n')
