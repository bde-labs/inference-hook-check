# inference-hook-check

Validate saved Claude Enterprise Inference Hooks traffic and signatures offline.

[![Checks](https://github.com/bde-labs/inference-hook-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/inference-hook-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT](https://img.shields.io/badge/license-MIT-green)

## Quickstart

From a checkout, try a signed synthetic capture:

```sh
uvx --from git+https://github.com/bde-labs/inference-hook-check inference-hook-check --secret whsec_+/+/ECAwQFBgcICQoLDA0PvvvgECAwQFBgcICQoLDA0= --now 1764950400 samples/clean-prompt.json
# ok
pipx install git+https://github.com/bde-labs/inference-hook-check
inference-hook-check samples/bad-non-200-deny.json
# error: non-200-status response.status
python3 -B -m inference_hook_check --secret whsec_+/+/ECAwQFBgcICQoLDA0PvvvgECAwQFBgcICQoLDA0= --now 1764950400 samples/clean-tool-call.json
# ok
```

Use `--mode frame` for a raw request body and `--mode verdict` for a raw response body. Verdict mode accepts `--status`; capture mode accepts repeated `--secret` values and `--now` for verification. Without a signing key, a valid signature header is reported as unverified.

## What it checks

The checker validates capture envelopes, fixed headers, body sizes, Standard Webhooks HMAC signatures, request frame schemas, and verdict responses. It reports unknown fields and supported forward-compatible variants as notes.

## Scope and non-goals

The rules reflect Anthropic's published documentation as of December 2026. The tool works offline on saved data; it is not a live server and does not perform DLP scanning.

## Contributing

Issues, synthetic fixtures, and pull requests are welcome. Run `bash check` before submitting changes.
