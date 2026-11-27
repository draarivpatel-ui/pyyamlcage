# Contributing

Thank you for helping improve `pyyamlcage`.

## Ground rules

- Keep runtime dependencies at zero.
- Support Python 3.9 through 3.13.
- Fail closed. Unsupported YAML syntax must not be guessed at.
- Add regression tests for every parser, serializer, auditor or CLI change.
- Do not weaken a default security policy without a documented opt-in and
  tests proving the default still protects callers.
- Keep generated files, bytecode caches and build output out of version
  control.

## Local verification

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
python3 -m build
python3 scripts/check_dist.py
```

The project intentionally uses `unittest` from the standard library. Tests are
in `tests/` and must not require network access or third-party packages.

## Security reports

Do not open a public issue for a vulnerability that is not yet public. Follow
`SECURITY.md` instead.
