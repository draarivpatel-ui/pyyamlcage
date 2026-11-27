# Good first issues

These are bounded starter specifications for new contributors. Each item
should include unit tests and documentation when behavior changes.

1. **Line and column coverage.** Add tests proving representative syntax,
   duplicate-key, merge-key and alias errors carry accurate one-based line and
   column fields in block and flow collections.

2. **CLI help snapshot.** Add a stable smoke test for `pyyamlcage --help` and
   document every flag in the README CLI section.

3. **Option matrix documentation.** Generate a concise table of all parser
   options, defaults, types and security consequences without changing code.

4. **Folded scalar fixtures.** Add fixtures for folded block scalars with
   blank lines, more-indented lines and every chomping indicator.

5. **Serializer quoting corpus.** Expand the ambiguous string corpus with
   Unicode punctuation, URL-like strings, colon-like strings and strings that
   start with every YAML indicator.

6. **Audit JSON contract.** Add tests that freeze the public keys emitted by
   `AuditResult.to_dict()` and `Finding.to_dict()` so downstream automation can
   rely on them.

7. **Byte input mutation regression.** Add a test proving `max_bytes` is
   enforced before copying `bytearray` and `memoryview` input and again after
   copying.

8. **Windows CLI compatibility review.** Inspect file-opening and newline
   behavior for Windows compatibility and document any platform-specific skip
   conditions in tests.

9. **Error message quality pass.** Without changing stable error codes, make
   one confusing syntax error message more precise and add a regression test.

10. **Threat model examples.** Add one documentation example showing a safe
    migration from `yaml.safe_load` for a small application configuration,
    including how to handle multi-document input intentionally.
