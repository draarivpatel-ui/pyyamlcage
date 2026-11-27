# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |
| < 1.0 | No |

Security fixes land on the latest 1.x release. Upgrade before reporting an issue that only reproduces on an older release.

## Reporting a vulnerability

Report suspected vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/draarivpatel-ui/pyyamlcage/security/advisories/new). Do not open a public issue for an unpatched vulnerability.

Include:

- The affected pyyamlcage version or commit.
- The Python version and operating system.
- A minimal input or call sequence that demonstrates the issue.
- The expected security boundary and the actual behavior.
- Whether the issue depends on a nondefault option such as aliases, merge keys or safe tags.

Do not include real credentials, tokens, cookies, private keys, customer data, YAML documents with secrets, or personal data in a report. Redact secrets before attaching logs.

## Acknowledgment and coordinated disclosure timeline

- We aim to acknowledge a vulnerability report within 3 business days.
- We aim to complete initial triage and severity assessment within 14 days.
- We aim to release a fix or documented mitigation within 90 days of confirming a vulnerability, sooner for high severity issues when practical.
- We coordinate public disclosure with the reporter. A public advisory is normally published after a fixed release is available or on a mutually agreed date.
- Credit is given in release notes and the advisory unless the reporter prefers otherwise.
- If a report is not accepted as a vulnerability, we will explain the reasoning before closing the advisory.

## Vulnerability handling process

1. Receive the private report through the GitHub security advisory.
2. Reproduce the issue, determine affected versions and assess severity.
3. Develop a fix with regression tests.
4. Publish the fixed state and prepare the advisory.
5. Publish coordinated disclosure notes with affected and fixed versions.

## Scope

In scope:

- Parser differentials that bypass duplicate-key, tag, merge-key or prototype-key policy.
- Alias expansion that exceeds configured resource budgets.
- Depth, node, byte or output limits that can be bypassed.
- UTF-8, BOM, surrogate or control-character confusion.
- CLI file-handling or terminal-injection weaknesses.
- Serializer output that reparses to a different value or type.

Out of scope:

- Risks created only by evaluating untrusted data after it leaves this library.
- Vulnerabilities in third-party YAML parsers except as comparative examples.
- Attacks requiring write access to the victim's project files.
