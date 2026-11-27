# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Reporting a vulnerability

Please report vulnerabilities privately through the repository owner's GitHub
security advisory flow when available. If that flow is not enabled yet, open a
minimal public issue that asks for a private contact path and does not include
a proof of concept, exploit input, secrets or production data.

When reporting, include:

- The `pyyamlcage` version and Python version
- A minimal input or call sequence that demonstrates the issue
- The expected security boundary and the actual behavior
- Whether the issue depends on a nondefault option such as aliases, merge keys
  or safe tags

## Scope

In scope:

- Parser differentials that bypass duplicate-key, tag, merge-key or
  prototype-key policy
- Alias expansion that exceeds configured resource budgets
- Depth, node, byte or output limits that can be bypassed
- UTF-8, BOM, surrogate or control-character confusion
- CLI file-handling or terminal-injection weaknesses
- Serializer output that reparses to a different value or type

Out of scope:

- Risks created only by evaluating untrusted data after it leaves this library
- Vulnerabilities in third-party YAML parsers except as comparative examples
- Attacks requiring write access to the victim's project files
