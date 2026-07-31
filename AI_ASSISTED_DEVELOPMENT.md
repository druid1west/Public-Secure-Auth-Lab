# AI-assisted development notes

AI assistance was used to accelerate project scaffolding, documentation drafting, test-case generation, and iterative review. It did not replace the need to understand or validate the security design.

## Human-review principles

- Security claims should map to readable source and executable tests.
- Generated code should be treated as untrusted until formatted, linted, tested, and reviewed.
- Dependencies and APIs should be checked against their authoritative documentation.
- Secrets, production data, private repositories, and credentials should not be copied into prompts or public examples.
- A passing test suite establishes the tested behavior, not the absence of every vulnerability.
- A public deployment still needs independent review, operational controls, monitoring, and incident-response ownership.

## What to inspect first

Reviewers can begin with:

1. `app/core/security.py` for password, opaque-token, and JWT primitives.
2. `app/services/auth.py` for rotation, replay detection, and revocation.
3. `app/api/auth.py` for cookie, CSRF, and outward error behavior.
4. `app/core/config.py` for production startup guardrails.
5. `tests/` for the stated security contract and negative cases.

The useful portfolio signal is not that AI was involved; it is that the result is understandable, testable, reviewable, and honest about its boundaries.
