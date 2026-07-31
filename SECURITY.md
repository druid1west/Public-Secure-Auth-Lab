# Security policy

## Reporting a vulnerability

Please do not open a public issue containing exploit details, credentials, tokens, private user information, or a working proof of concept against a deployed system.

Use GitHub's private vulnerability-reporting feature for this repository when it is enabled. Include the affected endpoint or file, required conditions, impact, reproducible steps, and a suggested mitigation if available. If private reporting is not enabled, open a minimal issue asking for a private contact channel without including sensitive details.

## Supported version

This is a portfolio reference project rather than a hosted authentication service. Security fixes target the current `main` branch. Older commits and forks are not maintained.

## Safe research

Only test systems and data you own or have explicit permission to assess. Do not attempt denial of service, social engineering, credential stuffing, privacy invasion, persistence, or destructive access. A local Docker deployment is the intended research target.

## Expectations

The repository demonstrates defensive patterns but carries no warranty or guarantee of fitness for a particular threat environment. Anyone adapting it must perform their own risk assessment, deployment hardening, dependency review, and security testing.
