# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's private vulnerability reporting (open the repository's **Security** tab and choose **Report a vulnerability**) or by email at **security@happbucket.com**. Reports reach the maintainers only.

Please do not open a public issue for a security problem.

A useful report says what you found, how to reproduce it, which commit or version you tested, and what an attacker could do with it.

## Scope

hAppBucket is pre-release software. Nothing has been released yet, and the code on the default branch is the only supported version.

Especially relevant areas:

- request authentication (AWS SigV4 header and presigned URL verification, key rotation, revocation)
- the chunked encryption format and key handling
- the Holochain zomes (entry validation, capability grants)
- anything that could expose stored data, keys or access credentials

## Handling

Maintainers confirm the problem, prepare a fix privately, and publish a security advisory with the fix. Reporters are credited in the advisory unless they prefer otherwise.
