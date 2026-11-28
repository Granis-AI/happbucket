# Contributing to hAppBucket

Thanks for looking. hAppBucket is early: the gateway core and the Holochain app are built, and the first release (`v0.1.0`) is ahead. The [README](./README.md) has the status table and the milestones.

## Ways to help

- **Try the quickstart** in the README and open an issue for anything that does not work as written, with your OS, Bun version and S3 client version.
- **Report S3 behaviour that differs from what your tool expects.** Include the exact command or request and the response.
- **Send a pull request** for a bug fix, a test, or a documentation fix. For anything larger, open an issue first so the design can be agreed before you write code.

Security problems are reported privately: see [SECURITY.md](./SECURITY.md).

## Set up

```bash
bun install
bun test
bun run typecheck
bun run check:quickstart   # needs the AWS CLI 2.13 or newer
```

Building the zomes needs Rust (the toolchain in `node-versions.json`) with the `wasm32-unknown-unknown` target and the Holochain `hc` CLI on your `PATH` (or set `HC_BIN`): `bun run build:zomes`.

## Pull requests

- Keep each pull request to 1 change, with a description of what it does and how you checked it.
- `bun test`, `bun run typecheck` and `bun run check:quickstart` pass.
- New behaviour comes with a test. A fix comes with a test that fails without it.
- Holochain versions are pinned on purpose (`holochain 0.7.1`, `hdk 0.7.1`, `hdi 0.8.1`, `@holochain/client 0.21.1`). Please do not change them in an unrelated pull request.
- Zome names, entry schemas and wire formats stay general-purpose and Holochain-native. Product-specific logic belongs in the application that uses hAppBucket.
- Never include secrets, keys or tokens in code, tests, logs or issue text.

A maintainer reviews every pull request by hand, with AI assistance for the review and for security checks, and runs the checks above locally before merging. This repository has no CI, so please run them yourself first.

## Licence of contributions

hAppBucket is licensed under either of the Apache License, Version 2.0 or the MIT licence, at your option. Unless you state otherwise, any contribution you intentionally submit for inclusion in the work, as defined in the Apache-2.0 licence, is dual licensed as above, without additional terms or conditions.

## Conduct

Participation is covered by the [Code of Conduct](./CODE_OF_CONDUCT.md).
