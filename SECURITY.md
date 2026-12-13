# Security Policy

Portchime uses GitHub's private vulnerability reporting to investigate security issues in the command-line interface (CLI), published packages, and release process.

## Reporting a Vulnerability

[Report a vulnerability privately on GitHub](https://github.com/portchime/portchime/security/advisories/new). Please keep the details out of public issues, discussions, and pull requests so that maintainers can investigate the issue before it is disclosed.

Include the following information when available to help reproduce the issue and assess its impact.

- The output of `portchime --version` or the affected commit, the operating system, and the CPU architecture
- How Portchime was installed (e.g. from crates.io, a GitHub release, or a local build)
- The steps to reproduce the issue, the expected behavior, and the actual behavior
- The potential impact and any conditions required to trigger the issue

Use a minimal example with sample service names and addresses. Remove credentials, private keys, and other sensitive data from any attachments. Note that `portchime config show` redacts addresses and ports but still displays service names.

## Supported Versions

Portchime is in alpha. Security fixes are made on `main` and included in the next applicable [release](https://github.com/portchime/portchime/releases). Earlier alpha releases do not receive backports. Reports affecting older versions are welcome if the issue may still affect the current release.

## Coordinated Disclosure

Please use the private report to coordinate disclosure with the maintainers so that affected users have a fix or mitigation available when the details become public.
