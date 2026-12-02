# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a vulnerability

PhishParse parses untrusted email files, so parser safety matters. If you find a vulnerability — for example a crafted `.eml` that crashes the parser, escapes defanging, or causes a live URL to appear in a report — please report it privately instead of opening a public issue:

- Open a [GitHub security advisory](https://github.com/faizi-cybsec/PhishParse/security/advisories/new), or
- Contact the author via the profile at https://github.com/faizi-cybsec

Please include a minimal sample `.eml` that reproduces the issue (fictional domains and TEST-NET IPs only). You will get a response within a few days.

## Analyst safety note

PhishParse defangs every IOC in its output, but the `.eml` files you feed it are live evidence. Handle them like any suspicious attachment: analyse on an isolated machine, never open extracted links from an analyst workstation, and detonate URLs only in a sandbox.
