# Security Policy

## Supported versions

Security fixes are provided for the latest released minor version of Vibe Coding QA.

## Reporting a vulnerability

Do **not** open a public issue for a suspected vulnerability. Report it privately to the maintainer
(add a dedicated security contact address before public launch) with:

- a description of the issue and its impact,
- the affected version and component,
- steps to reproduce or a proof of concept,
- any suggested mitigation.

Please allow a reasonable disclosure window while the report is triaged and fixed. We will confirm
receipt, investigate, and credit reporters who wish to be acknowledged.

## Scope notes

- Vibe Coding QA runs locally by default and binds to loopback.
- Optional AI providers and the Security Lab worker send data outside the host only when the
  operator explicitly configures them; review provider and worker data handling before enabling.
- Findings from static analysis are evidence-backed leads, not proof of exploitability.
