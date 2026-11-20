# Security policy

## Bugs in certfuzz itself

Report them as GitHub issues. Include the affected version or commit and steps
to reproduce.

## Bugs that certfuzz finds in other software

certfuzz is a tool for finding bugs in third-party X.509 and ASN.1 stacks.
Some findings, such as crashing inputs or certificates that bypass validation,
are security vulnerabilities in those projects.

- Coordinate disclosure with the affected upstream project before publishing
  such inputs, following that project's security policy.
- Do not file crashing or validation-bypassing inputs as public issues or pull
  requests in this repository.
- Findings that are only non-security divergences between implementations may
  be reported publicly.
