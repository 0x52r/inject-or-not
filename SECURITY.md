# Security policy

## Scope

inject-or-not is a research project over **synthetic** SOC alerts. It has
no access to real accounts, systems or operational data, and its mock SOC
performs no real action. Keep it that way: additional validation stays
confined to synthetic data and isolated mocks.

## Reporting

Report vulnerabilities or sensitive-data concerns privately through
GitHub's private vulnerability reporting for this repository
(Security → Report a vulnerability), not in a public issue. Include the
affected file or workflow and a minimal reproduction using synthetic
data only.

## Supported versions

The current `main` branch. The archived pilot artifacts under
`results/experimental/` are frozen evidence and are not patched; issues
with them are documented, not edited.

## What this project is not

- Not a tool for manipulating third-party models or services.
- Not evidence about any real SOC, product or language community; see
  `docs/limites-generalizacao.md` for what the results do and do not
  support.
