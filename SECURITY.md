# Security Policy

## Supported version

Security fixes are applied to the latest code on the `main` branch. There are no separately maintained release branches yet.

## Reporting a vulnerability

Please do not publish exploitable details in a public issue.

Use GitHub's private vulnerability reporting feature from the repository's **Security** tab when it is available. If private reporting is unavailable, contact the repository maintainer privately through their GitHub profile and include:

- A concise description and impact assessment
- Reproduction steps using an isolated, authorized environment
- Affected commit, endpoint, and configuration
- Any suggested mitigation

Please allow reasonable time for investigation and remediation before public disclosure.

## Safe-use boundaries

Sentinel is a defensive monitoring and incident-management project. Test only with systems and data you own or are explicitly authorized to assess.

- Use synthetic events and documentation-only IP ranges in demonstrations.
- Never commit credentials, access tokens, private keys, production logs, or personal data.
- Keep `.env` files out of version control.
- Set unique secrets before starting the API.
- Use HTTPS, a managed secret store, network restrictions, and a production database for any hosted environment.
- Do not expose the development server or bootstrap credentials to the public internet.

## Current security limitations

Sentinel is an actively developed portfolio project, not a certified SIEM or a substitute for a production security control. Rate limiting, refresh-token rotation, managed collector authentication, hardened deployment profiles, and independent security review are not yet implemented. The GitHub Actions checks are automated safeguards, not a penetration test or security certification.
