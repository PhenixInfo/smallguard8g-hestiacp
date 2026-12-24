# Security policy

## Supported versions

Only the latest release published on the official repository receives fixes.

## Reporting a vulnerability or a bypass

Please report privately, not in a public issue:

- a way to get an attack through a protection that should block it (bypass);
- a vulnerability in the panel, the privileged command `v-smallguard8g` or the installer;
- anything that could take Apache down or lock out a HestiaCP administrator.

Use GitHub's private vulnerability reporting on the repository (*Security → Report a vulnerability*). Include the SmallGuard version, the exact request (method, path, query string, relevant headers), the options enabled on the domain and what you expected.

You will receive an acknowledgement, then a fix or an explanation. Credit is given in the changelog unless you prefer otherwise.

## Scope reminder

SmallGuard filters requests at the Apache level only. Request bodies (POST, JSON, XML) are not inspected, static files served directly by Nginx are not filtered, and the HestiaCP panel itself (port 8083) is not covered. These are documented limits, not vulnerabilities.
