# Security

Please report vulnerabilities privately: **Security, Report a vulnerability** on
[this repository](https://github.com/trackmydeps/cli/security/advisories/new). Don't open a public issue or pull request.

Include what you found, how to reproduce it and the version (`cve-monitor version`). You will get an answer within
a week, and credit in the advisory if you like. Fixes are made for the latest release.

Of particular interest:

- the CLI sends or prints more than the README documents (a credential, a file's content, a path of the machine);
- the token reaches any address but the configured one;
- a scan that failed or was incomplete looks clean or exits 0;
- a file in a scanned repository makes the CLI read outside the scanned directory, run something, or stop the check of
  other files.

Large or crafted files that make the CLI slow or run out of memory are worth a normal issue: the run then ends with an
exit code other than 0, never as a clean result.
