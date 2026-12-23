# Security policy

`f2b-nft-set` runs as root and changes firewall sets, so security reports are welcome.

## Reporting a vulnerability

Please **don't open a public issue**. Use GitHub's private form instead: [report a vulnerability](https://github.com/FullStackPharmacist/f2b-nft-set/security/advisories/new).

Please include the version or commit, your distribution and kernel, and the steps to reproduce the problem.

This is a small project maintained in spare time, so replies are on a best-effort basis.

## Supported versions

Only the latest release gets security fixes.

## Using it safely

- Don't make the binary setuid, and don't let unprivileged users run it through `sudo`. They could ban or unban any address.
- If the helper fails, the address is not banned. Watch the Fail2ban log for errors.
