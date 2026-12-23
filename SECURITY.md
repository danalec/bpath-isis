# Security Policy

## Reporting a Vulnerability

If you discover a memory-safety bug, parser integer-overflow or out-of-bounds read, or security vulnerability in `bpath-isis`, please report it privately via GitHub Security Advisories on `https://github.com/danalec/bpath-isis/security/advisories/new` (or email `danalec@gmail.com`) rather than opening a public issue.

All C99 changes are tested under Clang AddressSanitizer (`ASan`) and UndefinedBehaviorSanitizer (`UBSan`) with `-Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Werror`.
