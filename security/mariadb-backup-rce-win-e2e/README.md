# MariaDB BACKUP SERVER Windows E2E probe

This branch holds an isolated Windows-only validation harness for the suspected
command injection in MariaDB's `BACKUP SERVER WITH` path.

## Target

- Repository: `MariaDB/server`
- Pinned source commit: `1ef842e9c38418755d751d963eda6b2fa56cf4b5`
- Platform: Windows Server 2025 GitHub-hosted runner
- Test entry point: `BACKUP SERVER WITH`
- SQL account used by the test: global `RELOAD` and `SELECT` only (no `FILE` or `SUPER`)

The test deliberately uses a nonexistent helper name and harmless shell built-ins.
It attempts only to write the output of `whoami` to a file in the runner's
temporary directory, then drains the backup stream to `NUL`. It does not modify
database files, access network resources, or collect secrets.

## Expected proof

A passing run must satisfy both conditions:

1. The MTR test successfully executes the SQL statement using the restricted test account.
2. The workflow finds `%TEMP%\\maria-rce-proof.txt` and captures a non-empty OS identity.

The workflow uploads the marker and a small text evidence file as an Actions
artifact. A build or SQL test failure is not proof of RCE. A missing marker is
a failed validation, not a positive result.

## Scope and limitations

This tests the pinned development-branch source only. It must not be used to
claim that a released version is affected until the same code path is verified
in that release. The harness is kept on this branch and does not change the
repository's default branch.
