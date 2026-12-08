# OpenSC eDO2 v0.3.1 on Debian 13

This release supports the Polish e-Dowód 2.1 personal-signature key through
PKCS#11. The tested PDF workflow uses pyHanko with ECDSA P-384 and SHA-384.
PIN1 is for identity authentication; use PIN2 for personal signatures.

## PKCS#11 and signing

On Debian amd64 the module is
`/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so`. The two Debian packages must
have the same version. Shut down applications using the module before replacing
both packages and restart those applications afterwards.

Automatic PACE is optional. Configure the CAN and the exact reader name in an
`app default` → `card_driver edo2` block in a private, user-owned OpenSC
configuration. Use mode 0600, keep leading zeroes, and point `OPENSC_CONF`
to that full configuration before starting the application. By default
Debian uses `/etc/opensc/opensc.conf`; it does not automatically load a
per-user configuration. A configured CAN is stored as plaintext in that
private file; keep it out of command lines, logs, shared configs and backups.
Supply PIN2 interactively. Do not retry after an unclear authentication result.

With PACE active, identify the PIN2 token by its label and pair the
personal-signature certificate and private key by their shared CKA_ID.
The personal-signature policy OID is `1.2.616.1.101.5.2.1.1.1.2`.
If using pyHanko, select the PIN2 token and its certificate/key IDs explicitly,
select SHA-384, use the PAdES profile, and keep the PIN out of CLI options
and configuration. Verify the signed PDF independently, checking signature
validity and full coverage. Certificate trust and revocation are separate
checks.

## Compatibility

- The isolated v0.3.0 candidate passed PIN2 signing in pyHanko. Independent
  verification confirmed the PDF signature and coverage. Certificate trust
  and revocation were outside the check. Firefox PIN1 with the installed
  packages was previously qualified in v0.2.0.
- LibreOffice multi-token enumeration can discard an already collected
  certificate if login to another token fails. A full PIN2 PDF export
  has not been qualified. Both certificates appeared in the final test,
  but an independently verified ODT signature was not established.
- Okular PIN2 signing with both tokens in use is not qualified. The card
  can invalidate earlier authorization after reselection of the application.
- PIN changes and PUK are outside this release's qualification.

See the [v0.3.0 release notes](RELEASE-NOTES-0.3.0.md) for session, PC/SC and concurrent PACE limitations.

PIN2 in v0.3.1 requires explicit authentication for each signing operation.
See the [v0.3.1 release notes](RELEASE-NOTES-0.3.1.md) for client compatibility.
