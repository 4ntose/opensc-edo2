# OpenSC eDO2 changelog

## v0.3.1

- Require operation-specific PIN2 authentication for personal signing.
- Bind authorization to the initialized signing operation and PACE
  generation. Preserve it for size queries and short buffers.
- Qualify PIN2 through pyHanko and Okular with the isolated release candidate.

## v0.3.0

- Invalidate private handles and operations on role logout and retire stale
  sessions after confirmed reset, card removal or reader disconnect.
- Harden session registration and slot-wait finalization.
- Fail closed on ambiguous PC/SC transaction errors without replaying card
  operations. Retain the failed automatic PACE latch.
- Qualify PIN1/PIN2 signing, session recovery and PIN2 PAdES.

## v0.2.0

- Enable PIN2 verification and personal-signature signing through PKCS#11.
- Match the private key and certificate through PKCS#15 metadata; expose
  consistent EC key parameters and fixed-width ECDSA signature lengths.
- Invalidate stale PKCS#11 authentication and operations after loss of the
  SSCD context. Maintain separate PIN1 and PIN2 roles.
- Recover from card removal and reader disconnect while invalidating stale
  sessions and retaining the failed-auto-PACE retry guard.
- Add offline PIN2, session and application-selection regressions.

- Qualify the installed Debian pair with Firefox PIN1 and pyHanko 0.38.2
  PIN2 PAdES. Document LibreOffice and Okular limitations.

## v0.1.0

- e-Dowód 2.1 PIN1, PACE, ECDSA identity authentication, and browser hotplug.
