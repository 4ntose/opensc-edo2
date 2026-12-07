# OpenSC eDO2 v0.3.0

This release improves logout, PKCS#11 session management and recovery after
card and reader events. It retains separate PIN1 identity-authentication and
PIN2 personal-signature tokens.

- Logout retires private handles and in-flight operations. Reopening a
  session does not restore prior authorization.
- Card reset, removal and reader disconnect invalidate stale sessions.
  Recovery distinguishes confirmed reset or removal from an ambiguous
  transport failure. A failed automatic PACE attempt remains latched.
- The module drains a blocking slot waiter before releasing its context.
  A PC/SC backend stuck inside a call can still delay finalization.
- Failed or uncertain transactions fail closed. VERIFY and signing are not
  automatically retried.

Qualification covered ECDSA P-384 and PIN2 PAdES via pyHanko. The independent
PDF check verified the signature and full document coverage. Certificate
trust and revocation were outside that check. The first run of scenario A
verified signing, PIN2 logout and stale-key rejection. A tester assertion
stopped that run before its CAN logout check. CAN logout was qualified in
E/H using identical production libraries.

The two-process probe confirmed that the signing process did not grant
authorization to the other process's public sessions. Concurrent authorized
PACE channels were not qualified. The known LibreOffice and Okular
limitations are tracked for v0.3.1.

Debian 13 amd64 packages retain the Debian OpenSC split, p11-kit integration
and SONAME libopensc.so.13. Upgrade or roll back both runtime packages together.
