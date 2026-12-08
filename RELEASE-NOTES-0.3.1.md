# OpenSC eDO2 v0.3.1

Personal signing with PIN2 now requires explicit authorization for each
signing operation. The PIN2 key advertises CKA_ALWAYS_AUTHENTICATE.
After C_SignInit, the client authenticates with CKU_CONTEXT_SPECIFIC on
the same session. Size queries and short-buffer outcomes leave this
authorization intact. A real operation consumes it. PIN1 TLS
authentication is unchanged.

Hardware qualification with the isolated candidate confirmed two
independently verified PIN2 signatures in the same session, each with
separate contextual authentication. Firefox PIN1, pyHanko PIN2 and
Okular PIN2 passed application qualification with that candidate.
Independent verification confirmed the Okular PDF signature, full
coverage and the personal-signature certificate policy. The operator
reported that gov.pl classified that PDF as a valid personal signature
on 8 December 2026. Local cryptographic checks did not assess trust
or revocation separately.

LibreOffice signed PDF export was not qualified. The observed export
sent a zero-length credential in CKU_CONTEXT_SPECIFIC. OpenSC rejected
it before VERIFY. Export with the Certificate password field populated
remains unverified. No change was made to weaken per-operation
authentication. ODT signing is a separate workflow.

Debian 13 amd64 package version: 0.27.1-1~edo2+20261208.031.
Upgrade both runtime packages together. Post-installation checks confirmed Firefox PIN1 and pyHanko PIN2.
System qualification also confirmed Okular PIN2 personal signing.
Independent verification of the system PDF confirmed a valid SHA-256
signature, full document coverage and certificate policy .2. The operator
reported that gov.pl classified the PDF as a valid personal signature.
