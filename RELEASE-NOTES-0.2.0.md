# OpenSC eDO2 v0.2.0 release notes

OpenSC eDO2 v0.2.0 adds personal signatures with PIN2 to the OpenSC 0.27.1
e-Dowód 2.1 fork. PIN1 identity authentication remains a separate token role.

**Qualified workflows.** The isolated candidate passed hardware scenarios
A/E/H/D/F/G and card removal and reader disconnect tests. With the installed
Debian package pair, Firefox authenticated to government services using
PIN1, and pyHanko 0.38.2 produced a PIN2 PDF signature through the system
PKCS#11 module. Independent offline verification confirmed SHA-384,
ETSI.CAdES.detached, full document coverage and a valid signature. The
signer's certificate carries the personal-signature policy. The issuer
was unknown to the isolated verification store; revocation was not checked.

**Known limitations.** LibreOffice offered both certificates, but a
cryptographically verified ODT signature was not established. Its NSS
backend can discard previously collected certificates if a later token
fails to authenticate. Okular allowed certificate selection but failed
to finalize the PDF signature in the tested workflow. Use pyHanko for
the qualified PDF workflow. PIN change and PUK are outside this release.

**Debian 13 amd64.** Install both `opensc` and `opensc-pkcs11` together
at package version `0.27.1-1~edo2+20261207.020`. The library SONAME is
`libopensc.so.13`. Keep your v0.1.0 package pair and private configuration
for rollback; restart all processes that load PKCS#11 after a version change.
