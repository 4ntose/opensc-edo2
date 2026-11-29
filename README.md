# OpenSC-eDO2

[Polska wersja dokumentacji](README.pl.md)

Experimental support for the Polish electronic identity card (e-Dowód 2.1) on Linux, based on [OpenSC 0.27.1](https://github.com/OpenSC/OpenSC/tree/0.27.1).

**Status:** development preview, targeting v0.1.0. This is an independent project, not an official release of OpenSC or the Polish government.

## Features

- Dedicated `edo2` card driver alongside the existing `edo` driver.
- CAN-based PACE and mandatory Secure Messaging for protected PIN1 and signing operations.
- PIN1 authentication and PKCS#11 certificate/key discovery.
- ECDSA signing with a P-384 key, including SHA-256 TLS client authentication.
- Optional automatic PACE with a configured CAN and exact reader name.
- Session lifecycle tracking and safeguards against automatic retries of sensitive authentication commands.

The development implementation has been tested with a Polish e-Dowód and a REINER SCT cyberJack RFID basis reader, including Firefox client authentication. The clean publication tree has passed compilation and 34 automated tests on Debian 13. `make distcheck` also completed successfully, with one upstream thread test skipped. Hardware validation of this publication tree on a separate notebook is pending.

## Build on Debian 13

Install the build tools and dependencies (additional optional dependencies may be needed):

```sh
sudo apt update
sudo apt install git build-essential autoconf automake libtool pkg-config \
    libssl-dev libpcsclite-dev libeac-dev zlib1g-dev libreadline-dev \
    libglib2.0-dev libcmocka-dev pcscd pcsc-tools libccid
```

```sh
git clone https://github.com/4ntose/opensc-edo2.git
cd opensc-edo2
./bootstrap
./configure --enable-openpace --enable-sm CFLAGS="-g -O2"
make -j"$(nproc)"
make check
```

Check that the configuration summary enables OpenPACE, Secure Messaging, OpenSSL and PC/SC. A compatible reader driver is required; consult the reader vendor if PC/SC does not detect it.

```sh
./src/tools/opensc-tool --list-drivers | grep -i edo
ldd src/pkcs11/.libs/opensc-pkcs11.so
```

The PKCS#11 module is `src/pkcs11/.libs/opensc-pkcs11.so`. Verify that `ldd` resolves `libopensc.so.13` from this build tree. No system-wide installation is required for initial testing.

## Optional automatic PACE

Create a private configuration file:

```sh
install -d -m 700 ~/.config/opensc-edo2
install -m 600 etc/opensc.conf.example ~/.config/opensc-edo2/opensc.conf
```

Edit the existing `card_driver edo2` block inside `app default`:

```text
card_driver edo2 {
    can = "<SIX_DIGIT_CAN>";
    reader = "REINER SCT cyberJack RFID basis 00 00";
}
```

Replace the placeholder locally with your own six-digit CAN and use the exact name reported by `./src/tools/opensc-tool --list-readers`. Preserve leading zeroes. Do not commit this configuration file. Automatic PACE is optional and disabled by default. The CAN is stored in plaintext; file permissions do not encrypt it, and matching a reader does not identify a particular card.

## Firefox (experimental)

Close other applications accessing the card, including other browsers and official e-Dowód middleware. Use a separate Firefox test profile and avoid loading competing OpenSC modules in that profile.

From the build directory, launch Firefox after closing existing Firefox instances:

```sh
export OPENSC_CONF="$HOME/.config/opensc-edo2/opensc.conf"
firefox --no-remote -P
```

In the test profile, open Settings → Privacy & Security → Certificates → Security Devices → Load. Enter `OpenSC-eDO2` as the module name and the absolute path to the built `src/pkcs11/.libs/opensc-pkcs11.so` as the module filename. Use a trusted service requiring e-Dowód client authentication to test PIN1. Stop if authentication fails unexpectedly; do not repeatedly enter credentials.

## Limitations and safety

- Experimental software; not recommended for production or critical authentication workflows.
- PIN1 and identity authentication are the current focus. PIN2, personal signature workflows and qualified signatures are not claimed as supported.
- Compatibility with all card generations, readers, distributions and applications has not been established.
- A full cryptographic/security audit and regression testing of other OpenSC card drivers remain pending.
- Some diagnostic paths temporarily raise logging levels; optional PKCS#11 diagnostics write to standard output. Improvements are planned.
- Incorrect CAN/PIN attempts may affect card access. Never share credentials, personal certificates or unredacted diagnostic logs in issues.

## License and credits

The project builds on OpenSC and retains its upstream history, licenses and copyright notices. New eDO2 source files are marked LGPL-2.1-or-later; see [COPYING](COPYING) and individual source headers.

Project maintainer: Marcin Antos ([@4ntose](https://github.com/4ntose)). Thanks to the OpenSC contributors, including Piotr Majkrzak and Juha Yrjölä for the eDO and ISO7816 driver foundations.

Upstream: https://github.com/OpenSC/OpenSC
