# OpenSC-eDO2

[English documentation](README.md)

[Roadmapa projektu](ROADMAP.md)

Eksperymentalna obsługa polskiego dowodu osobistego z warstwą elektroniczną (e-Dowód 2.1) w systemie Linux, oparta na [OpenSC 0.27.1](https://github.com/OpenSC/OpenSC/tree/0.27.1).

**Status:** kwalifikacja kandydata v0.3.0 zakończona. Projekt jest niezależnym forkiem OpenSC.

## Funkcje

- Dedykowany sterownik `edo2`, obok istniejącego sterownika `edo`.
- PACE z użyciem CAN i obowiązkowy Secure Messaging dla chronionych operacji PIN1 i podpisu.
- Uwierzytelnianie PIN1 oraz wykrywanie certyfikatów i kluczy przez PKCS#11.
- Podpis ECDSA kluczem P-384, w tym uwierzytelnianie klienta TLS z SHA-256.
- Opcjonalne automatyczne PACE z CAN i dokładną nazwą czytnika.
- Kontrola cyklu życia sesji i zabezpieczenia przed automatycznym ponawianiem wrażliwych poleceń uwierzytelniających.

Izolowany kandydat v0.3.0 przeszedł kwalifikację PIN1/PIN2, cyklu życia sesji i PIN2 PAdES w pyHanko. Firefox z systemowym modułem zakwalifikowano wcześniej dla v0.2.0. Zobacz [instrukcję użytkownika](README.edo2.md) i [informacje o wydaniu](RELEASE-NOTES-0.3.0.md).

## Kompilacja na Debianie 13

Zainstaluj narzędzia i zależności (mogą być potrzebne dodatkowe pakiety opcjonalne):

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

Sprawdź, czy podsumowanie konfiguracji potwierdza obsługę OpenPACE, Secure Messaging, OpenSSL i PC/SC. Wymagany jest zgodny sterownik czytnika. Jeżeli PC/SC nie wykrywa urządzenia, sprawdź dokumentację producenta.

```sh
./src/tools/opensc-tool --list-drivers | grep -i edo
ldd src/pkcs11/.libs/opensc-pkcs11.so
```

Moduł PKCS#11 znajduje się w `src/pkcs11/.libs/opensc-pkcs11.so`. Sprawdź, czy `ldd` wskazuje bibliotekę `libopensc.so.13` z tego samego drzewa kompilacji. Do pierwszych testów nie jest wymagana instalacja systemowa.

## Opcjonalne automatyczne PACE

Utwórz prywatny plik konfiguracyjny:

```sh
install -d -m 700 ~/.config/opensc-edo2
install -m 600 etc/opensc.conf.example ~/.config/opensc-edo2/opensc.conf
```

W istniejącym bloku `card_driver edo2` wewnątrz `app default` ustaw:

```text
card_driver edo2 {
    can = "<SIX_DIGIT_CAN>";
    reader = "REINER SCT cyberJack RFID basis 00 00";
}
```

Zastąp symbol zastępczy własnym sześciocyfrowym CAN i użyj dokładnej nazwy czytnika zwracanej przez `./src/tools/opensc-tool --list-readers`. Zachowaj zera początkowe. Nie dodawaj tego pliku do repozytorium. Automatyczne PACE jest opcjonalne i domyślnie wyłączone. CAN jest przechowywany jawnym tekstem; uprawnienia pliku nie zapewniają szyfrowania, a dopasowanie czytnika nie identyfikuje konkretnej karty.

## Firefox (eksperymentalnie)

Zamknij inne aplikacje korzystające z karty, w tym inne przeglądarki i oficjalne oprogramowanie e-Dowód. Użyj osobnego profilu testowego Firefoxa, bez konkurencyjnych modułów OpenSC.

Po zamknięciu istniejących instancji Firefoxa uruchom z katalogu kompilacji:

```sh
export OPENSC_CONF="$HOME/.config/opensc-edo2/opensc.conf"
firefox --no-remote -P
```

W profilu testowym przejdź do Ustawienia → Prywatność i bezpieczeństwo → Certyfikaty → Urządzenia zabezpieczające → Wczytaj. Podaj nazwę `OpenSC-eDO2` oraz pełną ścieżkę do skompilowanego modułu `src/pkcs11/.libs/opensc-pkcs11.so`. Przetestuj PIN1 w zaufanej usłudze wymagającej uwierzytelniania e-Dowodem. W przypadku nieoczekiwanego błędu przerwij test; nie ponawiaj wielokrotnie danych uwierzytelniających.

## Ograniczenia i bezpieczeństwo

- Oprogramowanie eksperymentalne, niezalecane do zastosowań produkcyjnych ani krytycznych procesów uwierzytelniania.
- PIN1 służy do uwierzytelniania tożsamości. Podpis osobisty PIN2 potwierdzono przez PKCS#11 i pyHanko. Poprawność podpisu ODT w LibreOffice pozostaje niepotwierdzona, a finalizacja podpisu PDF w Okularze zakończyła się błędem. Podpis kwalifikowany jest poza zakresem.
- Nie potwierdzono zgodności ze wszystkimi generacjami kart, czytnikami, dystrybucjami i aplikacjami.
- Pełny audyt kryptograficzny i bezpieczeństwa oraz testy regresji innych sterowników OpenSC pozostają do wykonania.
- Niektóre ścieżki diagnostyczne tymczasowo podnoszą poziom logowania; opcjonalna diagnostyka PKCS#11 zapisuje na standardowe wyjście. Uporządkowanie tych mechanizmów jest planowane.
- Błędne próby CAN/PIN mogą wpłynąć na dostęp do karty. Nie publikuj danych uwierzytelniających, osobistych certyfikatów ani niezanonimizowanych logów w zgłoszeniach.

## Licencja i autorzy

Projekt bazuje na OpenSC i zachowuje jego historię, licencje oraz informacje o prawach autorskich. Nowe pliki źródłowe eDO2 oznaczono LGPL-2.1-or-later; zobacz [COPYING](COPYING) i nagłówki poszczególnych plików.

Opiekun projektu: Marcin Antos ([@4ntose](https://github.com/4ntose)). Podziękowania dla twórców OpenSC, w tym Piotra Majkrzaka i Juhy Yrjöli za podstawy sterowników eDO i ISO7816.

Projekt bazowy: https://github.com/OpenSC/OpenSC

W v0.3.1 każda operacja podpisu PIN2 wymaga jawnego uwierzytelnienia.
Zobacz [informacje o wydaniu](RELEASE-NOTES-0.3.1.md).
