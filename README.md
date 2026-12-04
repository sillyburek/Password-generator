# passgen – Sicherer Passwort-Generator in C

Ein kleines Konsolenprogramm in C11, das sichere Zufallspasswörter erzeugt.
Es nutzt den kryptografisch sicheren Zufallsgenerator des Betriebssystems
statt `rand()` und wählt Zeichen ohne Modulo-Bias aus.
Bedienen lässt es sich über ein Menü oder über Kommandozeilen-Argumente.

## Funktionen

- Passwortlänge von **8 bis 128** Zeichen (Standard: 16)
- Wählbare Zeichenkategorien: **Großbuchstaben, Kleinbuchstaben, Zahlen, Sonderzeichen**
- Option **„Ähnliche Zeichen vermeiden“** (`l`, `I`, `1`, `O`, `0`, `o`)
- **Mehrere Passwörter** auf einmal erzeugen (1–100)
- Aus **jeder gewählten Kategorie mindestens ein Zeichen**
- Anzeige der **Passwortstärke** (schwach / mittel / stark) samt Entropie in Bit
- **Interaktives Menü** oder **Kommandozeilen-Argumente**
- Ungültige Eingaben (Buchstaben statt Zahlen, falsche Länge, keine Kategorie)
  werden mit einer verständlichen Meldung abgefangen
- Passwort-Puffer werden nach der Ausgabe mit Nullen überschrieben

## Sicherheit

| Thema | Umsetzung |
|---|---|
| Zufallsquelle Windows | `BCryptGenRandom()` mit `BCRYPT_USE_SYSTEM_PREFERRED_RNG` |
| Zufallsquelle Linux | `getrandom()` |
| Zufallsquelle macOS / andere Unix | `/dev/urandom` |
| Modulo-Bias | Rejection Sampling: zu große Zufallswerte werden verworfen und neu gezogen |
| Pflichtzeichen | erst je ein Zeichen pro Kategorie, Rest zufällig, danach Fisher-Yates-Mischen |
| Speicher | `secure_zero()` überschreibt den Passwort-Puffer per `volatile` mit Nullen |

**Passwortstärke:** Die Stärke wird aus der Entropie berechnet:
`Länge × log2(Anzahl möglicher Zeichen)`.

| Entropie | Einstufung |
|---|---|
| unter 60 Bit | schwach |
| 60 bis unter 90 Bit | mittel |
| ab 90 Bit | stark |

## Projektstruktur

```
passgen/
├── src/
│   ├── main.c         Menü und Kommandozeilen-Argumente
│   ├── generator.c    Passwort-Logik und Zufallszahlen
│   └── generator.h    Schnittstelle (Typen und Funktionen)
├── Makefile
├── README.md
└── .gitignore
```

## Kompilieren

Das Programm braucht nur einen C11-Compiler, keine externen Bibliotheken.

### Linux

```bash
sudo apt install build-essential      # Debian/Ubuntu, falls gcc fehlt
make
./passgen
```

Ohne `make`:

```bash
gcc -Wall -Wextra -std=c11 -O2 src/main.c src/generator.c -o passgen -lm
```

> Benötigt glibc 2.25 oder neuer (für `getrandom()`). Alle aktuellen Distributionen erfüllen das.

### macOS

```bash
xcode-select --install                # einmalig: Compiler und make installieren
make
./passgen
```

(Unter macOS ist `gcc` ein Alias für `clang`. Das funktioniert genauso.)

### Windows (MinGW-w64 / MSYS2)

1. [MSYS2](https://www.msys2.org/) installieren und im Terminal **„MSYS2 UCRT64“** ausführen:
   ```bash
   pacman -S mingw-w64-ucrt-x86_64-gcc make
   ```
2. Im Projektordner:
   ```bash
   make
   ./passgen.exe
   ```

Ohne `make` (z. B. in PowerShell, wenn `gcc` im PATH ist):

```powershell
gcc -Wall -Wextra -std=c11 -O2 src/main.c src/generator.c -o passgen.exe -lbcrypt
.\passgen.exe
```

Mit Visual Studio (Developer Command Prompt):

```bat
cl /W4 /std:c11 /utf-8 src\main.c src\generator.c bcrypt.lib /Fe:passgen.exe
```

> `make clean` nutzt unter Windows den Befehl `del`. In der MSYS2-Shell stattdessen
> `make clean RM="rm -f"` verwenden.

## Bedienung

### Kommandozeile

```
passgen [Optionen]

  -l, --length N      Passwortlänge (8-128, Standard: 16)
  -n, --count N       Anzahl der Passwörter (1-100, Standard: 1)
      --no-upper      keine Großbuchstaben
      --no-lower      keine Kleinbuchstaben
      --no-digits     keine Zahlen
      --no-symbols    keine Sonderzeichen
  -s, --avoid-similar ähnliche Zeichen vermeiden (l, I, 1, O, 0, o)
  -q, --quiet         nur die Passwörter ausgeben (ohne Stärke)
  -h, --help          Hilfe anzeigen
```

Der Exit-Code ist `0` bei Erfolg, `1` bei einem Fehler der Zufallsquelle
und `2` bei ungültigen Argumenten.

### Beispielausgaben

*(Die Passwörter sind natürlich bei jedem Aufruf anders.)*

```
$ ./passgen -l 20 -n 3 --no-symbols
  1) q7RkT2mXa9VbLw4nZc8E
  2) Hd3sYp6JtN0uWg5KfA1r
  3) b8MzQe2vXk7GhR4yTn9C

Stärke: stark (ca. 119 Bit Entropie)
```

```
$ ./passgen -l 8 --no-upper --no-digits --no-symbols
xkqmtrbe

Stärke: schwach (ca. 38 Bit Entropie)
```

```
$ ./passgen -l abc
Fehler: 'abc' ist keine gültige Zahl (Länge).

$ ./passgen -l 5
Fehler: Länge muss zwischen 8 und 128 liegen (eingegeben: 5).

$ ./passgen --no-upper --no-lower --no-digits --no-symbols
Fehler: Es muss mindestens eine Zeichenkategorie ausgewählt sein.
```

### Interaktives Menü

Ohne Argumente startet das Menü:

```
========== Passwort-Generator ==========
  Länge: 16   |   Anzahl: 1
----------------------------------------
  1) Passwort(e) erzeugen
  2) Länge ändern
  3) Anzahl ändern
  4) Großbuchstaben            [an]
  5) Kleinbuchstaben           [an]
  6) Zahlen                    [an]
  7) Sonderzeichen             [an]
  8) Ähnliche Zeichen vermeiden [aus]
  0) Beenden
========================================
Auswahl: 1

k#8Tq;Vm2@xR7d!Z

Stärke: stark (ca. 104 Bit Entropie)
```

## Lizenz

Frei verwendbar, z. B. unter der MIT-Lizenz (beim Anlegen auf GitHub auswählbar).
