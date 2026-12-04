/*
 * main.c - Benutzeroberfläche des Passwort-Generators
 *
 * Zwei Bedienarten:
 *   1. Ohne Argumente:  interaktives Menü in der Konsole
 *   2. Mit Argumenten:  z. B.  ./passgen -l 20 -n 3 --no-symbols
 */

#include "generator.h"

#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
    #define WIN32_LEAN_AND_MEAN
    #include <windows.h>   /* nur für SetConsoleOutputCP (Umlaute) */
#endif

#define MIN_COUNT     1
#define MAX_COUNT     100
#define DEFAULT_COUNT 1
#define LINE_SIZE     64      /* Größe des Eingabepuffers im Menü */

/* Rückgabewerte von read_line() */
enum { LINE_OK, LINE_EOF, LINE_TOO_LONG };

/* ======================================================================
 *  Hilfsfunktionen für die Eingabe
 * ====================================================================== */

/*
 * Wandelt einen Text in eine ganze Zahl um – mit vollständiger Prüfung.
 * Anders als atoi() erkennt das auch "abc", "12x", leere Eingaben
 * und zu große Zahlen. Leerzeichen am Anfang/Ende sind erlaubt.
 * Rückgabe: true, wenn der GANZE Text eine gültige Zahl war.
 */
static bool parse_long(const char *text, long *value)
{
    char *end;

    errno = 0;
    *value = strtol(text, &end, 10);

    if (end == text) {
        return false;                 /* gar keine Ziffern gefunden */
    }
    if (errno == ERANGE) {
        return false;                 /* Zahl zu groß/klein für long */
    }
    while (isspace((unsigned char)*end)) {
        end++;                        /* Leerzeichen am Ende ignorieren */
    }
    return *end == '\0';              /* Reste wie "12abc" -> ungültig */
}

/*
 * Liest eine Zeile von der Tastatur in 'buf' (ohne Zeilenumbruch).
 * Ist die Zeile zu lang, wird der Rest verworfen und LINE_TOO_LONG
 * gemeldet, damit keine abgeschnittene Eingabe verwendet wird.
 */
static int read_line(char *buf, size_t size)
{
    char *newline;

    if (fgets(buf, (int)size, stdin) == NULL) {
        return LINE_EOF;              /* Strg+D / Strg+Z oder Fehler */
    }

    newline = strchr(buf, '\n');
    if (newline != NULL) {
        *newline = '\0';
    } else if (!feof(stdin)) {
        /* Kein '\n' im Puffer -> Zeile war zu lang: Rest wegwerfen */
        int c;
        while ((c = getchar()) != '\n' && c != EOF) {
            /* nichts tun */
        }
        buf[0] = '\0';
        return LINE_TOO_LONG;
    }

    /* Windows-Zeilenende "\r" ebenfalls entfernen */
    buf[strcspn(buf, "\r")] = '\0';
    return LINE_OK;
}

/* Prüft, ob ein Text nur aus Leerzeichen besteht (oder leer ist). */
static bool is_blank(const char *text)
{
    while (*text != '\0') {
        if (!isspace((unsigned char)*text)) {
            return false;
        }
        text++;
    }
    return true;
}

/* ======================================================================
 *  Passwörter ausgeben
 * ====================================================================== */

/*
 * Erzeugt 'count' Passwörter, gibt sie aus und zeigt die Stärke.
 * 'quiet' = nur die Passwörter ausgeben (praktisch für Skripte).
 * Rückgabe: 0 bei Erfolg, 1 bei Fehler.
 */
static int print_passwords(const PasswordOptions *opt, int count, bool quiet)
{
    char password[PW_MAX_LEN + 1];
    PasswordStrength strength;

    for (int i = 1; i <= count; i++) {
        GenResult result = generate_password(opt, password, sizeof password);
        if (result != GEN_OK) {
            fprintf(stderr, "Fehler: %s\n", gen_error_string(result));
            secure_zero(password, sizeof password);
            return 1;
        }

        if (quiet || count == 1) {
            printf("%s\n", password);
        } else {
            printf("%3d) %s\n", i, password);
        }

        /* Passwort sofort nach der Ausgabe aus dem Speicher löschen */
        secure_zero(password, sizeof password);
    }

    if (!quiet) {
        strength = evaluate_strength(opt);
        printf("\nStärke: %s (ca. %.0f Bit Entropie)\n",
               strength_to_string(strength), password_entropy_bits(opt));
    }
    return 0;
}

/* ======================================================================
 *  Kommandozeilen-Modus
 * ====================================================================== */

static void print_usage(const char *prog)
{
    printf("Sicherer Passwort-Generator\n\n");
    printf("Aufruf: %s [Optionen]\n", prog);
    printf("Ohne Optionen startet das interaktive Menü.\n\n");
    printf("Optionen:\n");
    printf("  -l, --length N      Passwortlänge (%d-%d, Standard: %d)\n",
           PW_MIN_LEN, PW_MAX_LEN, PW_DEFAULT_LEN);
    printf("  -n, --count N       Anzahl der Passwörter (%d-%d, Standard: %d)\n",
           MIN_COUNT, MAX_COUNT, DEFAULT_COUNT);
    printf("      --no-upper      keine Großbuchstaben\n");
    printf("      --no-lower      keine Kleinbuchstaben\n");
    printf("      --no-digits     keine Zahlen\n");
    printf("      --no-symbols    keine Sonderzeichen\n");
    printf("  -s, --avoid-similar ähnliche Zeichen vermeiden (l, I, 1, O, 0, o)\n");
    printf("  -q, --quiet         nur die Passwörter ausgeben (ohne Stärke)\n");
    printf("  -h, --help          diese Hilfe anzeigen\n\n");
    printf("Beispiel: %s -l 20 -n 3 --no-symbols\n", prog);
}

/*
 * Liest den Zahlenwert hinter einer Option wie "-l 20".
 * Gibt eine passende Fehlermeldung aus, wenn etwas nicht stimmt.
 */
static bool get_number_arg(int argc, char *argv[], int *i,
                           long lo, long hi, const char *what, long *value)
{
    const char *option = argv[*i];

    if (*i + 1 >= argc) {
        fprintf(stderr, "Fehler: Nach '%s' fehlt eine Zahl.\n", option);
        return false;
    }
    (*i)++;   /* zum Wert weiterspringen */

    if (!parse_long(argv[*i], value)) {
        fprintf(stderr, "Fehler: '%s' ist keine gültige Zahl (%s).\n",
                argv[*i], what);
        return false;
    }
    if (*value < lo || *value > hi) {
        fprintf(stderr, "Fehler: %s muss zwischen %ld und %ld liegen (eingegeben: %ld).\n",
                what, lo, hi, *value);
        return false;
    }
    return true;
}

static int run_cli(int argc, char *argv[])
{
    PasswordOptions opt;
    long value;
    int  count = DEFAULT_COUNT;
    bool quiet = false;

    options_set_defaults(&opt);

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];

        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(arg, "-l") == 0 || strcmp(arg, "--length") == 0) {
            if (!get_number_arg(argc, argv, &i, PW_MIN_LEN, PW_MAX_LEN,
                                "Länge", &value)) {
                return 2;
            }
            opt.length = (size_t)value;
        } else if (strcmp(arg, "-n") == 0 || strcmp(arg, "--count") == 0) {
            if (!get_number_arg(argc, argv, &i, MIN_COUNT, MAX_COUNT,
                                "Anzahl", &value)) {
                return 2;
            }
            count = (int)value;
        } else if (strcmp(arg, "--no-upper") == 0) {
            opt.use_upper = false;
        } else if (strcmp(arg, "--no-lower") == 0) {
            opt.use_lower = false;
        } else if (strcmp(arg, "--no-digits") == 0) {
            opt.use_digits = false;
        } else if (strcmp(arg, "--no-symbols") == 0) {
            opt.use_symbols = false;
        } else if (strcmp(arg, "-s") == 0 || strcmp(arg, "--avoid-similar") == 0) {
            opt.avoid_similar = true;
        } else if (strcmp(arg, "-q") == 0 || strcmp(arg, "--quiet") == 0) {
            quiet = true;
        } else {
            fprintf(stderr, "Fehler: Unbekannte Option '%s'.\n", arg);
            fprintf(stderr, "Hilfe mit: %s --help\n", argv[0]);
            return 2;
        }
    }

    if (!opt.use_upper && !opt.use_lower && !opt.use_digits && !opt.use_symbols) {
        fprintf(stderr, "Fehler: %s\n", gen_error_string(GEN_ERR_NO_CATEGORY));
        return 2;
    }

    return print_passwords(&opt, count, quiet);
}

/* ======================================================================
 *  Interaktives Menü
 * ====================================================================== */

static const char *on_off(bool value)
{
    return value ? "an" : "aus";
}

static void print_menu(const PasswordOptions *opt, int count)
{
    printf("\n========== Passwort-Generator ==========\n");
    printf("  Länge: %d   |   Anzahl: %d\n", (int)opt->length, count);
    printf("----------------------------------------\n");
    printf("  1) Passwort(e) erzeugen\n");
    printf("  2) Länge ändern\n");
    printf("  3) Anzahl ändern\n");
    printf("  4) Großbuchstaben            [%s]\n", on_off(opt->use_upper));
    printf("  5) Kleinbuchstaben           [%s]\n", on_off(opt->use_lower));
    printf("  6) Zahlen                    [%s]\n", on_off(opt->use_digits));
    printf("  7) Sonderzeichen             [%s]\n", on_off(opt->use_symbols));
    printf("  8) Ähnliche Zeichen vermeiden [%s]\n", on_off(opt->avoid_similar));
    printf("  0) Beenden\n");
    printf("========================================\n");
    printf("Auswahl: ");
    fflush(stdout);
}

/*
 * Fragt eine Zahl im Bereich lo..hi ab. Leere Eingabe = Standardwert.
 * Rückgabe: false bei Dateiende (EOF), sonst true – auch wenn die
 * Eingabe ungültig war (dann bleibt *value unverändert).
 */
static bool ask_number(const char *prompt, long lo, long hi, long def, long *value)
{
    char line[LINE_SIZE];
    long number;
    int  status;

    printf("%s (%ld-%ld, Enter = %ld): ", prompt, lo, hi, def);
    fflush(stdout);

    status = read_line(line, sizeof line);
    if (status == LINE_EOF) {
        return false;
    }
    if (status == LINE_TOO_LONG) {
        printf("Ungültige Eingabe: zu lang. Wert bleibt bei %ld.\n", *value);
        return true;
    }
    if (is_blank(line)) {
        *value = def;
        return true;
    }
    if (!parse_long(line, &number)) {
        printf("Ungültige Eingabe: '%s' ist keine Zahl. Wert bleibt bei %ld.\n",
               line, *value);
        return true;
    }
    if (number < lo || number > hi) {
        printf("Ungültige Eingabe: %ld liegt nicht zwischen %ld und %ld. "
               "Wert bleibt bei %ld.\n", number, lo, hi, *value);
        return true;
    }
    *value = number;
    return true;
}

static int run_menu(void)
{
    PasswordOptions opt;
    char line[LINE_SIZE];
    int  count = DEFAULT_COUNT;
    long value;

    options_set_defaults(&opt);

    for (;;) {
        long choice;
        int  status;

        print_menu(&opt, count);
        status = read_line(line, sizeof line);
        if (status == LINE_EOF) {
            printf("\n");
            return 0;                 /* Eingabe beendet -> sauber raus */
        }
        if (status == LINE_TOO_LONG || !parse_long(line, &choice)) {
            printf("Bitte eine Zahl von 0 bis 8 eingeben.\n");
            continue;
        }

        switch (choice) {
        case 1:
            printf("\n");
            print_passwords(&opt, count, false);
            break;
        case 2:
            value = (long)opt.length;
            if (!ask_number("Neue Länge", PW_MIN_LEN, PW_MAX_LEN, PW_DEFAULT_LEN, &value)) {
                return 0;
            }
            opt.length = (size_t)value;
            break;
        case 3:
            value = count;
            if (!ask_number("Anzahl Passwörter", MIN_COUNT, MAX_COUNT, DEFAULT_COUNT, &value)) {
                return 0;
            }
            count = (int)value;
            break;
        case 4: opt.use_upper     = !opt.use_upper;     break;
        case 5: opt.use_lower     = !opt.use_lower;     break;
        case 6: opt.use_digits    = !opt.use_digits;    break;
        case 7: opt.use_symbols   = !opt.use_symbols;   break;
        case 8: opt.avoid_similar = !opt.avoid_similar; break;
        case 0:
            printf("Auf Wiedersehen!\n");
            return 0;
        default:
            printf("Bitte eine Zahl von 0 bis 8 eingeben.\n");
            break;
        }

        /* Warnung, falls gerade alle Kategorien ausgeschaltet sind */
        if (!opt.use_upper && !opt.use_lower && !opt.use_digits && !opt.use_symbols) {
            printf("Hinweis: Keine Zeichenkategorie aktiv – bitte mindestens eine einschalten.\n");
        }
    }
}

/* ======================================================================
 *  Programmstart
 * ====================================================================== */

int main(int argc, char *argv[])
{
    int exit_code;

#ifdef _WIN32
    /* Konsole auf UTF-8 umstellen, damit Umlaute richtig erscheinen.
     * Die alte Einstellung merken und am Ende wiederherstellen. */
    UINT old_codepage = GetConsoleOutputCP();
    SetConsoleOutputCP(CP_UTF8);
#endif

    if (argc > 1) {
        exit_code = run_cli(argc, argv);
    } else {
        exit_code = run_menu();
    }

#ifdef _WIN32
    SetConsoleOutputCP(old_codepage);
#endif
    return exit_code;
}
