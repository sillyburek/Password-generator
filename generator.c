/*
 * generator.c - Passwort-Logik
 *
 * Enthält:
 *   - sichere Zufallszahlen je nach Betriebssystem
 *   - Zufallsauswahl ohne Modulo-Bias (Rejection Sampling)
 *   - Erzeugung des Passworts und Berechnung der Stärke
 */

/* Unter Linux brauchen wir getrandom(). Dieses Makro muss VOR allen
 * #include-Zeilen stehen, damit die Systemheader es berücksichtigen. */
#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "generator.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* ---------- Plattformabhängige Header für sichere Zufallszahlen ---------- */
#ifdef _WIN32
    #define WIN32_LEAN_AND_MEAN   /* nur das Nötigste aus windows.h laden */
    #include <windows.h>
    #include <bcrypt.h>
    #ifdef _MSC_VER
        /* Bei Visual Studio die Bibliothek automatisch dazulinken */
        #pragma comment(lib, "bcrypt.lib")
    #endif
#elif defined(__linux__)
    #include <errno.h>
    #include <sys/random.h>       /* getrandom() (glibc >= 2.25) */
#endif

/* ---------- Zeichenvorräte ---------- */
static const char CHARS_UPPER[]   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
static const char CHARS_LOWER[]   = "abcdefghijklmnopqrstuvwxyz";
static const char CHARS_DIGITS[]  = "0123456789";
/* Bewusst ohne Leerzeichen, Anführungszeichen und Backslash,
 * damit die Passwörter in Shells und Formularen keinen Ärger machen. */
static const char CHARS_SYMBOLS[] = "!@#$%^&*()-_=+[]{};:,.<>?/~";
/* Zeichen, die man leicht verwechselt (l/1/I sowie O/0/o) */
static const char CHARS_SIMILAR[] = "lI1O0o";

/* Grenzwerte (in Bit) für die Stärke-Einstufung */
#define ENTROPY_MEDIUM 60.0   /* ab hier "mittel" */
#define ENTROPY_STRONG 90.0   /* ab hier "stark"  */

/* Eine Menge erlaubter Zeichen (max. 128 reicht für alle Kategorien) */
typedef struct {
    char   chars[128];
    size_t len;
} CharSet;

/* ======================================================================
 *  Sichere Zufallszahlen
 * ====================================================================== */

int secure_random_bytes(void *buf, size_t len)
{
#ifdef _WIN32
    /* Windows: BCryptGenRandom mit dem vom System empfohlenen Generator.
     * Ein Rückgabewert >= 0 (NTSTATUS) bedeutet Erfolg. */
    NTSTATUS status = BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)len,
                                      BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return (status >= 0) ? 0 : -1;

#elif defined(__linux__)
    /* Linux: getrandom() liest aus dem Kernel-Zufallsgenerator.
     * Es kann (selten) weniger Bytes liefern oder durch ein Signal
     * unterbrochen werden – deshalb in einer Schleife. */
    unsigned char *p = (unsigned char *)buf;
    while (len > 0) {
        ssize_t got = getrandom(p, len, 0);
        if (got < 0) {
            if (errno == EINTR) {
                continue;         /* unterbrochen -> einfach nochmal */
            }
            return -1;            /* echter Fehler */
        }
        p   += got;
        len -= (size_t)got;
    }
    return 0;

#else
    /* macOS und andere Unix-Systeme: aus /dev/urandom lesen.
     * Die Datei wird einmal geöffnet und offen gehalten (static);
     * das Betriebssystem schließt sie beim Programmende. */
    static FILE *urandom = NULL;
    if (urandom == NULL) {
        urandom = fopen("/dev/urandom", "rb");
        if (urandom == NULL) {
            return -1;
        }
        /* Keine Pufferung: sonst lägen Zufallsbytes in einem
         * internen Puffer der C-Bibliothek herum. */
        setvbuf(urandom, NULL, _IONBF, 0);
    }
    return (fread(buf, 1, len, urandom) == len) ? 0 : -1;
#endif
}

void secure_zero(void *buf, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)buf;
    while (len > 0) {
        *p++ = 0;
        len--;
    }
}

/*
 * Liefert eine gleichverteilte Zufallszahl im Bereich 0 .. n-1.
 *
 * Warum nicht einfach "zufall % n"?
 * Ein 32-Bit-Zufallswert hat 2^32 mögliche Werte. Ist 2^32 kein
 * Vielfaches von n, kommen kleine Ergebnisse minimal häufiger vor
 * (= Modulo-Bias). Lösung (Rejection Sampling): Wir akzeptieren nur
 * Werte unterhalb der größten durch n teilbaren Grenze und würfeln
 * sonst neu. Dadurch ist jedes Ergebnis exakt gleich wahrscheinlich.
 */
static int random_index(uint32_t n, uint32_t *result)
{
    /* 'limit' ist ein Vielfaches von n -> Werte 0..limit-1 sind fair */
    const uint32_t limit = UINT32_MAX - (UINT32_MAX % n);
    uint32_t value;

    do {
        if (secure_random_bytes(&value, sizeof value) != 0) {
            return -1;
        }
    } while (value >= limit);   /* zu groß -> verwerfen, neu ziehen */

    *result = value % n;
    return 0;
}

/* ======================================================================
 *  Zeichenvorräte zusammenstellen
 * ====================================================================== */

/* Kopiert 'src' in 'set' und lässt dabei ggf. ähnliche Zeichen weg. */
static void build_set(CharSet *set, const char *src, bool avoid_similar)
{
    set->len = 0;
    for (const char *c = src; *c != '\0'; c++) {
        if (avoid_similar && strchr(CHARS_SIMILAR, *c) != NULL) {
            continue;   /* verwechselbares Zeichen überspringen */
        }
        set->chars[set->len++] = *c;
    }
}

/*
 * Baut für jede gewählte Kategorie einen Zeichenvorrat (sets[])
 * sowie den Gesamtvorrat aller gewählten Zeichen (all).
 * Rückgabe: Anzahl der gewählten Kategorien (0 bis 4).
 */
static size_t collect_sets(const PasswordOptions *opt, CharSet sets[4], CharSet *all)
{
    const char *sources[4];
    size_t count = 0;

    if (opt->use_upper)   sources[count++] = CHARS_UPPER;
    if (opt->use_lower)   sources[count++] = CHARS_LOWER;
    if (opt->use_digits)  sources[count++] = CHARS_DIGITS;
    if (opt->use_symbols) sources[count++] = CHARS_SYMBOLS;

    all->len = 0;
    for (size_t i = 0; i < count; i++) {
        build_set(&sets[i], sources[i], opt->avoid_similar);
        /* an den Gesamtvorrat anhängen */
        memcpy(all->chars + all->len, sets[i].chars, sets[i].len);
        all->len += sets[i].len;
    }
    return count;
}

/* ======================================================================
 *  Öffentliche Funktionen
 * ====================================================================== */

void options_set_defaults(PasswordOptions *opt)
{
    opt->length        = PW_DEFAULT_LEN;
    opt->use_upper     = true;
    opt->use_lower     = true;
    opt->use_digits    = true;
    opt->use_symbols   = true;
    opt->avoid_similar = false;
}

GenResult generate_password(const PasswordOptions *opt, char *out, size_t out_size)
{
    CharSet sets[4];
    CharSet all;
    size_t  num_sets;
    size_t  pos = 0;
    uint32_t idx;

    /* --- 1. Eingaben prüfen --- */
    if (opt == NULL || out == NULL) {
        return GEN_ERR_BUFFER;
    }
    if (opt->length < PW_MIN_LEN || opt->length > PW_MAX_LEN) {
        return GEN_ERR_LENGTH;
    }
    if (out_size < opt->length + 1) {   /* +1 für das abschließende '\0' */
        return GEN_ERR_BUFFER;
    }

    num_sets = collect_sets(opt, sets, &all);
    if (num_sets == 0) {
        return GEN_ERR_NO_CATEGORY;
    }

    /* --- 2. Aus jeder gewählten Kategorie genau ein Zeichen ziehen ---
     * So ist garantiert, dass jede Kategorie mindestens einmal vorkommt. */
    for (size_t i = 0; i < num_sets; i++) {
        if (random_index((uint32_t)sets[i].len, &idx) != 0) {
            goto random_failed;
        }
        out[pos++] = sets[i].chars[idx];
    }

    /* --- 3. Restliche Stellen aus dem Gesamtvorrat auffüllen --- */
    while (pos < opt->length) {
        if (random_index((uint32_t)all.len, &idx) != 0) {
            goto random_failed;
        }
        out[pos++] = all.chars[idx];
    }
    out[pos] = '\0';

    /* --- 4. Mischen (Fisher-Yates-Shuffle) ---
     * Sonst stünden die Pflichtzeichen aus Schritt 2 immer vorne
     * (z. B. immer erst ein Großbuchstabe) – das wäre vorhersagbar. */
    for (size_t i = opt->length - 1; i > 0; i--) {
        char tmp;
        if (random_index((uint32_t)(i + 1), &idx) != 0) {
            goto random_failed;
        }
        tmp      = out[i];
        out[i]   = out[idx];
        out[idx] = tmp;
    }
    return GEN_OK;

random_failed:
    /* Bei einem Fehler kein halbfertiges Passwort zurücklassen */
    secure_zero(out, out_size);
    return GEN_ERR_RANDOM;
}

double password_entropy_bits(const PasswordOptions *opt)
{
    CharSet sets[4];
    CharSet all;

    if (collect_sets(opt, sets, &all) == 0 || all.len < 2) {
        return 0.0;
    }
    /* Jedes Zeichen trägt log2(Zeichenvorrat) Bit Zufall bei */
    return (double)opt->length * log2((double)all.len);
}

PasswordStrength evaluate_strength(const PasswordOptions *opt)
{
    double bits = password_entropy_bits(opt);

    if (bits >= ENTROPY_STRONG) {
        return STRENGTH_STRONG;
    }
    if (bits >= ENTROPY_MEDIUM) {
        return STRENGTH_MEDIUM;
    }
    return STRENGTH_WEAK;
}

const char *strength_to_string(PasswordStrength s)
{
    switch (s) {
    case STRENGTH_STRONG: return "stark";
    case STRENGTH_MEDIUM: return "mittel";
    case STRENGTH_WEAK:   return "schwach";
    }
    return "unbekannt";
}

const char *gen_error_string(GenResult r)
{
    switch (r) {
    case GEN_OK:              return "kein Fehler";
    case GEN_ERR_LENGTH:      return "Die Länge muss zwischen 8 und 128 liegen.";
    case GEN_ERR_NO_CATEGORY: return "Es muss mindestens eine Zeichenkategorie ausgewählt sein.";
    case GEN_ERR_BUFFER:      return "Interner Fehler: Puffer zu klein.";
    case GEN_ERR_RANDOM:      return "Das Betriebssystem konnte keine sicheren Zufallszahlen liefern.";
    }
    return "unbekannter Fehler";
}
