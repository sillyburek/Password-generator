/*
 * generator.h - Schnittstelle der Passwort-Logik
 *
 * Hier stehen nur die Deklarationen (Typen, Konstanten, Funktionen).
 * Die eigentliche Umsetzung befindet sich in generator.c.
 */
#ifndef GENERATOR_H
#define GENERATOR_H

#include <stdbool.h>
#include <stddef.h>

/* Erlaubter Bereich und Standardwert für die Passwortlänge */
#define PW_MIN_LEN     8
#define PW_MAX_LEN     128
#define PW_DEFAULT_LEN 16

/* Alle Einstellungen, die das Passwort beeinflussen */
typedef struct {
    size_t length;        /* gewünschte Länge (PW_MIN_LEN bis PW_MAX_LEN)  */
    bool   use_upper;     /* Großbuchstaben A-Z verwenden?                 */
    bool   use_lower;     /* Kleinbuchstaben a-z verwenden?                */
    bool   use_digits;    /* Ziffern 0-9 verwenden?                        */
    bool   use_symbols;   /* Sonderzeichen verwenden?                      */
    bool   avoid_similar; /* leicht verwechselbare Zeichen weglassen?      */
} PasswordOptions;

/* Mögliche Stärke-Einstufungen */
typedef enum {
    STRENGTH_WEAK,
    STRENGTH_MEDIUM,
    STRENGTH_STRONG
} PasswordStrength;

/* Rückgabewerte von generate_password() */
typedef enum {
    GEN_OK = 0,           /* alles in Ordnung                              */
    GEN_ERR_LENGTH,       /* Länge außerhalb des erlaubten Bereichs        */
    GEN_ERR_NO_CATEGORY,  /* keine Zeichenkategorie ausgewählt             */
    GEN_ERR_BUFFER,       /* Zielpuffer fehlt oder ist zu klein            */
    GEN_ERR_RANDOM        /* Betriebssystem lieferte keine Zufallszahlen   */
} GenResult;

/* Setzt alle Optionen auf sinnvolle Standardwerte (16 Zeichen, alles an). */
void options_set_defaults(PasswordOptions *opt);

/*
 * Erzeugt ein Passwort gemäß den Optionen und schreibt es (mit '\0'
 * am Ende) nach 'out'. 'out_size' muss mindestens length + 1 sein.
 * Aus jeder gewählten Kategorie ist garantiert mindestens ein Zeichen enthalten.
 */
GenResult generate_password(const PasswordOptions *opt, char *out, size_t out_size);

/* Entropie in Bit: Länge * log2(Anzahl möglicher Zeichen). */
double password_entropy_bits(const PasswordOptions *opt);

/* Stufe die Stärke anhand der Entropie ein. */
PasswordStrength evaluate_strength(const PasswordOptions *opt);

/* Texte für die Anzeige */
const char *strength_to_string(PasswordStrength s);
const char *gen_error_string(GenResult r);

/*
 * Füllt 'buf' mit 'len' kryptografisch sicheren Zufallsbytes.
 * Rückgabe: 0 bei Erfolg, -1 bei Fehler.
 */
int secure_random_bytes(void *buf, size_t len);

/*
 * Überschreibt Speicher mit Nullen. Durch 'volatile' darf der Compiler
 * diesen Schritt nicht wegoptimieren (ein normales memset könnte er
 * entfernen, wenn der Puffer danach nicht mehr gelesen wird).
 */
void secure_zero(void *buf, size_t len);

#endif /* GENERATOR_H */
