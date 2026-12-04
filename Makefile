# Makefile für den Passwort-Generator
#
#   make          -> Programm bauen
#   make run      -> bauen und starten (Menü)
#   make clean    -> erzeugte Dateien löschen

CC      = gcc
CFLAGS  = -Wall -Wextra -std=c11 -O2
LDLIBS  = -lm

SRC     = src/main.c src/generator.c
OBJ     = $(SRC:.c=.o)

# Unterschiede zwischen Windows und Linux/macOS
ifeq ($(OS),Windows_NT)
    TARGET  = passgen.exe
    LDLIBS += -lbcrypt                # für BCryptGenRandom()
    # cmd.exe kennt kein "rm". Wer in MSYS2/Git-Bash arbeitet,
    # kann "make clean RM='rm -f'" verwenden.
    RM      = del /Q /F
    CLEAN_FILES = $(subst /,\,$(OBJ)) $(TARGET)
else
    TARGET  = passgen
    RM      = rm -f
    CLEAN_FILES = $(OBJ) $(TARGET)
endif

.PHONY: all run clean

all: $(TARGET)

# Programm aus den Objektdateien linken
$(TARGET): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

# Jede .c-Datei einzeln zu einer .o-Datei übersetzen
src/%.o: src/%.c src/generator.h
	$(CC) $(CFLAGS) -c $< -o $@

run: $(TARGET)
	./$(TARGET)

clean:
	-$(RM) $(CLEAN_FILES)
