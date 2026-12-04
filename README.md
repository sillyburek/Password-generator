# Password-generator
A secure command-line password generator written in C, using cryptographically secure randomness.

# 🔐 Password Generator

A simple and secure command-line password generator written in C.
It uses cryptographically secure random numbers instead of `rand()`,
so the generated passwords cannot be predicted.

## Features

- Custom password length (8 to 128 characters, default: 16)
- Choose which characters to include:
  - Uppercase letters (A–Z)
  - Lowercase letters (a–z)
  - Numbers (0–9)
  - Special characters (!@#$%...)
- Option to avoid similar-looking characters (l, 1, I, O, 0)
- Generate multiple passwords at once
- Guarantees at least one character from every selected category
- Password strength indicator (weak / medium / strong)
- Interactive menu or command-line arguments

## Why is it secure?

- Uses `getrandom()` / `/dev/urandom` on Linux and macOS
- Uses `BCryptGenRandom()` on Windows
- Avoids modulo bias by using rejection sampling
- Clears password buffers from memory after use

## Build

**Linux / macOS**
```bash
make
```

**Windows (MinGW)**
```bash
gcc -Wall -Wextra -std=c11 src/main.c src/generator.c -o passgen.exe -lbcrypt
```

## Usage

Start the interactive menu:
```bash
./passgen
```

Or use command-line arguments:
```bash
./passgen -l 20 -n 3 --no-symbols
```

| Option          | Description                          |
|-----------------|--------------------------------------|
| `-l <number>`   | Password length                      |
| `-n <number>`   | Number of passwords to generate      |
| `--no-upper`    | Exclude uppercase letters            |
| `--no-lower`    | Exclude lowercase letters            |
| `--no-digits`   | Exclude numbers                      |
| `--no-symbols`  | Exclude special characters           |
| `--no-similar`  | Avoid similar-looking characters     |

## Example Output

```
Password 1: k7#Qm2!vXp9@Lz4R   [strong]
Password 2: Tq8$wN3&hY6^bF1e   [strong]
Password 3: Rx5%jK9*cV2!mW7s   [strong]
```

## License

This project is licensed under the MIT License.
