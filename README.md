# Bypass Wordlist Generator

Generate filter bypass payloads for usernames, keywords, and identifiers. Built for CTF challenges and bug bounty research.

## Tools

| File | Description |
|------|-------------|
| `bypass_generator.html` | Interactive browser-based GUI with export |
| `bypass_generator.py` | Python CLI for scripting and automation |

---

## Bypass Techniques Covered

| Category | Techniques |
|----------|-----------|
| **case** | UPPERCASE, lowercase, Title, alternating, all mixed-case combos |
| **homoglyph** | Cyrillic, Greek, leet speak substitutions (per character & full) |
| **unicode** | ZWSP, ZWJ, ZWNJ, BOM, RLO/LRO, SHY, MVS, combining diacritics, fullwidth, superscript |
| **injection** | Null bytes (`\x00`, `%00`, `\0`) in prefix/suffix/mid positions, CRLF |
| **encoding** | URL, double URL, HTML entities (decimal/hex), Unicode escapes, Base64, hex |
| **whitespace** | Space, tab, newline, CR, CRLF, NBSP, EM SPACE in prefix/suffix/mid |
| **special** | 30+ special character prefix/suffix combinations |
| **truncation** | Long padding, repetition, null-terminated long strings |

---

## Python CLI

### Basic usage
```bash
python3 bypass_generator.py admin
```

### Filter by category
```bash
python3 bypass_generator.py admin --category case homoglyph
```

### Export to file
```bash
# Wordlist (txt)
python3 bypass_generator.py admin --format txt -o wordlist.txt

# JSON with metadata
python3 bypass_generator.py admin --format json -o payloads.json

# CSV
python3 bypass_generator.py admin --format csv -o payloads.csv
```

### Show statistics
```bash
python3 bypass_generator.py admin --stats
```

### Pipe into Burp / ffuf / wfuzz
```bash
python3 bypass_generator.py admin --format txt | ffuf -w - -u https://target.com/api/register -X POST -d '{"Identity":"FUZZ"}'
```

---

## HTML GUI

Open `bypass_generator.html` in any browser. No server needed.

- Type your word → click **Generate**
- Filter by category tabs
- Search/filter results
- Click any row to copy payload
- Export as JSON / TXT / CSV

---

## Example Output (word: `admin`)

```
ADMIN                          ← case
аdmin                          ← cyrillic homoglyph (а = U+0430)
admin​                         ← ZWSP suffix (U+200B)
admin%00                       ← null byte URL encoded
%61dmin                        ← URL encode first char
admin\u0000                    ← null byte literal
ａｄｍｉｎ                    ← fullwidth
&#97;&#100;&#109;&#105;&#110;  ← HTML decimal entities
YWRtaW4=                       ← Base64
```

---

## Use Cases

- **CTF**: Username registration bypass, admin impersonation, filter evasion
- **Bug Bounty**: Account takeover via username normalization, Unicode security issues
- **Pentesting**: Input validation bypass, stored XSS via homoglyphs

---

## Legal

Use only on systems you own or have explicit written permission to test. The authors are not responsible for misuse.
