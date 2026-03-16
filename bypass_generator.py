#!/usr/bin/env python3
"""
Bypass Wordlist Generator
Generates username/keyword filter bypass payloads for CTF and bug bounty research.
Usage: python3 bypass_generator.py <word> [options]
"""

import argparse
import json
import sys
import base64
import urllib.parse
from itertools import product

CYRILLIC = {
    'a':'а','e':'е','o':'о','p':'р','c':'с','x':'х','i':'і','y':'у',
    'A':'А','E':'Е','O':'О','P':'Р','C':'С','X':'Х','B':'В',
    'H':'Н','K':'К','M':'М','T':'Т','Y':'У'
}
GREEK = {
    'a':'α','e':'ε','o':'ο','i':'ι','n':'η','v':'ν',
    'A':'Α','E':'Ε','O':'Ο','I':'Ι','N':'Ν'
}
FULLWIDTH = {
    chr(i): chr(0xFF21 + i - 65) for i in range(65, 91)  # A-Z
}
FULLWIDTH.update({
    chr(i): chr(0xFF41 + i - 97) for i in range(97, 123)  # a-z
})
FULLWIDTH.update({
    chr(i): chr(0xFF10 + i - 48) for i in range(48, 58)   # 0-9
})
LEET = {'a':'@','o':'0','i':'1','l':'1','e':'3','s':'5','t':'7','b':'6'}
SUPERSCRIPT = {
    'a':'ᵃ','b':'ᵇ','c':'ᶜ','d':'ᵈ','e':'ᵉ','f':'ᶠ','g':'ᵍ','h':'ʰ',
    'i':'ⁱ','j':'ʲ','k':'ᵏ','l':'ˡ','m':'ᵐ','n':'ⁿ','o':'ᵒ','p':'ᵖ',
    'r':'ʳ','s':'ˢ','t':'ᵗ','u':'ᵘ','v':'ᵛ','w':'ʷ','x':'ˣ','y':'ʸ','z':'ᶻ'
}

INVISIBLES = [
    ('\u200b', 'ZWSP'),
    ('\u200c', 'ZWNJ'),
    ('\u200d', 'ZWJ'),
    ('\u200e', 'LRM'),
    ('\u200f', 'RLM'),
    ('\ufeff', 'BOM'),
    ('\u00ad', 'SHY'),
    ('\u2060', 'WJ'),
    ('\u180e', 'MVS'),
    ('\u034f', 'CGJ'),
    ('\u202a', 'LRE'),
    ('\u202b', 'RLE'),
    ('\u202c', 'PDF'),
    ('\u202f', 'NNBSP'),
]

def replace_all(word, mapping):
    for k, v in mapping.items():
        word = word.replace(k, v)
    return word

def replace_at(word, idx, mapping):
    chars = list(word)
    if chars[idx] in mapping:
        chars[idx] = mapping[chars[idx]]
    return ''.join(chars)

def generate(word, categories=None):
    payloads = []
    w = word

    def add(label, category, values):
        if not isinstance(values, list):
            values = [values]
        for v in values:
            if v != w:
                if categories is None or category in categories:
                    payloads.append({'label': label, 'category': category, 'value': v})

    # === CASE ===
    add('UPPERCASE', 'case', w.upper())
    add('lowercase', 'case', w.lower())
    add('Title case', 'case', w.capitalize())
    add('Alternating upper first', 'case', ''.join(c.upper() if i%2==0 else c.lower() for i,c in enumerate(w)))
    add('Alternating lower first', 'case', ''.join(c.lower() if i%2==0 else c.upper() for i,c in enumerate(w)))

    if len(w) <= 10:
        lower = w.lower()
        seen = set()
        for mask in range(1, (1 << len(w)) - 1):
            variant = ''.join(c.upper() if (mask >> i) & 1 else c for i, c in enumerate(lower))
            if variant not in seen:
                seen.add(variant)
                add('mixed case combo', 'case', variant)

    # === INJECTION ===
    add('null byte suffix', 'injection', w + '\x00')
    add('null byte prefix', 'injection', '\x00' + w)
    add('null byte after char 1', 'injection', w[0] + '\x00' + w[1:])
    add('null byte %00 suffix', 'injection', w + '%00')
    add('null byte %00 prefix', 'injection', '%00' + w)
    add('CRLF suffix', 'injection', w + '\r\n')
    add('newline suffix', 'injection', w + '\n')
    add('null literal suffix', 'injection', w + '\\0')

    # === UNICODE INVISIBLE ===
    for ch, name in INVISIBLES:
        add(f'{name} suffix', 'unicode', w + ch)
        add(f'{name} prefix', 'unicode', ch + w)
        add(f'{name} after char 1', 'unicode', w[0] + ch + w[1:])

    add('RLO prefix', 'unicode', '\u202e' + w)
    add('LRO prefix', 'unicode', '\u202d' + w)
    add('RLO reversed', 'unicode', '\u202e' + w[::-1])

    fw = replace_all(w, FULLWIDTH)
    if fw != w:
        add('Fullwidth chars', 'unicode', fw)

    sup = replace_all(w.lower(), SUPERSCRIPT)
    if sup != w.lower():
        add('Superscript chars', 'unicode', sup)

    for ch in ['\u0301', '\u0302', '\u0303', '\u0308', '\u0307']:
        add('combining diacritic interleaved', 'unicode', ch.join(list(w)) + ch)

    # === HOMOGLYPH ===
    cyr_full = replace_all(w, CYRILLIC)
    if cyr_full != w:
        add('Cyrillic full', 'homoglyph', cyr_full)
    cyr_up = replace_all(w.upper(), CYRILLIC)
    if cyr_up != w.upper():
        add('Cyrillic uppercase', 'homoglyph', cyr_up)
    for i, c in enumerate(w):
        if c in CYRILLIC:
            add(f'Cyrillic pos {i} ({c})', 'homoglyph', replace_at(w, i, CYRILLIC))

    grk_full = replace_all(w, GREEK)
    if grk_full != w:
        add('Greek full', 'homoglyph', grk_full)
    for i, c in enumerate(w):
        if c in GREEK:
            add(f'Greek pos {i} ({c})', 'homoglyph', replace_at(w, i, GREEK))

    leet_full = replace_all(w.lower(), LEET)
    if leet_full != w.lower():
        add('Full leet', 'homoglyph', leet_full)
    for i, c in enumerate(w.lower()):
        if c in LEET:
            add(f'Leet pos {i} ({c})', 'homoglyph', replace_at(w.lower(), i, LEET))

    # === ENCODING ===
    add('URL encoded', 'encoding', urllib.parse.quote(w))
    add('Double URL encoded', 'encoding', urllib.parse.quote(urllib.parse.quote(w)))
    add('URL encode first char', 'encoding', f'%{ord(w[0]):02x}' + w[1:])
    add('HTML decimal entities', 'encoding', ''.join(f'&#{ord(c)};' for c in w))
    add('HTML hex entities', 'encoding', ''.join(f'&#x{ord(c):x};' for c in w))
    add('Unicode escape', 'encoding', ''.join(f'\\u{ord(c):04x}' for c in w))
    add('Base64', 'encoding', base64.b64encode(w.encode()).decode())
    add('Hex string', 'encoding', w.encode().hex())
    add('Hex 0x prefix', 'encoding', '0x' + w.encode().hex())

    # === WHITESPACE ===
    ws_chars = [(' ','space'),('\t','tab'),('\n','newline'),('\r','CR'),
                ('\r\n','CRLF'),('\u00a0','NBSP'),('\u2003','EM SPACE')]
    for ch, name in ws_chars:
        add(f'{name} suffix', 'whitespace', w + ch)
        add(f'{name} prefix', 'whitespace', ch + w)
        add(f'{name} mid', 'whitespace', w[0] + ch + w[1:])

    # === SPECIAL CHARS ===
    for ch in ['_','-','.','!','@','#','$','%','^','&','*','~','`',"'",'/','+','=','|','\\',':',';',',']:
        add(f"suffix '{ch}'", 'special', w + ch)
        add(f"prefix '{ch}'", 'special', ch + w)
    add('dotslash prefix', 'special', './' + w)
    add('double slash prefix', 'special', '//' + w)

    # === TRUNCATION ===
    add('long padding 200x A', 'truncation', w + 'A' * 200)
    add('long padding 500x space', 'truncation', w + ' ' * 500)
    add('repeated x2', 'truncation', w * 2)
    add('repeated x3', 'truncation', w * 3)
    add('null terminated long', 'truncation', w + '\x00' + 'A' * 100)

    return payloads

def main():
    parser = argparse.ArgumentParser(
        description='Generate filter bypass payloads for a given word',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 bypass_generator.py admin
  python3 bypass_generator.py admin --category case homoglyph
  python3 bypass_generator.py admin --format json -o payloads.json
  python3 bypass_generator.py admin --format txt -o wordlist.txt
  python3 bypass_generator.py admin --stats
        """
    )
    parser.add_argument('word', help='Word to generate bypass payloads for')
    parser.add_argument('--category', nargs='+',
        choices=['case','injection','unicode','homoglyph','encoding','whitespace','special','truncation'],
        help='Filter by category (default: all)')
    parser.add_argument('--format', choices=['txt','json','csv'], default='txt',
        help='Output format (default: txt)')
    parser.add_argument('-o', '--output', help='Output file (default: stdout)')
    parser.add_argument('--stats', action='store_true', help='Show statistics')
    parser.add_argument('--no-dedup', action='store_true', help='Keep duplicate values')

    args = parser.parse_args()

    payloads = generate(args.word, set(args.category) if args.category else None)

    if not args.no_dedup:
        seen = set()
        deduped = []
        for p in payloads:
            if p['value'] not in seen:
                seen.add(p['value'])
                deduped.append(p)
        payloads = deduped

    if args.stats:
        from collections import Counter
        cats = Counter(p['category'] for p in payloads)
        print(f"\n[*] Word: {args.word}", file=sys.stderr)
        print(f"[*] Total payloads: {len(payloads)}", file=sys.stderr)
        for cat, count in sorted(cats.items()):
            print(f"    {cat:15s} {count}", file=sys.stderr)
        print(file=sys.stderr)

    if args.format == 'json':
        output = json.dumps(payloads, ensure_ascii=False, indent=2)
    elif args.format == 'csv':
        lines = ['value,label,category']
        for p in payloads:
            v = p['value'].replace('"', '""')
            lines.append(f'"{v}","{p["label"]}",{p["category"]}')
        output = '\n'.join(lines)
    else:
        output = '\n'.join(p['value'] for p in payloads)

    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(output)
        print(f"[+] Saved {len(payloads)} payloads to {args.output}", file=sys.stderr)
    else:
        print(output)

if __name__ == '__main__':
    main()
