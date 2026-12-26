"""Shows the version of the two builds, or sets it in every file that holds it.

    python .github/scripts/set_version.py            prints the version, and fails if the files disagree
    python .github/scripts/set_version.py 1.4.0      sets it
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# For each file: the text before the version, and the text after it
FILES = {
    'python/pcap_analyzer.py': (r"^__version__ = '", "'"),
    'rust/Cargo.toml': (r'^\[package\]\r?\n(?:(?!\[).*\n)*?version = "', '"'),
    'rust/Cargo.lock': (r'^name = "pcap_analyzer"\r?\nversion = "', '"'),
}
VERSION = r'[0-9]+\.[0-9]+\.[0-9]+'


def main():
    new = sys.argv[1] if len(sys.argv) > 1 else None
    if new is not None and not re.fullmatch(VERSION, new):
        sys.exit(f'Not a version: {new}')
    found = {}
    for name, (before, after) in FILES.items():
        path = ROOT / name
        # Without changing the line ends, which differ between the files on Windows
        text = path.read_bytes().decode('utf-8')
        pattern = re.compile(f'({before})({VERSION})({re.escape(after)})', re.MULTILINE)
        matches = pattern.findall(text)
        if len(matches) != 1:
            sys.exit(f'{name}: expected the version once, found it {len(matches)} times')
        found[name] = matches[0][1]
        if new is not None:
            path.write_bytes(pattern.sub(lambda match: match[1] + new + match[3], text).encode('utf-8'))
    if new is None:
        if len(set(found.values())) != 1:
            sys.exit(f'The files hold different versions: {found}')
        print(found['python/pcap_analyzer.py'])


if __name__ == '__main__':
    main()
