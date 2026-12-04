"""Keep secrets out of what the corpus runners upload: one scrubber for text, and one pass over an output folder.

A Scrubber masks each secret, the password half of a `user:password` secret, their base64 and
URL-safe base64 forms wherever they sit in an encoded string, and their percent-encoded forms. A
secret that still shows up once whitespace and escaped line breaks (JSON's `\\n`) are removed, as
when it is split across lines, is a leak the text can't be masked for, and scrub_tree withholds that
file.

Each runner scrubs what it hands on, such as the record it sends the judge, and calls scrub_tree on
its output folder before it exits, so a file that no writer scrubbed is covered too. GitHub's runner
masks each registered secret, its base64 and its percent-encoded forms in the job log, so a console
that only the job log keeps needs no Stream. run_corpus.py's console is also uploaded, as
bench-cells.sh's run.log, so it masks the console with Stream.

Masking is a best effort for secrets a run prints by accident. It can't stop a program that holds a
secret and chooses to disguise it, for example by reversing it.
"""
import base64
import re
import urllib.parse
from pathlib import Path

MASK = "***"
WITHHELD = "withheld: this file held a secret in a form the runner could not mask\n"
# The shortest base64 core that is masked. Shorter fragments would match ordinary text.
MIN_CORE = 6
# The shortest secret that marks a file as leaking once its whitespace is removed.
MIN_LEAK = 4
# Whitespace, and the escaped line breaks and tabs of a JSON or Python string, such as `\\n`.
_WHITESPACE = re.compile(r"(?:\s|\\+[nrt])+")


def _cores(data, alphabet):
    """The base64 characters that encode `data` and nothing else, at each of the three byte
    offsets the data can sit at in a longer encoded string."""
    cores = []
    for offset in range(3):
        encoded = base64.b64encode(b"\0" * offset + data).decode().rstrip("=")
        start = -(-offset * 4 // 3)
        end = (offset + len(data)) * 8 // 6
        core = encoded[start:end]
        if alphabet == "url":
            core = core.translate(str.maketrans("+/", "-_"))
        if len(core) >= MIN_CORE:
            cores.append(core)
    return cores


def variants(secret):
    """Every spelling of `secret` that a Scrubber masks."""
    out = set()
    for part in {secret, secret.partition(":")[2]}:
        if not part or not part.strip():
            continue
        out.add(part)
        data = part.encode()
        out.update(_cores(data, "std"))
        out.update(_cores(data, "url"))
        for quoted in (urllib.parse.quote(part, safe=""), urllib.parse.quote_plus(part)):
            if quoted != part:
                out.add(quoted)
    return out


def contains_core(text, secret):
    """Whether `text` still holds a base64 core of `secret`."""
    return any(core in text for core in _cores(secret.encode(), "std") + _cores(secret.encode(), "url"))


class Scrubber:
    """A callable that masks every spelling of the secrets it was given."""

    def __init__(self, secrets):
        self.secrets = [s for s in secrets if s and s.strip()]
        parts = {p for s in self.secrets for p in (s, s.partition(":")[2]) if p.strip()}
        self.leak_parts = sorted((p for p in parts if len(p) >= MIN_LEAK), key=len, reverse=True)
        self.ordered = sorted({v for s in self.secrets for v in variants(s)}, key=len, reverse=True)

    def __call__(self, text):
        for spelling in self.ordered:
            text = text.replace(spelling, MASK)
        return text

    def leaks(self, text):
        """Whether `text` still holds a secret once whitespace and escaped breaks are removed."""
        squeezed = _WHITESPACE.sub("", text)
        return any(part in squeezed for part in self.leak_parts)


class Stream:
    """A text stream that masks what is written to it, for a console that is also saved to a file."""

    def __init__(self, stream, scrub):
        self.stream, self.scrub = stream, scrub

    def write(self, text):
        return self.stream.write(self.scrub(text))

    def __getattr__(self, name):
        return getattr(self.stream, name)


def scrub_tree(root, scrub):
    """Mask each file in `root` and in its immediate subfolders, in place, and rename each of those
    files or folders whose name holds a secret. That is the depth the workflows upload (`*.log`,
    `*/serve.log`, a guide cell's folder); deeper is a cell's own project, such as node_modules.
    A file that still leaks gets WITHHELD as its whole text. Links are not followed. Returns the
    withheld files."""
    root = Path(root)
    if not root.is_dir() or not scrub.ordered:
        return []
    withheld = []
    folders = [p for p in root.iterdir() if p.is_dir() and not p.is_symlink()] + [root]
    for here in folders:
        names = [p.name for p in here.iterdir()]
        files = [n for n in names if (here / n).is_file() and not (here / n).is_symlink()]
        dirs = [n for n in names if here == root and (here / n).is_dir()]
        for name in files:
            path = here / name
            if path.is_symlink() or not path.is_file():
                continue
            raw = path.read_bytes()
            text = raw.decode("utf-8", "surrogateescape")
            masked = scrub(text)
            if scrub.leaks(masked):
                path.write_text(WITHHELD)
                withheld.append(path)
            elif masked != text:
                path.write_bytes(masked.encode("utf-8", "surrogateescape"))
        for name in files + dirs:
            masked = scrub(name)
            if masked != name:
                (here / name).rename(here / masked)
                withheld = [here / masked if p == here / name else p for p in withheld]
    return withheld
