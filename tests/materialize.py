#!/usr/bin/env python3
"""Copy the vulnerable samples to DEST with their fake credentials filled in.

The committed samples contain only `@@BW:<name>@@` tokens so that no credential-shaped string is ever pushed
(GitHub push protection / secret scanners would flag them). Values are assembled from fragments at run time.
They are fake: none of them was ever issued by a provider.

  python3 tests/materialize.py DEST [sample ...]
"""
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")

# shortcut: fixed fake values; if a provider ever matches one exactly, change the fragments.
FAKE = {
    "STRIPE_LIVE": "sk" + "_live_" + "51Hx9qLmN3pQrStUvWxYz0123AbCdEfGh",
    "DB_PASSWORD": "Pr0d" + "Passw0rd2024",
    "AWS_KEY_ID": "AK" + "IA" + "Z7QW3RT5YU6IOP2L",
    "GOOGLE_WEB_KEY": "AI" + "za" + "SyD3x7Kq9WmZpL2vN8bR4tY6uC1eH5jF0gA",
    "GOOGLE_ANDROID_KEY": "AI" + "za" + "SyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvW",
    "OPENAI": "sk" + "-proj-" + "Q2xH7vLm9PzR4tW8yB1nK6dF3jS5aE0cU2iO7gT9hY4",
    "SUPABASE_SERVICE": "ey" + "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + "." + "ey" +
                        "Jpc3MiOiJzdXBhYmFzZSIsInJlZiI6Inh5emNvbXBhbnkiLCJyb2xlIjoic2VydmljZV9yb2xlIiwiaWF0IjoxNzAwMDAwMDAwLCJleHAiOjIwMTU1NzYwMDB9"
                        + "." + "Zm9vYmFyYmF6cXV4c2lnbmF0dXJlMTIzNDU2Nzg5MA",
}


def fill(text):
    for k, v in FAKE.items():
        text = text.replace("@@BW:%s@@" % k, v)
    return text


def materialize(dest, names=None):
    os.makedirs(dest, exist_ok=True)
    out = []
    for name in names or sorted(os.listdir(SAMPLES)):
        src, dst = os.path.join(SAMPLES, name), os.path.join(dest, name)
        if os.path.exists(dst):
            shutil.rmtree(dst)
        shutil.copytree(src, dst)
        for d, _, files in os.walk(dst):
            for f in files:
                p = os.path.join(d, f)
                try:
                    with open(p, encoding="utf-8") as fh:
                        t = fh.read()
                except UnicodeDecodeError:  # binary files (e.g. .DS_Store) carry no tokens
                    continue
                if "@@BW:" in t:
                    with open(p, "w", encoding="utf-8") as fh:
                        fh.write(fill(t))
        out.append(dst)
    return out


def _check_dest(dest):
    """Refuse option-like args and destinations inside this repository (filled copies must never be committed)."""
    if dest.startswith("-"):
        sys.exit(__doc__)
    repo = os.path.realpath(os.path.join(HERE, ".."))
    target = os.path.realpath(dest)
    if target == repo or target.startswith(repo + os.sep):
        sys.exit("refusing to write materialized samples inside the repository: %s" % target)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    _check_dest(sys.argv[1])
    for p in materialize(sys.argv[1], sys.argv[2:] or None):
        print(p)
