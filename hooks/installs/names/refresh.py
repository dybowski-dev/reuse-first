"""Rebuilds npm.txt and pypi.txt, the most used package names on npm and PyPI. Run by hand before a release:

    python3 hooks/installs/names/refresh.py

npm:  the npm-high-impact package by Titus Wormer (MIT), checked against the hash npm publishes for it.
PyPI: "Top PyPI Packages" by Hugo van Kemenade (CC BY 4.0), https://hugovk.dev/top-pypi-packages/
"""

import base64
import hashlib
import io
import json
import re
import tarfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
KEEP = 5000
AGENT = {"User-Agent": "reuse-first (+https://github.com/dybowski-dev/reuse-first)"}


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=AGENT), timeout=60) as r:  # noqa: S310 # nosemgrep
        return r.read()


def write(name: str, header: list, names: list) -> None:
    if len(names) < KEEP:
        raise SystemExit(f"{name}: only {len(names)} names; the source has probably changed")
    text = "".join(f"# {line}\n" for line in header) + "\n".join(names[:KEEP]) + "\n"
    (HERE / name).write_text(text, encoding="utf-8")
    print(f"{name}: {KEEP} names")


def npm() -> None:
    meta = json.loads(fetch("https://registry.npmjs.org/npm-high-impact/latest"))
    raw = fetch(meta["dist"]["tarball"])
    algorithm, _, expected = meta["dist"]["integrity"].partition("-")
    if algorithm != "sha512" or base64.b64encode(hashlib.sha512(raw).digest()).decode() != expected:
        raise SystemExit("npm-high-impact: the download does not match its published hash")
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:  # read in memory, nothing is unpacked to disk
        text = tar.extractfile("package/lib/top.js").read().decode()
    names = re.findall(r"^\s*'([^']+)',?$", text, re.M)
    write("npm.txt", [f"The {KEEP} most used npm packages, from npm-high-impact {meta['version']}.",
                      "MIT licence, (c) Titus Wormer. Full notice: LICENSES.md in this folder."], names)


def pypi() -> None:
    data = json.loads(fetch("https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json"))
    names = [re.sub(r"[-_.]+", "-", row["project"]).lower() for row in data["rows"]]
    write("pypi.txt", [f"The {KEEP} most used PyPI packages, from Top PyPI Packages, {data['last_update'][:10]}.",
                       "By Hugo van Kemenade, CC BY 4.0. Changes: shortened, names normalised. See LICENSES.md."], names)


if __name__ == "__main__":
    npm()
    pypi()
