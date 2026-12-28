"""Canonical identities for repositories and packages."""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass

# canonical ecosystem -> (OSV ecosystem, deps.dev system, purl type)
ECOSYSTEMS = {
    "npm": ("npm", "NPM", "npm"),
    "pypi": ("PyPI", "PYPI", "pypi"),
    "cargo": ("crates.io", "CARGO", "cargo"),
    "go": ("Go", "GO", "golang"),
    "maven": ("Maven", "MAVEN", "maven"),
    "nuget": ("NuGet", "NUGET", "nuget"),
    "rubygems": ("RubyGems", "RUBYGEMS", "gem"),
}
ALIASES = {
    "crates": "cargo", "crates.io": "cargo", "rust": "cargo", "pip": "pypi", "python": "pypi",
    "golang": "go", "gem": "rubygems", "ruby": "rubygems", "node": "npm", "js": "npm",
}

_REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")


class IdentityError(ValueError):
    pass


def canonical_repo(text: str) -> str:
    """Accept ``owner/repo`` or a github.com URL; return ``owner/repo``."""
    t = text.strip()
    stripped = re.sub(r"^(?:(?:https?://)?(?:www\.)?github\.com/|git@github\.com:|ssh://git@github\.com/)", "", t)
    is_url = stripped != t
    t = stripped.split("?")[0].split("#")[0].strip("/")
    parts = t.split("/")
    if len(parts) >= 2:
        parts[1] = parts[1].removesuffix(".git")
    if len(parts) < 2 or (len(parts) > 2 and not is_url):
        raise IdentityError(f"not an OWNER/REPO: {text!r}")
    t = "/".join(parts[:2])
    if not _REPO_RE.match(t):
        raise IdentityError(f"not an OWNER/REPO: {text!r}")
    return t


@dataclass(frozen=True)
class PackageId:
    ecosystem: str  # canonical key of ECOSYSTEMS
    name: str
    version: str | None

    @property
    def osv_ecosystem(self) -> str:
        return ECOSYSTEMS[self.ecosystem][0]

    @property
    def depsdev_system(self) -> str:
        return ECOSYSTEMS[self.ecosystem][1]

    @property
    def display(self) -> str:
        return f"{self.ecosystem}:{self.name}" + (f"@{self.version}" if self.version else "")

    @property
    def purl(self) -> str:
        ptype = ECOSYSTEMS[self.ecosystem][2]
        if self.ecosystem == "maven" and ":" in self.name:
            group, artifact = self.name.split(":", 1)
            path = f"{urllib.parse.quote(group)}/{urllib.parse.quote(artifact)}"
        elif self.ecosystem == "npm" and self.name.startswith("@"):
            scope, pkg = self.name.split("/", 1)
            path = f"{urllib.parse.quote(scope)}/{urllib.parse.quote(pkg)}"
        elif self.ecosystem == "go":
            path = self.name  # slashes are path segments in golang purls
        else:
            path = urllib.parse.quote(self.name, safe="")
        return f"pkg:{ptype}/{path}" + (f"@{urllib.parse.quote(self.version)}" if self.version else "")


def normalize_name(ecosystem: str, name: str) -> str:
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503
    if ecosystem == "npm":
        return name.lower()
    return name  # cargo: crates.io treats -/_ alike server-side; keep the name as given


def parse_package(spec: str, require_version: bool) -> PackageId:
    """Parse ``ECOSYSTEM:NAME[@VERSION]``; scoped npm names and Maven ``g:a`` work."""
    if ":" not in spec:
        raise IdentityError(f"expected ECOSYSTEM:NAME[@VERSION], got {spec!r}")
    eco_raw, rest = spec.split(":", 1)
    eco = ALIASES.get(eco_raw.strip().lower(), eco_raw.strip().lower())
    if eco not in ECOSYSTEMS:
        raise IdentityError(f"unsupported ecosystem {eco_raw!r}; supported: {', '.join(ECOSYSTEMS)}")
    rest = rest.strip()
    at = rest.rfind("@")
    if at > 0:
        name, version = rest[:at], rest[at + 1:]
    else:
        name, version = rest, None
    if not name or (version is not None and not version):
        raise IdentityError(f"malformed package spec {spec!r}")
    if require_version and not version:
        raise IdentityError(f"an exact version is required: {spec!r} (use ECOSYSTEM:NAME@VERSION)")
    if version and any(ch in version for ch in "^~<>=* |,"):
        raise IdentityError(f"version must be exact, not a range: {version!r}")
    return PackageId(eco, normalize_name(eco, name), version)
