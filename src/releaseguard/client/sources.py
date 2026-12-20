"""Where the updater gets releases from: the update server, or a plain folder (mirror).

A source is **untrusted**. It only moves bytes; the updater checks everything.
"""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Protocol

import httpx

from releaseguard.release import Manifest, ManifestError, SignatureBundle, parse_version

_CRL_RE = re.compile(rb"-----BEGIN X509 CRL-----.+?-----END X509 CRL-----\s*", re.DOTALL)


class SourceError(Exception):
    """The source could not be reached or sent something unreadable."""


@dataclass
class Offer:
    """What a source claims is the latest release. Nothing here is trusted yet."""

    manifest: Manifest
    signatures: SignatureBundle


class Source(Protocol):
    def latest(self, name: str) -> Offer: ...

    def crls(self) -> list[bytes]: ...

    def download(self, offer: Offer, dst: BinaryIO, limit: int) -> None:
        """Write the artifact to ``dst``. Stop with SourceError after ``limit`` bytes."""
        ...


def split_crls(text: bytes) -> list[bytes]:
    return [m.group(0) for m in _CRL_RE.finditer(text)]


def _copy_limited(src: BinaryIO, dst: BinaryIO, limit: int) -> None:
    total = 0
    while chunk := src.read(1024 * 1024):
        total += len(chunk)
        if total > limit:
            raise SourceError("download is larger than the manifest says")
        dst.write(chunk)


class HttpSource:
    """The ReleaseGuard update server."""

    def __init__(self, base_url: str, client: httpx.Client | None = None, timeout: float = 30):
        self.base_url = base_url.rstrip("/")
        self.http = client or httpx.Client(timeout=timeout, follow_redirects=False)

    def _get(self, path: str) -> httpx.Response:
        try:
            r = self.http.get(f"{self.base_url}{path}")
        except httpx.HTTPError as exc:
            raise SourceError(f"could not reach update server: {exc}") from exc
        if r.status_code == 404:
            raise SourceError("no release found on the server")
        if r.status_code != 200:
            raise SourceError(f"update server answered {r.status_code}")
        return r

    def latest(self, name: str) -> Offer:
        try:
            doc = self._get(f"/releases/{name}/latest").json()
            manifest = Manifest.from_dict(doc["manifest"])
            sigs = SignatureBundle.from_json(json.dumps(doc["signatures"]).encode())
        except (ValueError, KeyError, TypeError, ManifestError) as exc:
            raise SourceError(f"server sent an unreadable release: {exc}") from exc
        return Offer(manifest, sigs)

    def crls(self) -> list[bytes]:
        return split_crls(self._get("/crls").content)

    def download(self, offer: Offer, dst: BinaryIO, limit: int) -> None:
        m = offer.manifest
        url = f"{self.base_url}/releases/{m.name}/{m.version}/artifact"
        try:
            with self.http.stream("GET", url) as r:
                if r.status_code != 200:
                    raise SourceError(f"artifact download answered {r.status_code}")
                total = 0
                for chunk in r.iter_bytes(1024 * 1024):
                    total += len(chunk)
                    if total > limit:
                        raise SourceError("download is larger than the manifest says")
                    dst.write(chunk)
        except httpx.HTTPError as exc:
            raise SourceError(f"download failed: {exc}") from exc


class DirectorySource:
    """A folder laid out like ``scs sign`` output (a mirror, USB stick, ...).

    ``<dir>/<artifact>``, ``<artifact>.manifest.json``, ``<artifact>.sigs.json``,
    plus any ``*.crl`` files.
    """

    def __init__(self, root: Path):
        self.root = Path(root)

    def latest(self, name: str) -> Offer:
        best: tuple[tuple[int, int, int], Path, Manifest] | None = None
        for path in self.root.glob("*.manifest.json"):
            try:
                m = Manifest.from_json(path.read_bytes())
            except ManifestError:
                continue
            if m.name == name and (best is None or parse_version(m.version) > best[0]):
                best = (parse_version(m.version), path, m)
        if best is None:
            raise SourceError("no release found in the mirror")
        _, path, manifest = best
        sig_path = path.with_name(manifest.artifact + ".sigs.json")
        try:
            sigs = SignatureBundle.from_json(sig_path.read_bytes())
        except OSError as exc:
            raise SourceError("mirror has no signatures file") from exc
        return Offer(manifest, sigs)

    def crls(self) -> list[bytes]:
        out: list[bytes] = []
        for p in sorted(self.root.glob("*.crl")):
            out.extend(split_crls(p.read_bytes()))
        return out

    def download(self, offer: Offer, dst: BinaryIO, limit: int) -> None:
        try:
            with (self.root / offer.manifest.artifact).open("rb") as src:
                _copy_limited(src, dst, limit)
        except OSError as exc:
            raise SourceError(f"mirror is missing the artifact: {exc}") from exc


def copy_release(src_dir: Path, dst_dir: Path, artifact: str) -> None:
    """Helper for demos: copy an artifact and its manifest/signatures to a mirror."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    for suffix in ("", ".manifest.json", ".sigs.json"):
        shutil.copy2(src_dir / (artifact + suffix), dst_dir / (artifact + suffix))
