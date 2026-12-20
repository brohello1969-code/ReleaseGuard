"""Command-line interface (``scs``) for ReleaseGuard.

Passphrases are asked for interactively. For scripts and tests they can instead
come from the ``SCS_PASSPHRASE`` environment variable.
"""

from __future__ import annotations

import datetime as dt
import os
from collections.abc import Callable
from functools import wraps
from pathlib import Path
from typing import Annotated, Any

import typer
from cryptography import x509

from releaseguard import __version__, keystore, pki
from releaseguard.crypto import hybrid, keys
from releaseguard.release import (
    Manifest,
    ManifestError,
    ReleaseVerificationError,
    SignatureBundle,
    check_artifact,
    create_manifest,
    sign_manifest,
    verify_release,
    verify_signatures,
)

app = typer.Typer(
    help="ReleaseGuard: signed software updates backed by a PKI.", no_args_is_help=True
)
ca_app = typer.Typer(help="Certificate authority commands (Root and Intermediate CA).")
app.add_typer(ca_app, name="ca")
server_app = typer.Typer(help="Run and manage the update server.")
app.add_typer(server_app, name="server")

PASSPHRASE_ENV = "SCS_PASSPHRASE"  # noqa: S105 - env var name, not a secret

_EXPECTED_ERRORS = (
    hybrid.DecryptionError,
    keystore.KeystoreError,
    pki.ChainVerificationError,
    ManifestError,
    ReleaseVerificationError,
    ValueError,
    TypeError,
    OSError,
)


def _friendly_errors(func: Callable[..., Any]) -> Callable[..., Any]:
    """Turn expected failures into one ``ERROR:`` line and exit code 1."""

    @wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return func(*args, **kwargs)
        except _EXPECTED_ERRORS as exc:
            typer.secho(f"ERROR: {exc}", err=True, fg=typer.colors.RED)
            raise typer.Exit(1) from exc

    return wrapper


# --- small helpers ---------------------------------------------------------------


def _passphrase(label: str, confirm: bool = False) -> str:
    env = os.environ.get(PASSPHRASE_ENV)
    if env:
        return env
    return typer.prompt(f"Passphrase for {label}", hide_input=True, confirmation_prompt=confirm)


def _load_signing_key(path: Path) -> keys.Ed25519PrivateKey:
    key = keystore.load_private_key(path, _passphrase(str(path)))
    if not isinstance(key, keys.Ed25519PrivateKey):
        raise ValueError(f"{path} is not an Ed25519 signing key")
    return key


def _load_cert(path: Path) -> x509.Certificate:
    return pki.load_certificate_pem(path.read_bytes())


def _load_crls(paths: list[Path]) -> list[x509.CertificateRevocationList]:
    return [pki.load_crl_pem(p.read_bytes()) for p in paths]


def _write_new(path: Path, data: bytes) -> None:
    """Write a file, refusing to overwrite one that exists."""
    with path.open("xb") as f:
        f.write(data)


def manifest_path(artifact: Path) -> Path:
    return artifact.with_name(artifact.name + ".manifest.json")


def signatures_path(artifact: Path) -> Path:
    return artifact.with_name(artifact.name + ".sigs.json")


# Reusable option types
KeyOpt = Annotated[Path, typer.Option(help="Encrypted private key file (keystore).")]
CertOpt = Annotated[Path, typer.Option(help="Certificate (PEM).")]
OutOpt = Annotated[Path, typer.Option(help="Output file.")]
ChainOpt = Annotated[Path, typer.Option(help="Intermediate CA certificate (PEM).")]
RootOpt = Annotated[Path, typer.Option(help="Pinned Root CA certificate (PEM).")]
CrlOpt = Annotated[list[Path], typer.Option(help="CRL file (PEM). Give one per CA.")]


# --- general ---------------------------------------------------------------------


@app.command()
def version() -> None:
    """Print the ReleaseGuard version."""
    typer.echo(__version__)


@app.command()
@_friendly_errors
def keygen(
    out: OutOpt,
    kind: Annotated[str, typer.Option("--type", help="ed25519 (signing) or x25519.")] = "ed25519",
) -> None:
    """Create a key pair: OUT is the encrypted private key, OUT.pub.pem the public key."""
    if kind == keys.KEY_TYPE_ED25519:
        private: keys.PrivateKey = keys.generate_signing_key()
    elif kind == keys.KEY_TYPE_X25519:
        private = keys.generate_encryption_key()
    else:
        raise ValueError("--type must be ed25519 or x25519")
    pub_path = out.with_name(out.name + ".pub.pem")
    if pub_path.exists():
        raise ValueError(f"{pub_path} already exists")
    keystore.save_private_key(out, private, _passphrase(str(out), confirm=True))
    _write_new(pub_path, keys.public_key_to_pem(private.public_key()))
    typer.echo(f"Wrote {out} (encrypted private key) and {pub_path}")


# --- CA --------------------------------------------------------------------------


@ca_app.command("init-root")
@_friendly_errors
def ca_init_root(
    key: KeyOpt,
    out: OutOpt,
    name: Annotated[str, typer.Option(help="Common name.")] = "ReleaseGuard Root CA",
) -> None:
    """Create the self-signed Root CA certificate."""
    cert = pki.create_root_ca(_load_signing_key(key), common_name=name)
    _write_new(out, pki.certificate_to_pem(cert))
    pki.CARegistry().save(pki.registry_path(out))
    typer.echo(f"Wrote Root CA certificate {out} (serial {cert.serial_number})")


def _load_public_signing_key(path: Path) -> keys.Ed25519PublicKey:
    pub = keys.load_public_key_pem(path.read_bytes())
    if not isinstance(pub, keys.Ed25519PublicKey):
        raise ValueError(f"{path} is not an Ed25519 public key")
    return pub


def _record(ca_cert_path: Path, cert: x509.Certificate) -> None:
    registry = pki.CARegistry.load(pki.registry_path(ca_cert_path))
    registry.record(cert)
    registry.save(pki.registry_path(ca_cert_path))


@ca_app.command("init-intermediate")
@_friendly_errors
def ca_init_intermediate(
    root_key: KeyOpt,
    root_cert: CertOpt,
    pubkey: Annotated[Path, typer.Option(help="Intermediate CA public key (PEM).")],
    out: OutOpt,
    name: Annotated[str, typer.Option(help="Common name.")] = "ReleaseGuard Intermediate CA",
) -> None:
    """Have the Root CA sign the Intermediate CA certificate."""
    cert = pki.create_intermediate_ca(
        _load_signing_key(root_key),
        _load_cert(root_cert),
        _load_public_signing_key(pubkey),
        common_name=name,
    )
    _write_new(out, pki.certificate_to_pem(cert))
    _record(root_cert, cert)
    pki.CARegistry().save(pki.registry_path(out))
    typer.echo(f"Wrote Intermediate CA certificate {out} (serial {cert.serial_number})")


@ca_app.command("issue")
@_friendly_errors
def ca_issue(
    ca_key: KeyOpt,
    ca_cert: CertOpt,
    pubkey: Annotated[Path, typer.Option(help="The person's public key (PEM).")],
    name: Annotated[str, typer.Option(help="The person's name, e.g. Alice.")],
    role: Annotated[pki.Role, typer.Option(help="publisher or approver.")],
    out: OutOpt,
    days: Annotated[int, typer.Option(help="Validity in days.")] = 365,
) -> None:
    """Issue a publisher or approver certificate."""
    cert = pki.issue_certificate(
        _load_signing_key(ca_key),
        _load_cert(ca_cert),
        _load_public_signing_key(pubkey),
        name,
        role,
        validity=dt.timedelta(days=days),
    )
    _write_new(out, pki.certificate_to_pem(cert))
    _record(ca_cert, cert)
    typer.echo(f"Wrote {role.value} certificate for {name}: {out} (serial {cert.serial_number})")


DaysCrlOpt = Annotated[int, typer.Option(help="Days until the CRL goes stale.")]
REASON_CHOICES = ", ".join(r.value for r in x509.ReasonFlags if r.value != "removeFromCRL")


def _publish_crl(
    registry: pki.CARegistry, ca_key: Path, ca_cert: Path, out: Path, days: int
) -> x509.CertificateRevocationList:
    crl = registry.make_crl(
        _load_signing_key(ca_key), _load_cert(ca_cert), validity=dt.timedelta(days=days)
    )
    out.write_bytes(pki.crl_to_pem(crl))
    registry.save(pki.registry_path(ca_cert))
    typer.echo(f"Wrote CRL {out} (number {registry.crl_number}, {len(registry.revoked)} revoked)")
    return crl


@ca_app.command("crl")
@_friendly_errors
def ca_crl(
    ca_key: KeyOpt,
    ca_cert: CertOpt,
    out: Annotated[Path, typer.Option(help="Output CRL file (overwritten).")],
    days: DaysCrlOpt = 7,
) -> None:
    """Publish a fresh signed CRL with every revocation so far.

    Run it again before the old CRL goes stale, or clients will refuse to update.
    """
    registry = pki.CARegistry.load(pki.registry_path(ca_cert))
    _publish_crl(registry, ca_key, ca_cert, out, days)


@ca_app.command("revoke")
@_friendly_errors
def ca_revoke(
    ca_key: KeyOpt,
    ca_cert: CertOpt,
    out: Annotated[Path, typer.Option(help="Where to write the new CRL.")],
    cert: Annotated[Path | None, typer.Option(help="Certificate to revoke (PEM).")] = None,
    serial: Annotated[int | None, typer.Option(help="Or: serial number to revoke.")] = None,
    reason: Annotated[str, typer.Option(help=f"One of: {REASON_CHOICES}.")] = "keyCompromise",
    days: DaysCrlOpt = 7,
) -> None:
    """Revoke a certificate (e.g. a compromised key) and publish the new CRL."""
    if (cert is None) == (serial is None):
        raise ValueError("give exactly one of --cert or --serial")
    target = _load_cert(cert).serial_number if cert else serial
    assert target is not None  # noqa: S101 - checked above
    try:
        flag = x509.ReasonFlags(reason)
    except ValueError as exc:
        raise ValueError(f"--reason must be one of: {REASON_CHOICES}") from exc
    registry = pki.CARegistry.load(pki.registry_path(ca_cert))
    registry.revoke(target, flag)
    record = registry.find(target)
    who = f"{record.common_name} ({record.role})" if record else str(target)
    typer.echo(f"Revoked {who}, serial {target}, reason {flag.value}")
    _publish_crl(registry, ca_key, ca_cert, out, days)


@ca_app.command("rotate")
@_friendly_errors
def ca_rotate(
    ca_key: KeyOpt,
    ca_cert: CertOpt,
    old_cert: Annotated[Path, typer.Option(help="The certificate being replaced.")],
    pubkey: Annotated[Path, typer.Option(help="The new public key (PEM).")],
    out: Annotated[Path, typer.Option(help="Where to write the new certificate.")],
    crl_out: Annotated[Path, typer.Option(help="Where to write the new CRL.")],
    keep_old: Annotated[
        bool, typer.Option(help="Let the old certificate run to expiry instead of revoking it.")
    ] = False,
    days: DaysCrlOpt = 7,
) -> None:
    """Rotate a key: new certificate with the same name and role, old one revoked."""
    registry = pki.CARegistry.load(pki.registry_path(ca_cert))
    old = _load_cert(old_cert)
    new = pki.rotate_certificate(
        registry,
        _load_signing_key(ca_key),
        _load_cert(ca_cert),
        old,
        _load_public_signing_key(pubkey),
        revoke_old=not keep_old,
    )
    _write_new(out, pki.certificate_to_pem(new))
    action = "kept until expiry" if keep_old else "revoked (superseded)"
    typer.echo(f"Wrote new certificate {out} (serial {new.serial_number}); old one {action}")
    _publish_crl(registry, ca_key, ca_cert, crl_out, days)


@ca_app.command("list")
@_friendly_errors
def ca_list(ca_cert: CertOpt) -> None:
    """Show the certificates this CA issued and whether they are revoked."""
    registry = pki.CARegistry.load(pki.registry_path(ca_cert))
    revoked = {r.serial: r for r in registry.revoked}
    for rec in registry.issued:
        status = f"REVOKED ({revoked[rec.serial].reason.value})" if rec.serial in revoked else "ok"
        typer.echo(f"{rec.serial}  {rec.common_name:<30} {rec.role:<10} {rec.not_after}  {status}")
    typer.echo(f"CRL number: {registry.crl_number}")


# --- releases --------------------------------------------------------------------


@app.command()
@_friendly_errors
def sign(
    artifact: Annotated[Path, typer.Argument(help="The release file, e.g. app.zip.")],
    name: Annotated[str, typer.Option(help="Product name.")],
    version: Annotated[str, typer.Option("--version", help="Release version, e.g. 1.2.0.")],
    key: KeyOpt,
    cert: CertOpt,
    chain: ChainOpt,
    days: Annotated[int, typer.Option(help="Days until the manifest expires.")] = 30,
) -> None:
    """Publisher step: hash the artifact, write its manifest and sign it."""
    manifest = create_manifest(artifact, name, version, validity=dt.timedelta(days=days))
    entry = sign_manifest(
        manifest, _load_signing_key(key), _load_cert(cert), pki.Role.PUBLISHER, [_load_cert(chain)]
    )
    bundle = SignatureBundle()
    bundle.add(entry)
    _write_new(manifest_path(artifact), manifest.to_json())
    _write_new(signatures_path(artifact), bundle.to_json())
    typer.echo(f"Signed {artifact.name} {version} (sha256 {manifest.sha256})")
    typer.echo(f"Wrote {manifest_path(artifact)} and {signatures_path(artifact)}")


@app.command()
@_friendly_errors
def cosign(
    artifact: Annotated[Path, typer.Argument(help="The release file, e.g. app.zip.")],
    key: KeyOpt,
    cert: CertOpt,
    chain: ChainOpt,
    root: RootOpt,
    crl: CrlOpt,
) -> None:
    """Approver step: check the artifact and the publisher's signature, then add yours."""
    manifest = Manifest.from_json(manifest_path(artifact).read_bytes())
    check_artifact(manifest, artifact)
    bundle = SignatureBundle.from_json(signatures_path(artifact).read_bytes())
    signers = verify_signatures(
        manifest, bundle, _load_cert(root), _load_crls(crl), required_roles=[pki.Role.PUBLISHER]
    )
    entry = sign_manifest(
        manifest, _load_signing_key(key), _load_cert(cert), pki.Role.APPROVER, [_load_cert(chain)]
    )
    bundle.add(entry)
    verify_signatures(manifest, bundle, _load_cert(root), _load_crls(crl))  # two-person rule
    signatures_path(artifact).write_bytes(bundle.to_json())
    publisher = signers[pki.Role.PUBLISHER].common_name
    typer.echo(f"Cosigned {artifact.name} {manifest.version} (published by {publisher})")


@app.command()
@_friendly_errors
def verify(
    artifact: Annotated[Path, typer.Argument(help="The release file, e.g. app.zip.")],
    root: RootOpt,
    crl: CrlOpt,
) -> None:
    """Check a release: both signatures, certificates, CRLs, expiry and SHA-256."""
    manifest = Manifest.from_json(manifest_path(artifact).read_bytes())
    bundle = SignatureBundle.from_json(signatures_path(artifact).read_bytes())
    result = verify_release(manifest, bundle, _load_cert(root), _load_crls(crl))
    check_artifact(manifest, artifact)
    pub = result.signers[pki.Role.PUBLISHER].common_name
    appr = result.signers[pki.Role.APPROVER].common_name
    typer.secho(
        f"OK: {manifest.name} {manifest.version}, published by {pub}, approved by {appr}",
        fg=typer.colors.GREEN,
    )


# --- encryption ------------------------------------------------------------------


@app.command()
@_friendly_errors
def encrypt(
    file: Annotated[Path, typer.Argument(help="File to encrypt.")],
    to: Annotated[list[Path], typer.Option(help="Recipient X25519 public key (PEM). Repeatable.")],
    out: Annotated[Path | None, typer.Option(help="Output file (default FILE.enc).")] = None,
) -> None:
    """Encrypt a private build for one or more recipients."""
    recipients = []
    for path in to:
        pub = keys.load_public_key_pem(path.read_bytes())
        if not isinstance(pub, keys.X25519PublicKey):
            raise ValueError(f"{path} is not an X25519 encryption key")
        recipients.append(pub)
    out = out or file.with_name(file.name + ".enc")
    with file.open("rb") as src, out.open("xb") as dst:
        hybrid.encrypt_stream(src, dst, recipients)
    typer.echo(f"Encrypted {file} for {len(recipients)} recipient(s): {out}")


@app.command()
@_friendly_errors
def decrypt(
    file: Annotated[Path, typer.Argument(help="Encrypted file.")],
    key: Annotated[Path, typer.Option(help="Your encrypted X25519 private key (keystore).")],
    out: OutOpt,
) -> None:
    """Decrypt a private build. Nothing is written unless the whole file checks out."""
    private = keystore.load_private_key(key, _passphrase(str(key)))
    if not isinstance(private, keys.X25519PrivateKey):
        raise ValueError(f"{key} is not an X25519 encryption key")
    if out.exists():
        raise ValueError(f"{out} already exists")
    tmp = out.with_name(out.name + ".partial")
    try:
        with file.open("rb") as src, tmp.open("xb") as dst:
            hybrid.decrypt_stream(src, dst, private)
        tmp.replace(out)
    finally:
        tmp.unlink(missing_ok=True)
    typer.echo(f"Decrypted {file} to {out}")


# --- updater client --------------------------------------------------------------


@app.command()
@_friendly_errors
def update(
    name: Annotated[str, typer.Option(help="App name to update.")],
    root: RootOpt,
    install_dir: Annotated[Path, typer.Option(help="Where the app is installed.")],
    server: Annotated[str | None, typer.Option(help="Update server URL.")] = None,
    mirror: Annotated[Path | None, typer.Option(help="Or: a folder with releases.")] = None,
) -> None:
    """Check for an update; install it only if all six checks pass."""
    from releaseguard.client import DirectorySource, HttpSource, Status, Updater

    if (server is None) == (mirror is None):
        raise ValueError("give exactly one of --server or --mirror")
    source = HttpSource(server) if server else DirectorySource(mirror)  # type: ignore[arg-type]
    result = Updater(name, _load_cert(root), install_dir).update(source)
    for check in result.passed:
        typer.secho(f"  PASS  {check.label}", fg=typer.colors.GREEN)
    if result.status is Status.REJECTED:
        label = result.failed_check.label if result.failed_check else "fetch"
        typer.secho(f"  FAIL  {label}: {result.reason}", fg=typer.colors.RED, err=True)
        typer.secho("REJECTED: nothing was installed", fg=typer.colors.RED, err=True)
        raise typer.Exit(2)
    if result.status is Status.UP_TO_DATE:
        typer.echo(f"Up to date: {name} {result.version}")
    else:
        typer.secho(
            f"INSTALLED {name} {result.version} "
            f"(published by {result.publisher}, approved by {result.approver})",
            fg=typer.colors.GREEN,
        )


@app.command()
def status(install_dir: Annotated[Path, typer.Option(help="Where the app is installed.")]) -> None:
    """Show what is installed."""
    from releaseguard.client import InstallState

    state = InstallState.load(install_dir)
    if state.version is None:
        typer.echo("Nothing installed yet.")
    else:
        typer.echo(f"{state.name} {state.version} ({state.artifact}, sha256 {state.sha256})")


# --- demo ------------------------------------------------------------------------


@app.command()
def demo(
    workdir: Annotated[Path | None, typer.Option(help="Scratch folder (default: temp).")] = None,
) -> None:
    """Run the attack demo: Alice, Bob, the CA and Mallory."""
    import tempfile

    from releaseguard.demo import run_demo

    colors = {"green": typer.colors.GREEN, "red": typer.colors.RED, "cyan": typer.colors.CYAN}

    def echo(text: str, color: str | None = None) -> None:
        typer.secho(text, fg=colors.get(color or ""))

    folder = workdir or Path(tempfile.mkdtemp(prefix="releaseguard-demo-"))
    results = run_demo(folder, echo)
    blocked = sum(1 for r in results if r.ok and r.result.status.value == "rejected")
    typer.echo("")
    if all(r.ok for r in results):
        typer.secho(
            f"All {len(results)} scenarios behaved as designed: {blocked} attacks blocked.",
            fg=typer.colors.GREEN,
            bold=True,
        )
    else:
        bad = ", ".join(r.title for r in results if not r.ok)
        typer.secho(f"UNEXPECTED: {bad}", fg=typer.colors.RED, bold=True)
        raise typer.Exit(1)


# --- server ----------------------------------------------------------------------

DataDirOpt = Annotated[Path, typer.Option(help="Server data folder.")]


def _server_settings(data_dir: Path, root: Path):
    from releaseguard.server.setup import open_settings

    return open_settings(data_dir, root, _passphrase(f"server audit key in {data_dir}"))


@server_app.command("add-user")
@_friendly_errors
def server_add_user(
    username: Annotated[str, typer.Argument()],
    role: Annotated[str, typer.Option(help="admin, publisher or approver.")],
    root: RootOpt,
    data_dir: DataDirOpt = Path("server-data"),
) -> None:
    """Create a login for the server. The password is asked for (or SCS_USER_PASSWORD)."""
    from releaseguard.server.app import create_user

    settings = _server_settings(data_dir, root)
    password = os.environ.get("SCS_USER_PASSWORD") or typer.prompt(
        f"Password for {username}", hide_input=True, confirmation_prompt=True
    )
    create_user(settings, username, password, role)
    typer.echo(f"Created {role} user {username}")


@server_app.command("run")
@_friendly_errors
def server_run(
    root: RootOpt,
    data_dir: DataDirOpt = Path("server-data"),
    host: Annotated[str, typer.Option(help="Address to listen on.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Port.")] = 8000,
) -> None:
    """Start the update server (API docs at /docs)."""
    import uvicorn

    from releaseguard.server.app import create_app

    uvicorn.run(create_app(_server_settings(data_dir, root)), host=host, port=port)


if __name__ == "__main__":
    app()
