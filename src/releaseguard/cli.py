"""Command-line interface (``scs``) for ReleaseGuard."""

import typer

from releaseguard import __version__

app = typer.Typer(help="ReleaseGuard: signed software updates backed by a PKI.")


@app.callback()
def main() -> None:
    """ReleaseGuard command-line tools."""


@app.command()
def version() -> None:
    """Print the ReleaseGuard version."""
    typer.echo(__version__)


if __name__ == "__main__":
    app()
