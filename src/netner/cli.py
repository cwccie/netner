"""CLI interface for netner — extract entities from text or files."""

from __future__ import annotations

import json
import logging
import sys

import click

from netner import __version__
from netner.entities import EntityType
from netner.extractor import EntityExtractor


def _setup_logging(verbose: bool) -> None:
    """Configure logging based on verbosity."""
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(name)s %(levelname)s: %(message)s",
    )


@click.group()
@click.version_option(version=__version__, prog_name="netner")
def main() -> None:
    """netner — Named entity recognition for network and security text."""


@main.command()
@click.argument("input_text", required=False)
@click.option(
    "-f",
    "--file",
    "filepath",
    type=click.Path(exists=True),
    help="Read input from file.",
)
@click.option(
    "-t",
    "--type",
    "entity_type",
    type=click.Choice([t.value for t in EntityType], case_sensitive=False),
    help="Extract only this entity type.",
)
@click.option("--no-normalize", is_flag=True, help="Disable entity normalization.")
@click.option("-v", "--verbose", is_flag=True, help="Enable debug logging.")
@click.option("--pretty", is_flag=True, help="Pretty-print JSON output.")
def extract(
    input_text: str | None,
    filepath: str | None,
    entity_type: str | None,
    no_normalize: bool,
    verbose: bool,
    pretty: bool,
) -> None:
    """Extract entities from text or a file.

    Provide INPUT_TEXT as an argument or use --file to read from a file.
    If neither is provided, reads from stdin.
    """
    _setup_logging(verbose)

    # Determine input text
    if input_text is not None:
        text = input_text
    elif filepath is not None:
        with open(filepath) as fh:
            text = fh.read()
    elif not sys.stdin.isatty():
        text = sys.stdin.read()
    else:
        click.echo("Error: provide text as argument, --file, or pipe via stdin.", err=True)
        sys.exit(1)

    # Configure extractor
    enabled_types = None
    if entity_type:
        etype = EntityType(entity_type)
        enabled_types = {etype}

    extractor = EntityExtractor(
        enabled_types=enabled_types,
        normalize=not no_normalize,
    )

    # Extract
    if entity_type:
        etype = EntityType(entity_type)
        entities = extractor.extract_type(text, etype)
    else:
        entities = extractor.extract(text)

    # Output as JSON
    output = {
        "entity_count": len(entities),
        "entities": [e.to_dict() for e in entities],
    }

    indent = 2 if pretty else None
    click.echo(json.dumps(output, indent=indent))
