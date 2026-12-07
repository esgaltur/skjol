"""Filesystem safeguards for generated protection artifacts."""

from __future__ import annotations

import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


def atomic_write_bytes(path: Path, content: bytes) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=path.parent,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def atomic_write_text(path: Path, content: str, encoding: str = "utf-8") -> None:
    atomic_write_bytes(Path(path), content.encode(encoding))


def validate_file_output(input_path: Path, output_path: Path) -> None:
    source = Path(input_path).resolve(strict=False)
    destination = Path(output_path).resolve(strict=False)
    if source == destination:
        raise ValueError("Input and output must be different files; refusing to overwrite source code")


def validate_directory_output(input_path: Path, output_path: Path) -> None:
    source = Path(input_path).resolve(strict=False)
    destination = Path(output_path).resolve(strict=False)
    if source == destination or source in destination.parents:
        raise ValueError("Output directory must be outside the input directory")
    if destination in source.parents:
        raise ValueError("Output directory must not contain the input directory")


@contextmanager
def staged_directory(output_path: Path) -> Iterator[Path]:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix=f".{output_path.name}.skjol-",
        dir=output_path.parent,
    ) as temporary:
        staging = Path(temporary) / "output"
        staging.mkdir()
        yield staging


def publish_directory(staging: Path, output_path: Path) -> None:
    staging = Path(staging)
    output_path = Path(output_path)
    for source in sorted(path for path in staging.rglob("*") if path.is_file()):
        atomic_write_bytes(output_path / source.relative_to(staging), source.read_bytes())
