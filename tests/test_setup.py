"""Stage 1 smoke tests: confirm the package layout and metadata are correct."""

import importlib
from pathlib import Path

import rsa_slicer

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_version_is_defined():
    assert rsa_slicer.__version__ == "0.1.0"


def test_subpackages_import():
    for name in ("rsa_slicer.attacks", "rsa_slicer.utils"):
        module = importlib.import_module(name)
        assert module.__doc__ is not None


def test_required_folders_exist():
    for folder in ("challenges", "docs", "tests", "rsa_slicer/attacks", "rsa_slicer/utils"):
        assert (PROJECT_ROOT / folder).is_dir(), f"missing folder: {folder}"


def test_packaging_files_exist():
    for name in ("pyproject.toml", "requirements.txt", "Makefile", "README.md", ".gitignore"):
        assert (PROJECT_ROOT / name).is_file(), f"missing file: {name}"