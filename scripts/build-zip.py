#!/usr/bin/env python3
"""Build an EGO archive with extension files at the archive root."""

from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile
import json

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
METADATA = ROOT / "metadata.json"
DEV_FILES = {"eslint.config.js"}


def main():
    metadata = json.loads(METADATA.read_text(encoding="utf-8"))
    uuid = metadata["uuid"]
    output = DIST / f"{uuid}.zip"
    DIST.mkdir(exist_ok=True)

    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        archive.write(METADATA, "metadata.json")
        for path in sorted(ROOT.glob("*.js")):
            if path.name not in DEV_FILES:
                archive.write(path, path.name)
        archive.write(ROOT / "LICENSE", "LICENSE")

    with ZipFile(output) as archive:
        names = archive.namelist()
        if archive.testzip() is not None:
            raise RuntimeError("The generated archive failed its integrity check")
        if "metadata.json" not in names or "extension.js" not in names:
            raise RuntimeError("The archive is missing required extension files")
        if any("/" in name for name in names):
            raise RuntimeError("Extension files must be at the archive root")

    print(output)


if __name__ == "__main__":
    main()
