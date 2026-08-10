#!/usr/bin/env python3
"""Write a sorted SHA256SUMS file for release assets without following symlinks."""

from __future__ import annotations

import argparse
from pathlib import Path

from release_lib import ToolchainError, safe_relpath, sha256_file, write_bytes_atomic


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    try:
        directory = args.directory.resolve()
        if not directory.is_dir():
            raise ToolchainError(f"hash directory does not exist: {directory}")
        output = (args.output or directory / "SHA256SUMS").resolve()
        files: list[tuple[str, Path]] = []
        for candidate in directory.rglob("*"):
            if candidate.is_symlink():
                raise ToolchainError(f"refusing to hash symlink: {candidate}")
            if candidate.is_file() and candidate.resolve() != output:
                relative = safe_relpath(candidate.relative_to(directory).as_posix())
                files.append((relative, candidate))
        lines = [f"{sha256_file(path)}  {relative}" for relative, path in sorted(files)]
        write_bytes_atomic(output, ("\n".join(lines) + "\n").encode("utf-8"))
        print(f"wrote {len(lines)} hashes: {output}")
    except ToolchainError as exc:
        print(f"hash generation failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
