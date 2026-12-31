import os
import stat
from pathlib import Path
from .model import ContractError

MAX_SOURCE_BYTES = 1024 * 1024


def read_regular(root: Path, relative: str, limit: int = MAX_SOURCE_BYTES) -> bytes:
    """Read bounded bytes through directory descriptors, rejecting symlinks."""
    if Path(relative).is_absolute() or any(
        x in ("", ".", "..") for x in relative.split("/")
    ):
        raise ContractError("invalid relative file path")
    try:
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise ContractError("cannot open source root") from exc
    try:
        parts = relative.split("/")
        for part in parts[:-1]:
            next_directory = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory
            )
            os.close(directory)
            directory = next_directory
        fd = os.open(
            parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
        )
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ContractError("source must be a regular file")
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise ContractError("source size limit exceeded")
            return data
    except OSError as exc:
        raise ContractError(f"cannot read regular file: {relative}") from exc
    finally:
        os.close(directory)
