#!/usr/bin/env python3
"""
case_extract.py — Automatic watcher & CLI archive extractor for support case folders.

Features:
- Extracts .zip, .tar, .tar.gz, .tgz, .tar.bz2, .tbz2, .tar.xz, .txz, .tar.zst
  into dedicated <archive_stem>/ subfolders (avoiding opt / opt 2 collisions) with
  smart unwrapping when an archive already has a single matching <archive_stem>/ root.
- Recursively extracts nested .tar*/.tgz/.zip bundles inside extracted directories.
- Decompresses rotated .gz / .log.gz / .log-YYYYMMDD.gz / .bz2 / .xz log files in
  parallel across CPU cores while keeping all original archives and .gz files intact.
- Tracks processed files in .case_extractor/state.json by (path, size, mtime_ns)
  so files are never extracted twice unless --force is specified.
- Uses macOS CoreServices FSEvents (0% idle CPU) with automatic polling fallback,
  partial browser download filtering (.crdownload, .part, .download), and file
  stability + trailer verification before extracting.
"""

from __future__ import annotations

import argparse
import bz2
import concurrent.futures
import ctypes
import ctypes.util
import errno
import gzip
import json
import logging
import logging.handlers
import lzma
import os
import pathlib
import queue
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import uuid
import zipfile
from dataclasses import dataclass, field
from typing import Callable, Iterable


STATE_DIR_NAME = ".case_extractor"
STATE_FILE_NAME = "state.json"
PID_FILE_NAME = "watcher.pid"
LOG_FILE_NAME = "watcher.log"

IGNORED_DIR_NAMES = frozenset({
    ".git",
    STATE_DIR_NAME,
    "__MACOSX",
})

IGNORED_FILE_NAMES = frozenset({
    ".DS_Store",
    "Thumbs.db",
})

PARTIAL_DOWNLOAD_SUFFIXES = (
    ".crdownload",
    ".part",
    ".download",
    ".partial",
    ".tmp",
    ".temp",
    ".opdownload",
    ".filepart",
    ".decompress_tmp",
)

# Ordered longest-first so compound extensions match before single-part suffixes.
BUNDLE_EXTENSIONS = (
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".tar.zst",
    ".tar.lzma",
    ".tgz",
    ".taz",
    ".tbz2",
    ".tbz",
    ".txz",
    ".tzst",
    ".tlz",
    ".tar",
    ".zip",
)

SINGLE_COMPRESSED_EXTENSIONS = (
    ".gz",
    ".bz2",
    ".xz",
)


class ArchiveSecurityError(Exception):
    """Raised when an archive contains path traversal or unsafe link entries."""


class ArchiveCorruptError(Exception):
    """Raised when an archive is corrupt, truncated, or unreadable."""


@dataclass
class ExtractionSummary:
    bundles_extracted: int = 0
    nested_bundles_extracted: int = 0
    logs_decompressed: int = 0
    skipped: int = 0
    failed: int = 0
    extracted_paths: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def merge(self, other: ExtractionSummary) -> None:
        self.bundles_extracted += other.bundles_extracted
        self.nested_bundles_extracted += other.nested_bundles_extracted
        self.logs_decompressed += other.logs_decompressed
        self.skipped += other.skipped
        self.failed += other.failed
        self.extracted_paths.extend(other.extracted_paths)
        self.errors.extend(other.errors)


def is_ignored_path(path: pathlib.Path, root_dir: pathlib.Path | None = None) -> bool:
    """Return True if path or any relevant parent segment is hidden/temporary/internal."""
    name = path.name
    if not name:
        return True
    lower_name = name.lower()
    if name in IGNORED_FILE_NAMES or name.startswith("._") or name.startswith("."):
        return True
    if any(lower_name.endswith(sfx) for sfx in PARTIAL_DOWNLOAD_SUFFIXES):
        return True

    check_parts: Iterable[str]
    if root_dir is not None:
        try:
            rel = path.resolve().relative_to(root_dir.resolve())
            check_parts = rel.parts[:-1]
        except ValueError:
            check_parts = path.parts[:-1]
    else:
        check_parts = path.parts[:-1]

    for part in check_parts:
        if (
            part in IGNORED_DIR_NAMES
            or part.startswith(".extract_tmp_")
            or part.endswith(".download")
            or part.startswith(".")
        ):
            return True
    return False


def classify_extension(filename: str) -> tuple[str | None, str]:
    """
    Classify filename by extension.
    Returns (kind, stem) where kind is 'bundle', 'single', or None.
    """
    lower = filename.lower()
    for ext in BUNDLE_EXTENSIONS:
        if lower.endswith(ext) and len(filename) > len(ext):
            return "bundle", filename[: -len(ext)]
    for ext in SINGLE_COMPRESSED_EXTENSIONS:
        if lower.endswith(ext) and len(filename) > len(ext):
            return "single", filename[: -len(ext)]
    return None, filename


def detect_magic_format(path: pathlib.Path) -> str | None:
    """Inspect magic bytes to identify 'zip', 'gzip', 'bzip2', 'xz', 'zstd', or 'tar'."""
    try:
        with path.open("rb") as fh:
            header = fh.read(512)
    except OSError:
        return None

    if len(header) >= 4 and header[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if len(header) >= 2 and header[:2] == b"\x1f\x8b":
        return "gzip"
    if len(header) >= 3 and header[:3] == b"BZh":
        return "bzip2"
    if len(header) >= 6 and header[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if len(header) >= 4 and header[:4] == b"\x28\xb5\x2f\xfd":
        return "zstd"
    if len(header) >= 262 and header[257:262] == b"ustar":
        return "tar"
    try:
        if tarfile.is_tarfile(path):
            return "tar"
    except OSError:
        pass
    return None


def _is_tar_header_bytes(block: bytes) -> bool:
    if len(block) >= 262 and block[257:262] == b"ustar":
        return True
    return False


def peek_compressed_stream_is_tar(path: pathlib.Path, magic: str) -> bool:
    """Return True if a .gz/.bz2/.xz single-stream file actually wraps a POSIX tar archive."""
    opener_map: dict[str, Callable[..., object]] = {
        "gzip": gzip.open,
        "bzip2": bz2.open,
        "xz": lzma.open,
    }
    opener = opener_map.get(magic)
    if opener is None:
        return False
    try:
        with opener(path, "rb") as stream:  # type: ignore[attr-defined]
            head = stream.read(512)
        return _is_tar_header_bytes(head)
    except Exception:
        return False


def _validate_member_path(member_name: str, link_target: str | None = None) -> tuple[str, bool]:
    """
    Validate archive member path and optional link target.
    Returns (clean_relative_path, is_external_link).
    Raises ArchiveSecurityError on path traversal ('..'), null bytes, or drive prefixes.
    """
    if "\x00" in member_name:
        raise ArchiveSecurityError(f"Null byte in archive member path: {member_name!r}")

    normalized_posix = member_name.replace("\\", "/")
    rel = normalized_posix.lstrip("/")
    if not rel:
        return "", False

    parts = pathlib.PurePosixPath(rel).parts
    if ".." in parts:
        raise ArchiveSecurityError(f"Path traversal ('..') detected in archive member: {member_name!r}")
    if parts and parts[0].endswith(":"):
        raise ArchiveSecurityError(f"Drive-letter path detected in archive member: {member_name!r}")

    clean_rel = "/".join(p for p in parts if p not in ("", "."))

    if link_target is not None:
        if "\x00" in link_target:
            raise ArchiveSecurityError(f"Null byte in symlink target: {link_target!r}")
        target_posix = link_target.replace("\\", "/")
        if target_posix.startswith("/"):
            return clean_rel, True
        member_parent = pathlib.PurePosixPath(clean_rel).parent
        combined_parts: list[str] = []
        for token in (member_parent / pathlib.PurePosixPath(target_posix)).parts:
            if token in ("", "."):
                continue
            if token == "..":
                if not combined_parts:
                    return clean_rel, True
                combined_parts.pop()
            else:
                combined_parts.append(token)

    return clean_rel, False


def _enforce_no_write_through_external_links(
    all_clean_paths: list[str],
    external_links: set[str],
) -> None:
    """Reject Symlink-Slip archives that attempt to write files through an external symlink."""
    if not external_links:
        return
    for p in all_clean_paths:
        if p in external_links:
            continue
        for ext_link in external_links:
            if p.startswith(ext_link + "/"):
                raise ArchiveSecurityError(
                    f"Archive member writes through external symlink {ext_link!r}: {p!r}"
                )


def validate_archive_safety_and_integrity(path: pathlib.Path, magic: str | None) -> set[str]:
    """
    Validate both completeness/integrity and path-traversal safety before touching disk.
    Returns set of clean relative member paths that are external symlinks/hardlinks
    (safe to skip during extraction so benign Linux symlinks like jdk -> /usr/lib/jvm
    do not abort customer log extraction, while blocking writes through them).
    Raises ArchiveSecurityError or ArchiveCorruptError on failure.
    """
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ArchiveCorruptError(f"Cannot stat {path}: {exc}") from exc

    if size == 0:
        raise ArchiveCorruptError(f"Archive is empty (0 bytes): {path}")

    external_links: set[str] = set()
    all_paths: list[str] = []

    if magic == "zip":
        if not zipfile.is_zipfile(path):
            raise ArchiveCorruptError(f"Invalid or incomplete ZIP archive: {path}")
        try:
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    unix_mode = (info.external_attr >> 16) & 0o170000
                    is_symlink = unix_mode == 0o120000
                    link_target = None
                    if is_symlink:
                        raw_target = zf.read(info.filename)
                        link_target = raw_target.decode("utf-8", errors="surrogateescape")
                    clean_rel, is_ext = _validate_member_path(info.filename, link_target)
                    if clean_rel:
                        all_paths.append(clean_rel)
                        if is_ext:
                            external_links.add(clean_rel)
            _enforce_no_write_through_external_links(all_paths, external_links)
            return external_links
        except ArchiveSecurityError:
            raise
        except (zipfile.BadZipFile, OSError, EOFError, zlib_error()) as exc:
            raise ArchiveCorruptError(f"Corrupt ZIP archive {path}: {exc}") from exc

    # Tar or compressed tar (.tar, .tar.gz, .tgz, .tar.bz2, .tar.xz, .tar.zst)
    if magic in ("tar", "gzip", "bzip2", "xz"):
        try:
            with tarfile.open(path, mode="r:*") as tf:
                for member in tf:
                    link_target = member.linkname if (member.issym() or member.islnk()) else None
                    clean_rel, is_ext = _validate_member_path(member.name, link_target)
                    if clean_rel:
                        all_paths.append(clean_rel)
                        if is_ext:
                            external_links.add(clean_rel)
            _enforce_no_write_through_external_links(all_paths, external_links)
            if magic == "gzip":
                _verify_gzip_stream_complete(path)
            return external_links
        except ArchiveSecurityError:
            raise
        except (tarfile.TarError, EOFError, OSError, lzma.LZMAError) as exc:
            raise ArchiveCorruptError(f"Corrupt or incomplete tar archive {path}: {exc}") from exc

    # Fallback via bsdtar (handles .tar.zst and other libarchive formats)
    bsdtar = shutil.which("bsdtar") or shutil.which("tar")
    if not bsdtar:
        raise ArchiveCorruptError(f"Unsupported archive format and bsdtar unavailable: {path}")

    proc = subprocess.run(
        [bsdtar, "-tvf", str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ArchiveCorruptError(
            f"Archive listing failed for {path}: {proc.stderr.strip() or 'non-zero exit'}"
        )
    for line in proc.stdout.splitlines():
        if " -> " in line:
            left, target = line.rsplit(" -> ", 1)
            member_part = left.split()[-1] if left.split() else left
            clean_rel, is_ext = _validate_member_path(member_part, target)
        elif " link to " in line:
            left, target = line.rsplit(" link to ", 1)
            member_part = left.split()[-1] if left.split() else left
            clean_rel, is_ext = _validate_member_path(member_part, target)
        else:
            parts = line.split(None, 8)
            if len(parts) < 9:
                continue
            clean_rel, is_ext = _validate_member_path(parts[8])
        if clean_rel:
            all_paths.append(clean_rel)
            if is_ext:
                external_links.add(clean_rel)
    _enforce_no_write_through_external_links(all_paths, external_links)
    return external_links


def zlib_error() -> type[BaseException]:
    import zlib
    return zlib.error


def _verify_gzip_stream_complete(path: pathlib.Path) -> None:
    """Verify full gzip stream CRC and EOF trailer."""
    try:
        with gzip.open(path, "rb") as gz:
            while gz.read(1024 * 1024):
                pass
    except (OSError, EOFError, zlib_error()) as exc:
        raise ArchiveCorruptError(f"Incomplete or corrupt gzip stream {path}: {exc}") from exc


def verify_single_compressed_complete(path: pathlib.Path, magic: str) -> None:
    """Verify a standalone .gz / .bz2 / .xz file has a complete, valid stream."""
    if magic == "gzip":
        _verify_gzip_stream_complete(path)
        return
    opener_map: dict[str, Callable[..., object]] = {
        "bzip2": bz2.open,
        "xz": lzma.open,
    }
    opener = opener_map.get(magic)
    if opener is None:
        raise ArchiveCorruptError(f"Unrecognized compressed file header for {path}")
    try:
        with opener(path, "rb") as stream:  # type: ignore[attr-defined]
            while stream.read(1024 * 1024):
                pass
    except Exception as exc:
        raise ArchiveCorruptError(f"Incomplete or corrupt {magic} stream {path}: {exc}") from exc


class StateStore:
    """Thread-safe persistent tracker for extracted archives and decompressed logs."""

    def __init__(self, state_file: pathlib.Path) -> None:
        self.state_file = state_file
        self._lock = threading.RLock()
        self._data: dict[str, dict[str, object]] = {"version": 1, "files": {}}
        self._load()

    def _load(self) -> None:
        with self._lock:
            if not self.state_file.exists():
                return
            try:
                raw = json.loads(self.state_file.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and isinstance(raw.get("files"), dict):
                    self._data = raw
            except (OSError, json.JSONDecodeError):
                pass

    def save(self) -> None:
        with self._lock:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_file.with_name(f"{self.state_file.name}.tmp.{os.getpid()}.{threading.get_ident()}")
            tmp.write_text(json.dumps(self._data, indent=2, sort_keys=True), encoding="utf-8")
            os.replace(tmp, self.state_file)

    @staticmethod
    def _key(path: pathlib.Path) -> str:
        return os.path.realpath(path)

    def get_entry(self, path: pathlib.Path) -> dict[str, object] | None:
        with self._lock:
            files = self._data.get("files", {})
            assert isinstance(files, dict)
            entry = files.get(self._key(path))
            return dict(entry) if isinstance(entry, dict) else None

    def is_up_to_date(
        self,
        path: pathlib.Path,
        include_baselined: bool = False,
        include_failed: bool = False,
    ) -> bool:
        try:
            st = path.stat()
        except OSError:
            return False
        entry = self.get_entry(path)
        if not entry:
            return False
        status = entry.get("status")
        valid_statuses = {"extracted"}
        if include_baselined:
            valid_statuses.add("baselined")
        if include_failed:
            valid_statuses.add("failed")
        return (
            status in valid_statuses
            and entry.get("size") == st.st_size
            and entry.get("mtime_ns") == st.st_mtime_ns
        )

    def dest_claimed_by_other(self, dest_dir: pathlib.Path, current_archive: pathlib.Path) -> bool:
        target_real = os.path.realpath(dest_dir)
        current_key = self._key(current_archive)
        with self._lock:
            files = self._data.get("files", {})
            assert isinstance(files, dict)
            for k, info in files.items():
                if k == current_key or not isinstance(info, dict):
                    continue
                claimed_dest = info.get("dest")
                if isinstance(claimed_dest, str) and os.path.realpath(claimed_dest) == target_real:
                    return True
        return False

    def record(
        self,
        path: pathlib.Path,
        status: str,
        dest: pathlib.Path | None = None,
        error: str | None = None,
        persist: bool = True,
    ) -> None:
        try:
            st = path.stat()
        except OSError:
            return
        with self._lock:
            files = self._data.setdefault("files", {})
            assert isinstance(files, dict)
            record_obj: dict[str, object] = {
                "size": st.st_size,
                "mtime_ns": st.st_mtime_ns,
                "status": status,
                "updated_at": time.time(),
            }
            if dest is not None:
                record_obj["dest"] = str(dest)
            if error is not None:
                record_obj["error"] = error
            files[self._key(path)] = record_obj
            if persist:
                self.save()

    def count(self) -> int:
        with self._lock:
            files = self._data.get("files", {})
            return len(files) if isinstance(files, dict) else 0


def ensure_owner_accessible(root: pathlib.Path) -> None:
    """
    Ensure extracted files/directories have owner read/write(+exec on dirs) bits.
    Customer Linux tarballs often contain 0400/0500 permissions that block nested extraction.
    """
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = pathlib.Path(dirpath)
        try:
            st = dp.lstat()
            if not os.path.islink(dp):
                desired = st.st_mode | 0o700
                if (st.st_mode & 0o700) != 0o700:
                    os.chmod(dp, desired)
        except OSError:
            pass
        for fname in filenames:
            fp = dp / fname
            try:
                if not fp.is_symlink():
                    fst = fp.lstat()
                    if (fst.st_mode & 0o600) != 0o600:
                        os.chmod(fp, fst.st_mode | 0o600)
            except OSError:
                pass


def clean_macos_cruft_at_root(stage_dir: pathlib.Path) -> None:
    """Remove macOS metadata noise at staging root so single-root detection stays accurate."""
    for child in list(stage_dir.iterdir()):
        if child.name in ("__MACOSX", ".DS_Store") or child.name.startswith("._"):
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child, ignore_errors=True)
            else:
                try:
                    child.unlink()
                except OSError:
                    pass


class ExtractorEngine:
    """Core idempotent archive & log extraction engine."""

    def __init__(
        self,
        root_dir: pathlib.Path,
        state: StateStore,
        logger: logging.Logger,
        extract_nested: bool = True,
        gunzip_logs: bool = True,
        max_nested_depth: int = 5,
        workers: int | None = None,
    ) -> None:
        self.root_dir = root_dir.resolve()
        self.state = state
        self.logger = logger
        self.extract_nested = extract_nested
        self.gunzip_logs = gunzip_logs
        self.max_nested_depth = max_nested_depth
        self.workers = workers or min(16, max(2, os.cpu_count() or 4))
        self._bsdtar = shutil.which("bsdtar") or shutil.which("tar")
        self._active_lock = threading.RLock()
        self._active_prefixes: set[str] = set()

    def is_path_under_active_extraction(self, path: pathlib.Path) -> bool:
        real = os.path.realpath(path)
        with self._active_lock:
            for prefix in self._active_prefixes:
                if real == prefix or real.startswith(prefix + os.sep):
                    return True
        return False

    def _mark_active(self, path: pathlib.Path) -> str:
        real = os.path.realpath(path)
        with self._active_lock:
            self._active_prefixes.add(real)
        return real

    def _unmark_active(self, token: str) -> None:
        with self._active_lock:
            self._active_prefixes.discard(token)

    def baseline_existing(self) -> int:
        """Record all currently present archives/compressed files so watch only handles new ones."""
        count = 0
        for candidate in self._iter_candidates(self.root_dir, recursive=True):
            if not self.state.is_up_to_date(candidate, include_baselined=True):
                self.state.record(candidate, status="baselined", persist=False)
                count += 1
        if count:
            self.state.save()
        return count

    def process_target(
        self,
        target: pathlib.Path,
        force: bool = False,
        dry_run: bool = False,
    ) -> ExtractionSummary:
        """Process a single archive file or scan a case directory."""
        summary = ExtractionSummary()
        target = target.resolve()

        if not target.exists():
            msg = f"Target does not exist: {target}"
            self.logger.error(msg)
            summary.failed += 1
            summary.errors.append(msg)
            return summary

        if target.is_file():
            self._process_candidate(target, summary=summary, force=force, dry_run=dry_run, depth=0)
            return summary

        # Directory scan: find top-level and nested candidates deterministically (bundles first, then single .gz)
        bundles: list[pathlib.Path] = []
        singles: list[pathlib.Path] = []
        for candidate in self._iter_candidates(target, recursive=True):
            kind, _ = classify_extension(candidate.name)
            if kind == "bundle":
                bundles.append(candidate)
            elif kind == "single" and self.gunzip_logs:
                singles.append(candidate)

        for bundle in sorted(bundles):
            self._process_candidate(bundle, summary=summary, force=force, dry_run=dry_run, depth=0)

        if singles and self.gunzip_logs:
            self._decompress_single_batch(singles, summary=summary, force=force, dry_run=dry_run)

        return summary

    def _iter_candidates(self, directory: pathlib.Path, recursive: bool = True) -> Iterable[pathlib.Path]:
        """Yield candidate archive/compressed files under directory, skipping internal/hidden folders."""
        for dirpath, dirnames, filenames in os.walk(directory, followlinks=False):
            dp = pathlib.Path(dirpath)
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if d not in IGNORED_DIR_NAMES
                and not d.startswith(".extract_tmp_")
                and not d.endswith(".download")
                and not d.startswith(".")
            ]
            for fname in sorted(filenames):
                fp = dp / fname
                if is_ignored_path(fp, self.root_dir):
                    continue
                kind, _ = classify_extension(fname)
                if kind is not None and fp.is_file() and not fp.is_symlink():
                    yield fp
            if not recursive:
                break

    def _choose_destination_dir(
        self,
        archive_path: pathlib.Path,
        stem: str,
        force: bool,
    ) -> tuple[pathlib.Path, bool]:
        """
        Determine dedicated extraction directory <parent>/<stem>/.
        Returns (dest_dir, already_manually_extracted).
        """
        parent = archive_path.parent
        base_dest = parent / stem

        if not base_dest.exists():
            return base_dest, False

        if force:
            return base_dest, False

        # If another archive in the same directory already claimed base_dest (e.g. logs.tar vs logs.zip),
        # disambiguate with suffix so neither overwrites the other.
        if self.state.dest_claimed_by_other(base_dest, archive_path):
            ext_tag = archive_path.name[len(stem) :].lstrip(".").replace(".", "_")
            alt = parent / f"{stem}_{ext_tag}"
            idx = 2
            while alt.exists() and self.state.dest_claimed_by_other(alt, archive_path):
                alt = parent / f"{stem}_{ext_tag}_{idx}"
                idx += 1
            return alt, False

        # If this archive was previously tracked in state, but its size/mtime changed (re-downloaded update),
        # avoid clobbering existing extracted folder by creating a fresh suffixed folder.
        prev_entry = self.state.get_entry(archive_path)
        if prev_entry is not None and prev_entry.get("status") == "extracted":
            idx = 2
            alt = parent / f"{stem}_{idx}"
            while alt.exists():
                idx += 1
                alt = parent / f"{stem}_{idx}"
            return alt, False

        # Otherwise base_dest already exists on disk before state tracking (e.g., manually extracted earlier).
        if base_dest.is_dir() and any(base_dest.iterdir()):
            return base_dest, True

        return base_dest, False

    def _process_candidate(
        self,
        path: pathlib.Path,
        summary: ExtractionSummary,
        force: bool,
        dry_run: bool,
        depth: int,
    ) -> None:
        if is_ignored_path(path, self.root_dir) or not path.exists():
            return

        kind, stem = classify_extension(path.name)
        if kind is None:
            return

        if not force and self.state.is_up_to_date(path):
            summary.skipped += 1
            return

        magic = detect_magic_format(path)

        # Handle single .gz/.bz2/.xz that actually wraps a POSIX tar archive!
        if kind == "single" and magic in ("gzip", "bzip2", "xz") and peek_compressed_stream_is_tar(path, magic):
            kind = "bundle"
            if stem.lower().endswith(".tar"):
                stem = stem[:-4]

        if kind == "single":
            if not self.gunzip_logs:
                summary.skipped += 1
                return
            self._decompress_single_batch([path], summary=summary, force=force, dry_run=dry_run, depth=depth)
            return

        # Bundle extraction (.zip, .tar, .tar.gz, .tgz, .tar.bz2, .tar.xz, .tar.zst, etc.)
        dest_dir, pre_existing_dir = self._choose_destination_dir(path, stem, force=force)

        if pre_existing_dir and not force:
            self.logger.info("Skipping outer bundle (target folder already exists): %s -> %s", path.name, dest_dir.name)
            if not dry_run:
                self.state.record(path, status="extracted", dest=dest_dir)
            summary.skipped += 1
            # Still process any unextracted nested bundles or .gz logs inside dest_dir if enabled
            if depth < self.max_nested_depth and (self.extract_nested or self.gunzip_logs):
                self._process_extracted_tree(dest_dir, summary=summary, force=force, dry_run=dry_run, depth=depth + 1)
            return

        if dry_run:
            self.logger.info("[DRY-RUN] Would extract bundle: %s -> %s/", path, dest_dir)
            summary.bundles_extracted += 1 if depth == 0 else 0
            summary.nested_bundles_extracted += 1 if depth > 0 else 0
            summary.extracted_paths.append(str(dest_dir))
            return

        parent_token = self._mark_active(dest_dir)
        stage_dir = path.parent / f".extract_tmp_{os.getpid()}_{uuid.uuid4().hex[:8]}"
        stage_token = self._mark_active(stage_dir)
        try:
            external_links = validate_archive_safety_and_integrity(path, magic)
            if external_links:
                self.logger.warning(
                    "Skipping %d external symlink/hardlink entry(ies) in %s",
                    len(external_links),
                    path.name,
                )
            stage_dir.mkdir(parents=True, exist_ok=False)
            self._extract_archive_to_stage(path, stage_dir, magic, external_links=external_links)
            ensure_owner_accessible(stage_dir)
            clean_macos_cruft_at_root(stage_dir)

            # Smart single-root unwrap: if archive contains solely <stem>/..., unwrap redundant level.
            entries = [e for e in stage_dir.iterdir()]
            unwrap_source = stage_dir
            if (
                len(entries) == 1
                and entries[0].is_dir()
                and not entries[0].is_symlink()
                and entries[0].name.lower() == stem.lower()
            ):
                unwrap_source = entries[0]

            if dest_dir.exists() and force:
                if dest_dir.is_dir() and not dest_dir.is_symlink():
                    shutil.rmtree(dest_dir)
                else:
                    dest_dir.unlink()

            os.replace(unwrap_source, dest_dir)
            if stage_dir.exists():
                shutil.rmtree(stage_dir, ignore_errors=True)

            self.state.record(path, status="extracted", dest=dest_dir)
            if depth == 0:
                summary.bundles_extracted += 1
            else:
                summary.nested_bundles_extracted += 1
            summary.extracted_paths.append(str(dest_dir))
            self.logger.info("Extracted bundle: %s -> %s/", path, dest_dir)

            if depth < self.max_nested_depth and (self.extract_nested or self.gunzip_logs):
                self._process_extracted_tree(dest_dir, summary=summary, force=force, dry_run=dry_run, depth=depth + 1)

        except (ArchiveSecurityError, ArchiveCorruptError, OSError, subprocess.SubprocessError) as exc:
            msg = f"Failed to extract {path}: {exc}"
            self.logger.error(msg)
            self.state.record(path, status="failed", error=str(exc))
            summary.failed += 1
            summary.errors.append(msg)
        finally:
            if stage_dir.exists():
                shutil.rmtree(stage_dir, ignore_errors=True)
            self._unmark_active(stage_token)
            self._unmark_active(parent_token)

    def _extract_archive_to_stage(
        self,
        archive_path: pathlib.Path,
        stage_dir: pathlib.Path,
        magic: str | None,
        external_links: set[str] | None = None,
    ) -> None:
        """Extract validated archive into stage_dir using C-speed bsdtar with Python stdlib fallback."""
        skip_links = external_links or set()

        if not skip_links and self._bsdtar and magic in ("zip", "tar", "gzip", "bzip2", "xz", "zstd"):
            proc = subprocess.run(
                [
                    self._bsdtar,
                    "-xf",
                    str(archive_path),
                    "-C",
                    str(stage_dir),
                    "--exclude",
                    "__MACOSX",
                    "--exclude",
                    ".DS_Store",
                    "--exclude",
                    "._*",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                return
            self.logger.debug("bsdtar returned %d for %s (%s); trying stdlib fallback", proc.returncode, archive_path, proc.stderr.strip())

        if magic == "zip":
            with zipfile.ZipFile(archive_path, "r") as zf:
                for info in zf.infolist():
                    raw_rel = info.filename.replace("\\", "/").lstrip("/")
                    clean_rel = "/".join(p for p in pathlib.PurePosixPath(raw_rel).parts if p not in ("", "."))
                    if (
                        not clean_rel
                        or clean_rel in skip_links
                        or clean_rel.startswith("__MACOSX/")
                        or pathlib.PurePosixPath(clean_rel).name in (".DS_Store",)
                    ):
                        continue
                    out_path = stage_dir / clean_rel
                    if info.is_dir():
                        out_path.mkdir(parents=True, exist_ok=True)
                        continue
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    unix_mode = (info.external_attr >> 16) & 0o170000
                    if unix_mode == 0o120000:
                        link_target = zf.read(info.filename).decode("utf-8", errors="surrogateescape")
                        os.symlink(link_target, out_path)
                    else:
                        with zf.open(info, "r") as src, out_path.open("wb") as dst:
                            shutil.copyfileobj(src, dst, length=1024 * 1024)
            return

        with tarfile.open(archive_path, mode="r:*") as tf:
            for member in tf:
                raw_rel = member.name.replace("\\", "/").lstrip("/")
                clean_rel = "/".join(p for p in pathlib.PurePosixPath(raw_rel).parts if p not in ("", "."))
                if not clean_rel or clean_rel in skip_links:
                    continue
                p_name = pathlib.PurePosixPath(clean_rel).name
                if clean_rel.startswith("__MACOSX/") or p_name == ".DS_Store" or p_name.startswith("._"):
                    continue
                if member.isdir():
                    (stage_dir / clean_rel).mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    out_file = stage_dir / clean_rel
                    out_file.parent.mkdir(parents=True, exist_ok=True)
                    src_f = tf.extractfile(member)
                    if src_f is not None:
                        with src_f, out_file.open("wb") as dst:
                            shutil.copyfileobj(src_f, dst, length=1024 * 1024)
                elif member.issym():
                    out_link = stage_dir / clean_rel
                    out_link.parent.mkdir(parents=True, exist_ok=True)
                    os.symlink(member.linkname, out_link)
                elif member.islnk():
                    out_link = stage_dir / clean_rel
                    out_link.parent.mkdir(parents=True, exist_ok=True)
                    target_inside = stage_dir / member.linkname.lstrip("/")
                    if target_inside.exists():
                        os.link(target_inside, out_link)

    def _process_extracted_tree(
        self,
        tree_dir: pathlib.Path,
        summary: ExtractionSummary,
        force: bool,
        dry_run: bool,
        depth: int,
    ) -> None:
        """Extract nested bundles and decompress rotated .gz/.bz2/.xz logs inside tree_dir."""
        nested_bundles: list[pathlib.Path] = []
        single_compressed: list[pathlib.Path] = []

        for candidate in self._iter_candidates(tree_dir, recursive=True):
            kind, _ = classify_extension(candidate.name)
            if kind == "bundle" and self.extract_nested:
                nested_bundles.append(candidate)
            elif kind == "single":
                magic = detect_magic_format(candidate)
                if magic in ("gzip", "bzip2", "xz") and peek_compressed_stream_is_tar(candidate, magic):
                    if self.extract_nested:
                        nested_bundles.append(candidate)
                elif self.gunzip_logs:
                    single_compressed.append(candidate)

        for nested in nested_bundles:
            self._process_candidate(nested, summary=summary, force=force, dry_run=dry_run, depth=depth)

        if single_compressed and self.gunzip_logs:
            self._decompress_single_batch(single_compressed, summary=summary, force=force, dry_run=dry_run, depth=depth)

    def _decompress_single_batch(
        self,
        files: list[pathlib.Path],
        summary: ExtractionSummary,
        force: bool,
        dry_run: bool,
        depth: int = 0,
    ) -> None:
        """Decompress standalone .gz / .bz2 / .xz files in parallel while keeping originals."""
        work_items: list[tuple[pathlib.Path, pathlib.Path, str]] = []
        for src in files:
            if not src.exists():
                continue
            if not force and self.state.is_up_to_date(src):
                summary.skipped += 1
                continue
            _, stem = classify_extension(src.name)
            dst = src.parent / stem
            try:
                st = src.stat()
            except OSError:
                continue

            if st.st_size == 0:
                # Empty rotated .gz placeholder: skip cleanly and mark processed.
                if not dry_run:
                    self.state.record(src, status="extracted", dest=dst, persist=False)
                summary.skipped += 1
                continue

            magic = detect_magic_format(src)
            if magic not in ("gzip", "bzip2", "xz"):
                self.logger.warning("Skipping %s: file header does not match gzip/bzip2/xz", src)
                if not dry_run:
                    self.state.record(src, status="failed", error="non-compressed header", persist=False)
                summary.skipped += 1
                continue

            if dst.exists() and not force:
                if not dry_run:
                    self.state.record(src, status="extracted", dest=dst, persist=False)
                summary.skipped += 1
                continue

            if dry_run:
                self.logger.info("[DRY-RUN] Would decompress log: %s -> %s", src, dst)
                summary.logs_decompressed += 1
                summary.extracted_paths.append(str(dst))
                continue

            work_items.append((src, dst, magic))

        if not work_items:
            if not dry_run:
                self.state.save()
            return

        def _decompress_one(item: tuple[pathlib.Path, pathlib.Path, str]) -> tuple[pathlib.Path, pathlib.Path, str | None]:
            src_path, dst_path, fmt = item
            token = self._mark_active(dst_path)
            tmp_out = dst_path.parent / f".{dst_path.name}.{uuid.uuid4().hex[:8]}.decompress_tmp"
            opener_map: dict[str, Callable[..., object]] = {
                "gzip": gzip.open,
                "bzip2": bz2.open,
                "xz": lzma.open,
            }
            try:
                src_stat = src_path.stat()
                with opener_map[fmt](src_path, "rb") as f_in, tmp_out.open("wb") as f_out:  # type: ignore[attr-defined]
                    shutil.copyfileobj(f_in, f_out, length=1024 * 1024)
                os.utime(tmp_out, ns=(src_stat.st_atime_ns, src_stat.st_mtime_ns))
                os.chmod(tmp_out, 0o644)
                os.replace(tmp_out, dst_path)
                return src_path, dst_path, None
            except Exception as exc:
                if tmp_out.exists():
                    try:
                        tmp_out.unlink()
                    except OSError:
                        pass
                return src_path, dst_path, str(exc)
            finally:
                self._unmark_active(token)

        follow_up_bundles: list[pathlib.Path] = []
        max_workers = min(self.workers, len(work_items))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            for src_path, dst_path, err in pool.map(_decompress_one, work_items):
                if err is None:
                    self.state.record(src_path, status="extracted", dest=dst_path, persist=False)
                    summary.logs_decompressed += 1
                    summary.extracted_paths.append(str(dst_path))
                    if self.extract_nested and depth < self.max_nested_depth:
                        dst_kind, _ = classify_extension(dst_path.name)
                        if dst_kind == "bundle":
                            follow_up_bundles.append(dst_path)
                else:
                    msg = f"Failed to decompress {src_path}: {err}"
                    self.logger.error(msg)
                    self.state.record(src_path, status="failed", error=err, persist=False)
                    summary.failed += 1
                    summary.errors.append(msg)

        self.state.save()
        if summary.logs_decompressed:
            self.logger.info("Decompressed %d compressed log file(s)", len(work_items))

        for bundle_path in follow_up_bundles:
            self._process_candidate(bundle_path, summary=summary, force=force, dry_run=dry_run, depth=depth + 1)


class MacOSFSEventsStream:
    """Zero-dependency macOS CoreServices FSEventStream file watcher (0% idle CPU)."""

    kCFStringEncodingUTF8 = 0x08000100
    kFSEventStreamEventIdSinceNow = 0xFFFFFFFFFFFFFFFF
    kFSEventStreamCreateFlagNoDefer = 0x00000002
    kFSEventStreamCreateFlagFileEvents = 0x00000010

    def __init__(self, watch_dir: pathlib.Path, on_paths: Callable[[list[str]], None], latency: float = 0.25) -> None:
        self.watch_dir = watch_dir.resolve()
        self.on_paths = on_paths
        self.latency = latency
        self._cs: ctypes.CDLL | None = None
        self._libc: ctypes.CDLL | None = None
        self._stream: ctypes.c_void_p | None = None
        self._cf_path: ctypes.c_void_p | None = None
        self._cf_array: ctypes.c_void_p | None = None
        self._queue: ctypes.c_void_p | None = None
        self._callback_ref: object = None
        self._started = False

    @classmethod
    def is_supported(cls) -> bool:
        if sys.platform != "darwin":
            return False
        return bool(ctypes.util.find_library("CoreServices") and ctypes.util.find_library("System"))

    def start(self) -> None:
        cs_name = ctypes.util.find_library("CoreServices")
        sys_name = ctypes.util.find_library("System")
        if not cs_name or not sys_name:
            raise RuntimeError("macOS CoreServices library unavailable")

        cs = ctypes.CDLL(cs_name)
        libc = ctypes.CDLL(sys_name)

        CFAllocatorRef = ctypes.c_void_p
        CFStringRef = ctypes.c_void_p
        CFArrayRef = ctypes.c_void_p
        FSEventStreamRef = ctypes.c_void_p
        CFTimeInterval = ctypes.c_double
        FSEventStreamEventId = ctypes.c_uint64
        FSEventStreamCreateFlags = ctypes.c_uint32
        FSEventStreamEventFlags = ctypes.c_uint32

        cs.CFStringCreateWithCString.argtypes = [CFAllocatorRef, ctypes.c_char_p, ctypes.c_uint32]
        cs.CFStringCreateWithCString.restype = CFStringRef
        cs.CFArrayCreate.argtypes = [
            CFAllocatorRef,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_long,
            ctypes.c_void_p,
        ]
        cs.CFArrayCreate.restype = CFArrayRef
        cs.CFRelease.argtypes = [ctypes.c_void_p]
        cs.CFRelease.restype = None

        CALLBACK_TYPE = ctypes.CFUNCTYPE(
            None,
            FSEventStreamRef,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_char_p),
            ctypes.POINTER(FSEventStreamEventFlags),
            ctypes.POINTER(FSEventStreamEventId),
        )

        cs.FSEventStreamCreate.argtypes = [
            CFAllocatorRef,
            CALLBACK_TYPE,
            ctypes.c_void_p,
            CFArrayRef,
            FSEventStreamEventId,
            CFTimeInterval,
            FSEventStreamCreateFlags,
        ]
        cs.FSEventStreamCreate.restype = FSEventStreamRef
        cs.FSEventStreamSetDispatchQueue.argtypes = [FSEventStreamRef, ctypes.c_void_p]
        cs.FSEventStreamSetDispatchQueue.restype = None
        cs.FSEventStreamStart.argtypes = [FSEventStreamRef]
        cs.FSEventStreamStart.restype = ctypes.c_bool
        cs.FSEventStreamStop.argtypes = [FSEventStreamRef]
        cs.FSEventStreamStop.restype = None
        cs.FSEventStreamInvalidate.argtypes = [FSEventStreamRef]
        cs.FSEventStreamInvalidate.restype = None
        cs.FSEventStreamRelease.argtypes = [FSEventStreamRef]
        cs.FSEventStreamRelease.restype = None

        libc.dispatch_queue_create.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
        libc.dispatch_queue_create.restype = ctypes.c_void_p

        @CALLBACK_TYPE
        def _callback(stream, ctx, num_events, event_paths, event_flags, event_ids):
            batch: list[str] = []
            for idx in range(num_events):
                raw = event_paths[idx]
                if raw:
                    batch.append(raw.decode("utf-8", errors="surrogateescape"))
            if batch:
                try:
                    self.on_paths(batch)
                except Exception:
                    pass

        cf_path = cs.CFStringCreateWithCString(
            None,
            os.path.realpath(self.watch_dir).encode("utf-8"),
            self.kCFStringEncodingUTF8,
        )
        arr_values = (ctypes.c_void_p * 1)(cf_path)
        cf_array = cs.CFArrayCreate(None, arr_values, 1, None)
        flags = self.kFSEventStreamCreateFlagFileEvents | self.kFSEventStreamCreateFlagNoDefer
        stream = cs.FSEventStreamCreate(
            None,
            _callback,
            None,
            cf_array,
            self.kFSEventStreamEventIdSinceNow,
            float(self.latency),
            flags,
        )
        if not stream:
            raise RuntimeError("FSEventStreamCreate returned NULL")

        gcd_queue = libc.dispatch_queue_create(b"com.cases.extractor.fsevents", None)
        cs.FSEventStreamSetDispatchQueue(stream, gcd_queue)
        if not cs.FSEventStreamStart(stream):
            cs.FSEventStreamInvalidate(stream)
            cs.FSEventStreamRelease(stream)
            raise RuntimeError("FSEventStreamStart failed")

        self._cs = cs
        self._libc = libc
        self._stream = stream
        self._cf_path = cf_path
        self._cf_array = cf_array
        self._queue = gcd_queue
        self._callback_ref = _callback
        self._started = True

    def stop(self) -> None:
        if not self._started or self._cs is None:
            return
        self._started = False
        if self._stream:
            self._cs.FSEventStreamStop(self._stream)
            self._cs.FSEventStreamInvalidate(self._stream)
            self._cs.FSEventStreamRelease(self._stream)
            self._stream = None
        if self._cf_array:
            self._cs.CFRelease(self._cf_array)
            self._cf_array = None
        if self._cf_path:
            self._cs.CFRelease(self._cf_path)
            self._cf_path = None


class CaseFolderWatcher:
    """
    Monitors case folders for newly downloaded archives, waits until downloads
    stabilize and pass integrity checks, and extracts them automatically.
    """

    def __init__(
        self,
        engine: ExtractorEngine,
        settle_seconds: float = 1.0,
        max_download_wait: float = 300.0,
        corrupt_grace_seconds: float = 6.0,
        poll_interval: float = 1.5,
        force_poll: bool = False,
        include_existing: bool = False,
    ) -> None:
        self.engine = engine
        self.root_dir = engine.root_dir
        self.logger = engine.logger
        self.settle_seconds = settle_seconds
        self.max_download_wait = max_download_wait
        self.corrupt_grace_seconds = corrupt_grace_seconds
        self.poll_interval = poll_interval
        self.force_poll = force_poll
        self.include_existing = include_existing

        self._stop_event = threading.Event()
        self._pending_lock = threading.Lock()
        self._pending_paths: set[str] = set()
        self._work_queue: queue.Queue[pathlib.Path | None] = queue.Queue()
        self._fsevents: MacOSFSEventsStream | None = None
        self.backend_name = "polling"

    def enqueue_candidate(self, path: pathlib.Path) -> None:
        if is_ignored_path(path, self.root_dir):
            return
        if self.engine.is_path_under_active_extraction(path):
            return
        kind, _ = classify_extension(path.name)
        if kind is None:
            return
        if kind == "single" and not self.engine.gunzip_logs:
            return
        if self.engine.state.is_up_to_date(path, include_baselined=True, include_failed=True):
            return

        real = os.path.realpath(path)
        with self._pending_lock:
            if real in self._pending_paths:
                return
            self._pending_paths.add(real)
        self._work_queue.put(pathlib.Path(real))

    def _on_fsevent_paths(self, raw_paths: list[str]) -> None:
        for raw in raw_paths:
            p = pathlib.Path(raw)
            if is_ignored_path(p, self.root_dir):
                continue
            if self.engine.is_path_under_active_extraction(p):
                continue
            if p.is_file() and not p.is_symlink():
                self.enqueue_candidate(p)
            elif p.is_dir() and not p.is_symlink() and p.resolve() != self.root_dir:
                # Directory dropped/moved into Cases: check candidates inside it.
                for cand in self.engine._iter_candidates(p, recursive=True):
                    self.enqueue_candidate(cand)

    def _wait_until_download_ready(self, path: pathlib.Path) -> bool:
        """
        Wait until path stops growing/changing and passes archive header/trailer checks.
        Returns True when ready to extract, False if disappeared or permanently corrupt.
        """
        start_ts = time.monotonic()
        unchanged_invalid_since: float | None = None

        while not self._stop_event.is_set():
            if (time.monotonic() - start_ts) > self.max_download_wait:
                self.logger.error("Timed out waiting for download to finish: %s", path)
                return False

            try:
                st1 = path.stat()
            except OSError:
                return False

            if self._stop_event.wait(self.settle_seconds):
                return False

            try:
                st2 = path.stat()
            except OSError:
                return False

            if st2.st_size == 0 or st1.st_size != st2.st_size or st1.st_mtime_ns != st2.st_mtime_ns:
                unchanged_invalid_since = None
                continue

            # Size & mtime were stable over settle_seconds; verify stream/trailer completeness.
            kind, _ = classify_extension(path.name)
            magic = detect_magic_format(path)
            try:
                if kind == "single" and magic in ("gzip", "bzip2", "xz") and not peek_compressed_stream_is_tar(path, magic):
                    verify_single_compressed_complete(path, magic)
                else:
                    validate_archive_safety_and_integrity(path, magic)
                return True
            except ArchiveSecurityError:
                # Security error is deterministic; pass through so _process_candidate logs & records failure.
                return True
            except ArchiveCorruptError as exc:
                now = time.monotonic()
                if unchanged_invalid_since is None:
                    unchanged_invalid_since = now
                elif (now - unchanged_invalid_since) >= self.corrupt_grace_seconds:
                    self.logger.error("Archive remained incomplete/corrupt after %.1fs: %s (%s)", self.corrupt_grace_seconds, path, exc)
                    self.engine.state.record(path, status="failed", error=str(exc))
                    return False

        return False

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                item = self._work_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                self._work_queue.task_done()
                break
            real = os.path.realpath(item)
            try:
                if self._wait_until_download_ready(item):
                    self.engine.process_target(item, force=False, dry_run=False)
            finally:
                with self._pending_lock:
                    self._pending_paths.discard(real)
                self._work_queue.task_done()

    def _scan_case_dirs_shallow(self) -> None:
        """Fast periodic safety sweep of case folders (depth <= 2) to catch any missed events."""
        try:
            entries = list(os.scandir(self.root_dir))
        except OSError:
            return
        for entry in entries:
            if entry.name.startswith(".") or entry.name in IGNORED_DIR_NAMES:
                continue
            p = pathlib.Path(entry.path)
            if entry.is_file(follow_symlinks=False):
                self.enqueue_candidate(p)
            elif entry.is_dir(follow_symlinks=False):
                try:
                    for sub in os.scandir(p):
                        if sub.name.startswith("."):
                            continue
                        sp = pathlib.Path(sub.path)
                        if sub.is_file(follow_symlinks=False):
                            self.enqueue_candidate(sp)
                except OSError:
                    pass

    def start_background_threads(self) -> threading.Thread:
        if self.include_existing:
            self.logger.info("Processing any unextracted existing archives in %s...", self.root_dir)
            self.engine.process_target(self.root_dir, force=False, dry_run=False)
        else:
            baselined = self.engine.baseline_existing()
            if baselined:
                self.logger.info("Baselined %d pre-existing archive(s) (watching for new downloads)", baselined)

        worker = threading.Thread(target=self._worker_loop, name="case-extract-worker", daemon=True)
        worker.start()

        if not self.force_poll and MacOSFSEventsStream.is_supported():
            try:
                fsevents = MacOSFSEventsStream(self.root_dir, self._on_fsevent_paths)
                fsevents.start()
                self._fsevents = fsevents
                self.backend_name = "macOS-FSEvents"
            except Exception as exc:
                self.logger.warning("FSEvents unavailable (%s); falling back to directory polling", exc)
                self._fsevents = None
                self.backend_name = "polling"

        self.logger.info(
            "Watching %s for new archives (backend=%s, settle=%.2fs)",
            self.root_dir,
            self.backend_name,
            self.settle_seconds,
        )
        return worker

    def serve_forever(self) -> None:
        worker = self.start_background_threads()
        try:
            while not self._stop_event.is_set():
                if self._fsevents is None:
                    for cand in self.engine._iter_candidates(self.root_dir, recursive=True):
                        self.enqueue_candidate(cand)
                    self._stop_event.wait(self.poll_interval)
                else:
                    # Lightweight safety sweep every few seconds without deep walking extracted trees
                    self._scan_case_dirs_shallow()
                    self._stop_event.wait(max(2.0, self.poll_interval))
        finally:
            self.stop()
            worker.join(timeout=5.0)

    def stop(self) -> None:
        self._stop_event.set()
        if self._fsevents is not None:
            self._fsevents.stop()
            self._fsevents = None
        self._work_queue.put(None)


def setup_logger(log_file: pathlib.Path | None, verbose: bool = False, console: bool = True) -> logging.Logger:
    logger = logging.getLogger(f"case_extract.{id(log_file)}.{os.getpid()}")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.handlers.clear()
    logger.propagate = False

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    if console:
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(fmt)
        logger.addHandler(sh)
    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(
            log_file, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    return logger


def _read_pid_file(pid_file: pathlib.Path) -> int | None:
    if not pid_file.exists():
        return None
    try:
        return int(pid_file.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def _is_watcher_pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError as exc:
        return exc.errno == errno.EPERM

    proc = subprocess.run(
        ["ps", "-p", str(pid), "-o", "command="],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=False,
    )
    cmd = proc.stdout.strip()
    return bool(cmd) and ("case_extract" in cmd or "python" in cmd.lower())


def cmd_extract(args: argparse.Namespace, root_dir: pathlib.Path) -> int:
    state_dir = root_dir / STATE_DIR_NAME
    logger = setup_logger(state_dir / LOG_FILE_NAME if not args.dry_run else None, verbose=args.verbose, console=True)
    state = StateStore(state_dir / STATE_FILE_NAME)
    engine = ExtractorEngine(
        root_dir=root_dir,
        state=state,
        logger=logger,
        extract_nested=not args.no_nested,
        gunzip_logs=not args.no_gunzip,
        workers=args.workers,
    )

    targets: list[pathlib.Path] = []
    if args.all or not args.targets:
        if not args.all and not args.targets:
            print("Specify one or more case folders/archives, or pass --all to scan all cases.", file=sys.stderr)
            return 2
        targets = [root_dir]
    else:
        for raw_target in args.targets:
            cand = pathlib.Path(raw_target)
            if not cand.is_absolute():
                cwd_cand = (pathlib.Path.cwd() / cand).resolve()
                root_cand = (root_dir / cand).resolve()
                cand = cwd_cand if cwd_cand.exists() else root_cand
            targets.append(cand)

    total = ExtractionSummary()
    for t in targets:
        res = engine.process_target(t, force=args.force, dry_run=args.dry_run)
        total.merge(res)

    print(
        f"Summary: bundles={total.bundles_extracted}, "
        f"nested_bundles={total.nested_bundles_extracted}, "
        f"logs_decompressed={total.logs_decompressed}, "
        f"skipped={total.skipped}, failed={total.failed}"
    )
    return 1 if total.failed else 0


def cmd_watch(args: argparse.Namespace, root_dir: pathlib.Path) -> int:
    state_dir = root_dir / STATE_DIR_NAME
    state_dir.mkdir(parents=True, exist_ok=True)
    pid_file = state_dir / PID_FILE_NAME

    if args.daemon_child:
        pid_file.write_text(f"{os.getpid()}\n", encoding="utf-8")

    logger = setup_logger(
        state_dir / LOG_FILE_NAME,
        verbose=args.verbose,
        console=not args.daemon_child,
    )
    state = StateStore(state_dir / STATE_FILE_NAME)
    engine = ExtractorEngine(
        root_dir=root_dir,
        state=state,
        logger=logger,
        extract_nested=not args.no_nested,
        gunzip_logs=not args.no_gunzip,
        workers=args.workers,
    )
    watcher = CaseFolderWatcher(
        engine=engine,
        settle_seconds=args.settle_seconds,
        poll_interval=args.poll_interval,
        force_poll=args.poll,
        include_existing=args.include_existing,
    )

    def _handle_sig(signum: int, _frame: object) -> None:
        logger.info("Received signal %d; stopping watcher...", signum)
        watcher.stop()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    try:
        watcher.serve_forever()
    finally:
        if args.daemon_child and _read_pid_file(pid_file) == os.getpid():
            try:
                pid_file.unlink()
            except OSError:
                pass
    return 0


def cmd_start(args: argparse.Namespace, root_dir: pathlib.Path) -> int:
    state_dir = root_dir / STATE_DIR_NAME
    state_dir.mkdir(parents=True, exist_ok=True)
    pid_file = state_dir / PID_FILE_NAME
    log_file = state_dir / LOG_FILE_NAME

    existing_pid = _read_pid_file(pid_file)
    if existing_pid and _is_watcher_pid_alive(existing_pid):
        print(f"Watcher is already running (PID {existing_pid}) watching {root_dir}")
        return 0

    cmd = [
        sys.executable,
        str(pathlib.Path(__file__).resolve()),
        "--root",
        str(root_dir),
        "watch",
        "--daemon-child",
        "--settle-seconds",
        str(args.settle_seconds),
    ]
    if args.include_existing:
        cmd.append("--include-existing")
    if args.poll:
        cmd.append("--poll")
    if args.no_nested:
        cmd.append("--no-nested")
    if args.no_gunzip:
        cmd.append("--no-gunzip")
    if args.verbose:
        cmd.append("--verbose")

    with open(os.devnull, "rb") as devnull_in, open(log_file, "ab") as log_out:
        proc = subprocess.Popen(
            cmd,
            stdin=devnull_in,
            stdout=log_out,
            stderr=log_out,
            start_new_session=True,
            close_fds=True,
        )

    # Verify daemon child initializes cleanly
    for _ in range(25):
        time.sleep(0.1)
        if proc.poll() is not None:
            print(f"Watcher exited prematurely with code {proc.returncode}. Check {log_file}", file=sys.stderr)
            return 1
        recorded = _read_pid_file(pid_file)
        if recorded == proc.pid:
            break

    print(f"Started background case watcher (PID {proc.pid})")
    print(f"  Watching: {root_dir}")
    print(f"  Log file: {log_file}")
    return 0


def cmd_stop(_args: argparse.Namespace, root_dir: pathlib.Path) -> int:
    pid_file = root_dir / STATE_DIR_NAME / PID_FILE_NAME
    pid = _read_pid_file(pid_file)
    if not pid or not _is_watcher_pid_alive(pid):
        if pid_file.exists():
            try:
                pid_file.unlink()
            except OSError:
                pass
        print("Watcher is not running.")
        return 0

    os.kill(pid, signal.SIGTERM)
    for _ in range(50):
        if not _is_watcher_pid_alive(pid):
            break
        time.sleep(0.1)
    else:
        os.kill(pid, signal.SIGKILL)

    if pid_file.exists():
        try:
            pid_file.unlink()
        except OSError:
            pass
    print(f"Stopped background case watcher (PID {pid}).")
    return 0


def cmd_status(_args: argparse.Namespace, root_dir: pathlib.Path) -> int:
    state_dir = root_dir / STATE_DIR_NAME
    pid_file = state_dir / PID_FILE_NAME
    log_file = state_dir / LOG_FILE_NAME
    state = StateStore(state_dir / STATE_FILE_NAME)

    pid = _read_pid_file(pid_file)
    running = bool(pid and _is_watcher_pid_alive(pid))
    backend = "macOS-FSEvents" if MacOSFSEventsStream.is_supported() else "polling"

    print(f"Status:          {'RUNNING' if running else 'STOPPED'}" + (f" (PID {pid})" if running else ""))
    print(f"Watched root:    {root_dir}")
    print(f"Default backend: {backend}")
    print(f"Tracked files:   {state.count()}")
    print(f"Log file:        {log_file}")
    return 0 if running else 1


def cmd_logs(args: argparse.Namespace, root_dir: pathlib.Path) -> int:
    log_file = root_dir / STATE_DIR_NAME / LOG_FILE_NAME
    if not log_file.exists():
        print(f"No log file yet at {log_file}")
        return 0
    lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
    for line in lines[-args.lines :]:
        print(line)
    return 0


def build_parser() -> argparse.ArgumentParser:
    default_root = pathlib.Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        prog="case_extract.py",
        description="Auto-extract .zip, .tar*, .tgz, and .gz support bundles in case folders.",
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=default_root,
        help=f"Cases root directory (default: {default_root})",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # extract / run
    p_ext = sub.add_parser("extract", aliases=["run"], help="On-demand CLI extraction for case folders or archives")
    p_ext.add_argument("targets", nargs="*", help="Case folder(s) or archive file(s) to extract")
    p_ext.add_argument("--all", action="store_true", help="Extract across all case folders under --root")
    p_ext.add_argument("--force", action="store_true", help="Re-extract even if already tracked or folder exists")
    p_ext.add_argument("--dry-run", action="store_true", help="Preview extractions without writing files")
    p_ext.add_argument("--no-nested", action="store_true", help="Skip recursive extraction of nested .tar*/.zip bundles")
    p_ext.add_argument("--no-gunzip", action="store_true", help="Skip gunzipping rotated .gz/.log.gz files")
    p_ext.add_argument("--workers", type=int, default=None, help="Parallel worker count for .gz decompression")
    p_ext.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")

    # watch (foreground)
    p_watch = sub.add_parser("watch", help="Watch case folders in foreground and auto-extract new downloads")
    p_watch.add_argument("--include-existing", action="store_true", help="Extract pre-existing archives on startup")
    p_watch.add_argument("--settle-seconds", type=float, default=1.0, help="Seconds file size must stay stable before extracting")
    p_watch.add_argument("--poll-interval", type=float, default=1.5, help="Polling/sweep interval in seconds")
    p_watch.add_argument("--poll", action="store_true", help="Force polling instead of macOS FSEvents")
    p_watch.add_argument("--no-nested", action="store_true", help="Skip recursive extraction of nested bundles")
    p_watch.add_argument("--no-gunzip", action="store_true", help="Skip gunzipping rotated .gz/.log.gz files")
    p_watch.add_argument("--workers", type=int, default=None, help="Parallel worker count for .gz decompression")
    p_watch.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    p_watch.add_argument("--daemon-child", action="store_true", help=argparse.SUPPRESS)

    # start (background daemon)
    p_start = sub.add_parser("start", help="Start background watcher daemon")
    p_start.add_argument("--include-existing", action="store_true", help="Extract pre-existing archives on startup")
    p_start.add_argument("--settle-seconds", type=float, default=1.0, help="Seconds file size must stay stable before extracting")
    p_start.add_argument("--poll", action="store_true", help="Force polling instead of macOS FSEvents")
    p_start.add_argument("--no-nested", action="store_true", help="Skip recursive extraction of nested bundles")
    p_start.add_argument("--no-gunzip", action="store_true", help="Skip gunzipping rotated .gz/.log.gz files")
    p_start.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")

    # stop
    sub.add_parser("stop", help="Stop background watcher daemon")

    # status
    sub.add_parser("status", help="Show background watcher status")

    # logs
    p_logs = sub.add_parser("logs", help="Show recent watcher log lines")
    p_logs.add_argument("-n", "--lines", type=int, default=50, help="Number of lines to display (default: 50)")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    root_dir = args.root.expanduser().resolve()

    if not root_dir.exists():
        print(f"Error: root directory does not exist: {root_dir}", file=sys.stderr)
        return 2

    dispatch = {
        "extract": cmd_extract,
        "run": cmd_extract,
        "watch": cmd_watch,
        "start": cmd_start,
        "stop": cmd_stop,
        "status": cmd_status,
        "logs": cmd_logs,
    }
    return dispatch[args.command](args, root_dir)


if __name__ == "__main__":
    sys.exit(main())
