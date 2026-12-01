'''
storage.py - Handles all data storage operations
This is the data core of VaultKey
'''
import contextlib
import hashlib
import os
import tempfile
import threading
import time
from typing import Iterator, Optional, Tuple

from .errors import VaultBusyError

if os.name == "nt":
    import msvcrt
else:
    import fcntl

# File format written by this version: "VAULTKEY_V3:" followed by a crypto envelope.
# V1 (no header) and V2 are VaultKey 1.0.x files, which are only read, for migration.
CURRENT_VERSION = 3

# How long a write waits for another VaultKey process to finish its own
LOCK_TIMEOUT = 30.0


class Storage:
    """Manages persistent storage of encrypted password data"""
    
    def __init__(self, filename: str = "passwords.encrypted"):
        """
        Initialize storage with a filename.
        
        Args:
            filename: Name of the file to store encrypted passwords
        """
        self.filename = filename
        self.lock_filename = filename + ".lock"
        self._thread_lock = threading.RLock()
        self._lock_depth = 0

    @contextlib.contextmanager
    def locked(self, timeout: float = LOCK_TIMEOUT) -> Iterator[bool]:
        """
        Hold the vault's write lock, so read-modify-write cycles of separate
        processes (the app, `vk` commands) don't overwrite each other.

        The lock is an OS lock on "<vault>.lock", released automatically if the
        process dies. It is reentrant within a thread and excludes other threads.

        Yields:
            True if this call took the lock, False if it was already held

        Raises:
            VaultBusyError: Another process held the lock for longer than timeout
        """
        with self._thread_lock:
            if self._lock_depth:
                self._lock_depth += 1
                try:
                    yield False
                finally:
                    self._lock_depth -= 1
                return

            directory = os.path.dirname(os.path.abspath(self.filename))
            os.makedirs(directory, mode=0o700, exist_ok=True)
            fd = os.open(self.lock_filename, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                deadline = time.monotonic() + timeout
                while not _try_lock(fd):
                    if time.monotonic() >= deadline:
                        raise VaultBusyError(
                            "Another VaultKey is still saving this vault. Try again in a moment.")
                    time.sleep(0.05)
                self._lock_depth = 1
                try:
                    yield True
                finally:
                    self._lock_depth = 0
                    _unlock(fd)
            finally:
                os.close(fd)

    def save(self, encrypted_data: bytes, version: int = CURRENT_VERSION) -> bytes:
        """
        Atomically save encrypted data with a version header.

        The data is written to a temporary file in the same directory (created
        owner-only, 0600), flushed to disk, then renamed over the old file. A
        crash at any point leaves either the old or the new file intact, never
        a half-written one.

        Args:
            encrypted_data: The encrypted bytes to save
            version: Version number for future compatibility

        Returns:
            The fingerprint of the file written (see read())
        """
        data_to_save = f"VAULTKEY_V{version}:".encode() + encrypted_data

        directory = os.path.dirname(os.path.abspath(self.filename))
        os.makedirs(directory, mode=0o700, exist_ok=True)

        fd, temp_path = tempfile.mkstemp(prefix=".vaultkey-", suffix=".tmp", dir=directory)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data_to_save)
                f.flush()
                os.fsync(f.fileno())
            _replace(temp_path, self.filename)
        except BaseException:
            if os.path.exists(temp_path):
                os.remove(temp_path)
            raise

        # Persist the rename itself (POSIX only; Windows can't open directories)
        if os.name == 'posix':
            dir_fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        return _fingerprint(data_to_save)

    def read(self) -> Tuple[int, bytes, Optional[bytes]]:
        """
        Like load(), plus a fingerprint (SHA-256) of the file's exact contents,
        to tell later whether the file has changed. The fingerprint is None if
        there is no file.
        """
        if not os.path.exists(self.filename):
            return (CURRENT_VERSION, b'', None)
        with open(self.filename, 'rb') as f:
            data = f.read()
        version, encrypted_data = _split_header(data)
        return (version, encrypted_data, _fingerprint(data))

    def load(self) -> Tuple[int, bytes]:
        """
        Load encrypted data from file and return version info.
        
        Returns:
            Tuple of (version, encrypted_data) where version is int and data is bytes
            Returns (1, data) for legacy files without version headers
        """
        return self.read()[:2]
    
    def exists(self) -> bool:
        """
        Check if the password file exists.
        
        Returns:
            True if password file exists, False otherwise
        """
        return os.path.exists(self.filename)
    
    def delete(self) -> bool:
        """
        Delete the password file (use with caution!).
        
        Returns:
            True if file was deleted, False if it didn't exist
        """
        if os.path.exists(self.filename):
            os.remove(self.filename)
            return True
        return False
    
    def get_file_info(self) -> Optional[dict]:
        """
        Get information about the storage file.
        
        Returns:
            Dictionary with file info, or None if file doesn't exist
        """
        if not self.exists():
            return None
        
        stat = os.stat(self.filename)
        return {
            'size': stat.st_size,
            'modified': stat.st_mtime,
            'permissions': oct(stat.st_mode)[-3:] if os.name == 'posix' else 'N/A'
        }



def _split_header(data: bytes) -> Tuple[int, bytes]:
    """Split a file into (version, encrypted data); files without a header are version 1"""
    if data.startswith(b'VAULTKEY_V'):
        # Header like "VAULTKEY_V3:"
        header_end = data.find(b':')
        if header_end > 0:
            try:
                return (int(data[10:header_end].decode()), data[header_end + 1:])
            except (ValueError, UnicodeDecodeError):
                pass
    # Legacy format without version header
    return (1, data)


def _replace(source: str, target: str) -> None:
    """os.replace, retried briefly on Windows, where it fails while another
    process (another VaultKey reading the vault, a virus scanner) has the target open"""
    for attempt in range(40):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if os.name != "nt" or attempt == 39:
                raise
            time.sleep(0.05)


def _fingerprint(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _try_lock(fd: int) -> bool:
    """Take an exclusive lock on fd without waiting; False if another process holds it"""
    try:
        if os.name == "nt":
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def _unlock(fd: int) -> None:
    if os.name == "nt":
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)
