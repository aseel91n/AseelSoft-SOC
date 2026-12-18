"""Verify the demo runtime before importing Python's sqlite3 bindings."""
import hashlib
import sys
import sysconfig
from pathlib import Path
from zipfile import ZipFile

MINIMUM = (3, 55, 0)
# Official Windows x64 archive. The archive uses SHA3-256, the DLL uses SHA-256.
ARCHIVE_SHA3 = '5f7a30b2c16df8173222e9f2d32713ee894c0b8bc71e378d5880043ed3820a14'
DLL_SHA256 = '1f6993a4eb45403b6bf7145a1f08193634aea21b69b84ee8ce5ce2861e7ac94d'
DLL = Path(sys.prefix) / 'sqlite-3.55.0' / 'sqlite3.dll'


def check_version(version):
    if version < MINIMUM:
        actual = '.'.join(map(str, version))
        raise RuntimeError(f'SQLite {actual} loaded. This demo requires SQLite 3.55.0 or newer. '
                           'See README.md, Quick start. Restart Python after updating.')


def verify_dll(data):
    if hashlib.sha256(data).hexdigest() != DLL_SHA256:
        raise RuntimeError('SQLite DLL integrity check failed. Refusing to load it.')


def windows_venv():
    return sys.prefix != sys.base_prefix and sysconfig.get_platform() == 'win-amd64'


def install(archive):
    """Install only the verified DLL into this virtual environment, without overwriting."""
    if not windows_venv():
        raise RuntimeError('This installer requires a Windows x64 virtual environment.')
    import io
    raw = archive.read_bytes()
    if hashlib.sha3_256(raw).hexdigest() != ARCHIVE_SHA3:
        raise RuntimeError('Unexpected SQLite archive. Check the download and version.')
    with ZipFile(io.BytesIO(raw)) as package:
        data = package.read('sqlite3.dll')
    verify_dll(data)
    DLL.parent.mkdir(exist_ok=True)
    if not DLL.exists():
        with DLL.open('xb') as out:
            out.write(data)
    verify_dll(DLL.read_bytes())


def load():
    if sys.version_info < (3, 12):
        raise RuntimeError('The demo requires Python 3.12 or later for SQLite defensive mode.')
    if windows_venv() and DLL.is_file():
        import ctypes
        verify_dll(DLL.read_bytes())
        # Preload the exact verified library in this process only.
        ctypes.WinDLL(str(DLL))
    import sqlite3
    check_version(sqlite3.sqlite_version_info)
    return sqlite3


if __name__ == '__main__':
    if len(sys.argv) == 2:
        install(Path(sys.argv[1]))
    elif len(sys.argv) != 1:
        raise SystemExit('Usage: python backend/sqlite_runtime.py [official-archive.zip]')
    print('Demo SQLite', load().sqlite_version)
