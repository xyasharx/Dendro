"""Compressed repository metadata codecs, DEP-11 YAML, XML, and cache helpers.

Supports gzip, bzip2, xz, zstd (via stdlib ``compression.zstd``, PEP 784
``backports.zstd``, ``zstandard``, or bounded ``zstd`` CLI fallback), and
verified ``.zck`` (zchunk v1) containers alongside bounded DEP-11 YAML
parsing and fingerprint-validated XDG JSON index caches.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import importlib
import io
import json
import logging
import lzma
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final

_pyyaml: Any = None
with suppress(ImportError):
    import yaml as _yaml_mod

    _pyyaml = _yaml_mod

_stdlib_zstd: Any = None
with suppress(ImportError):
    # Python 3.14+ supplies a streaming Zstandard reader in the standard library.
    _stdlib_zstd = importlib.import_module("compression.zstd")

_backports_zstd: Any = None
with suppress(ImportError):
    # Optional PEP 784 backport for Python 3.12/3.13 environments.
    _backports_zstd = importlib.import_module("backports.zstd")

_third_party_zstd: Any = None
with suppress(ImportError):
    # Keep Python 3.12/3.13 installations capable when the optional package is
    # available, without making a native extension mandatory for every install.
    import zstandard as _zstd_mod

    _third_party_zstd = _zstd_mod

LOGGER = logging.getLogger(__name__)

_YAML_ERROR_TYPES: tuple[type[BaseException], ...] = tuple(
    error
    for error in (getattr(_pyyaml, "YAMLError", None),)
    if isinstance(error, type) and issubclass(error, BaseException)
)

_ZSTD_ERROR_TYPES: tuple[type[BaseException], ...] = tuple(
    error
    for codec in (_stdlib_zstd, _backports_zstd, _third_party_zstd)
    if isinstance((error := getattr(codec, "ZstdError", None)), type)
    and issubclass(error, BaseException)
)

_DEP11_YAML_PARSE_ERRORS: tuple[type[BaseException], ...] = (
    OSError,
    EOFError,
    RecursionError,
    UnicodeError,
    ValueError,
    *_ZSTD_ERROR_TYPES,
    *_YAML_ERROR_TYPES,
)

_COMPRESSION_SUFFIXES: Final[tuple[str, ...]] = (
    ".zck",
    ".zst",
    ".zstd",
    ".xz",
    ".bz2",
    ".gz",
)
_MAX_DEP11_YAML_BYTES: Final[int] = 64 * 1024 * 1024
_MAX_DECOMPRESSED_METADATA_BYTES: Final[int] = 256 * 1024 * 1024
_MAX_ZCK_FILE_SIZE: Final[int] = 128 * 1024 * 1024
_MAX_ZCK_CHUNKS: Final[int] = 200_000
_MAX_JSON_CACHE_BYTES: Final[int] = 32 * 1024 * 1024
_ZSTD_FORMATTED_DICT_MAGIC: Final[bytes] = b"\x37\xa4\x30\xec"
_ZCK_MAGIC: Final[bytes] = b"\x00ZCK1"
_ZCK_DETACHED_MAGIC: Final[bytes] = b"\x00ZHR1"
_ZCK_COMP_NONE: Final[int] = 0
_ZCK_COMP_ZSTD: Final[int] = 2
_ZCK_HASH_SPECS: Final[Mapping[int, tuple[str, int]]] = MappingProxyType(
    {
        0: ("sha1", 20),
        1: ("sha256", 32),
        2: ("sha512", 64),
        3: ("sha512", 16),
    }
)
_BLOCK_SCALAR_RE: Final[re.Pattern[str]] = re.compile(r"^([|>])([+-]?)([1-9]?)$")
_DOUBLE_QUOTE_ESCAPE_RE: Final[re.Pattern[str]] = re.compile(r'\\([\\"ntr0])')
_DOUBLE_QUOTE_ESCAPES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "\\": "\\",
        '"': '"',
        "n": "\n",
        "t": "\t",
        "r": "\r",
        "0": "\x00",
    }
)


def _facade_attr(name: str, default: Any) -> Any:
    """Resolve optional overrides set on the compatibility facade."""
    facade = sys.modules.get("dendro.core.package_metadata")
    if facade is not None:
        return getattr(facade, name, default)
    return default


class UnsupportedMetadataCompression(OSError):
    """Raised when an optional local repository-metadata codec is absent."""


@dataclass(frozen=True, slots=True)
class _ZckIndexEntry:
    digest: bytes
    digest_uncompressed: bytes
    comp_length: int
    uncomp_length: int


def _zstd_cli_binary() -> str:
    return shutil.which("zstd") or ""


def _active_zstd_codecs() -> tuple[Any, Any, Any]:
    return (
        _facade_attr("_stdlib_zstd", _stdlib_zstd),
        _facade_attr("_backports_zstd", _backports_zstd),
        _facade_attr("_third_party_zstd", _third_party_zstd),
    )


def _python_zstd_available() -> bool:
    return any(_active_zstd_codecs())


def _zstd_available() -> bool:
    return _python_zstd_available() or bool(_zstd_cli_binary())


class _BoundedReadStream:
    """Binary stream wrapper enforcing a hard upper bound on bytes read."""

    __slots__ = ("_bytes_read", "_max_bytes", "_stream")

    def __init__(self, stream: Any, max_bytes: int) -> None:
        self._stream = stream
        self._max_bytes = max_bytes
        self._bytes_read = 0

    def read(self, size: int | None = -1) -> bytes:
        remaining = self._max_bytes - self._bytes_read
        if size is None or size < 0 or size > remaining + 1:
            read_size = remaining + 1
        else:
            read_size = size
        chunk = bytes(self._stream.read(read_size))
        self._bytes_read += len(chunk)
        if self._bytes_read > self._max_bytes:
            raise ValueError(
                "Decompressed metadata stream exceeds maximum allowed size"
            )
        return chunk

    def close(self) -> None:
        close_fn = getattr(self._stream, "close", None)
        if callable(close_fn):
            close_fn()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def _decompress_zstd_cli_file(file_path: str) -> bytes:
    zstd_bin = _zstd_cli_binary()
    if not zstd_bin:
        raise UnsupportedMetadataCompression(
            "Zstandard-compressed repository metadata needs Python 3.14+, "
            "backports.zstd, zstandard, or the zstd CLI."
        )
    # Capture stderr in an unlinked temp file rather than a pipe so verbose
    # stderr output cannot deadlock while stdout is being drained.
    with (
        tempfile.TemporaryFile() as stderr_file,
        subprocess.Popen(
            [zstd_bin, "-d", "-q", "-c", "--", file_path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=stderr_file,
        ) as proc,
    ):
        chunks: list[bytes] = []
        total = 0
        try:
            stdout = proc.stdout
            if stdout is None:
                raise RuntimeError("zstd subprocess stdout pipe was not created")
            while True:
                block = stdout.read(65536)
                if not block:
                    break
                total += len(block)
                if total > _MAX_DECOMPRESSED_METADATA_BYTES:
                    proc.kill()
                    raise ValueError(
                        f"Decompressed zstd metadata {file_path} exceeds size limit"
                    )
                chunks.append(block)
            returncode = proc.wait(timeout=30)
        except BaseException:
            proc.kill()
            with suppress(subprocess.TimeoutExpired, OSError):
                proc.wait(timeout=5)
            raise
        if returncode != 0:
            stderr_file.seek(0)
            stderr_data = stderr_file.read(4096)
            detail = stderr_data.decode("utf-8", errors="replace").strip()
            raise OSError(
                f"zstd failed to decompress {file_path} (exit {returncode}): {detail}"
            )
    return b"".join(chunks)


def _decompress_pep784_zstd(
    pep784_mod: Any,
    data: bytes,
    *,
    zstd_dict: bytes | None,
    max_output_size: int,
) -> bytes:
    """Incrementally decompress Zstandard bytes without unbounded allocation."""
    zd = None
    if zstd_dict is not None:
        is_raw = not zstd_dict.startswith(_ZSTD_FORMATTED_DICT_MAGIC)
        zd = pep784_mod.ZstdDict(zstd_dict, is_raw=is_raw)
    decomp_cls = getattr(pep784_mod, "ZstdDecompressor", None)
    if decomp_cls is None:
        out = (
            bytes(pep784_mod.decompress(data, zstd_dict=zd))
            if zd is not None
            else bytes(pep784_mod.decompress(data))
        )
        if len(out) > max_output_size:
            raise ValueError("Decompressed zstd chunk exceeds expected limit")
        return out

    chunks: list[bytes] = []
    total = 0
    remaining_input = data
    while True:
        decompressor = decomp_cls(zstd_dict=zd) if zd is not None else decomp_cls()
        pending = remaining_input
        while True:
            allow = max_output_size - total + 1
            piece = bytes(decompressor.decompress(pending, max_length=allow))
            pending = b""
            if piece:
                total += len(piece)
                if total > max_output_size:
                    raise ValueError("Decompressed zstd chunk exceeds expected limit")
                chunks.append(piece)
            if decompressor.eof or decompressor.needs_input:
                break
        if not decompressor.eof:
            raise EOFError("Truncated zstd chunk")
        unused = bytes(getattr(decompressor, "unused_data", b""))
        if not unused:
            break
        remaining_input = unused
    return b"".join(chunks)


def _decompress_zstd_bytes(
    data: bytes,
    *,
    zstd_dict: bytes | None = None,
    max_output_size: int = _MAX_DECOMPRESSED_METADATA_BYTES,
) -> bytes:
    stdlib_zstd, backports_zstd, third_party_zstd = _active_zstd_codecs()
    pep784_mod = stdlib_zstd if stdlib_zstd is not None else backports_zstd
    if pep784_mod is not None:
        return _decompress_pep784_zstd(
            pep784_mod,
            data,
            zstd_dict=zstd_dict,
            max_output_size=max_output_size,
        )

    if third_party_zstd is not None:
        if zstd_dict is not None:
            if zstd_dict.startswith(_ZSTD_FORMATTED_DICT_MAGIC):
                dict_type = getattr(third_party_zstd, "DICT_TYPE_FULLDICT", 0)
            else:
                dict_type = getattr(third_party_zstd, "DICT_TYPE_RAWCONTENT", 0)
            try:
                dict_obj = third_party_zstd.ZstdCompressionDict(
                    zstd_dict, dict_type=dict_type
                )
            except TypeError:
                dict_obj = third_party_zstd.ZstdCompressionDict(zstd_dict)
            decomp = third_party_zstd.ZstdDecompressor(dict_data=dict_obj)
        else:
            decomp = third_party_zstd.ZstdDecompressor()

        chunks: list[bytes] = []
        total = 0
        with decomp.stream_reader(io.BytesIO(data)) as reader:
            while True:
                block = reader.read(65536)
                if not block:
                    break
                total += len(block)
                if total > max_output_size:
                    raise ValueError("Decompressed zstd chunk exceeds expected limit")
                chunks.append(block)
        return b"".join(chunks)

    raise UnsupportedMetadataCompression(
        "Zstandard chunk decompression needs Python 3.14+, backports.zstd, "
        "or the optional zstandard package."
    )


def _read_zck_compint(buf: memoryview, offset: int) -> tuple[int, int]:
    """Decode zchunk's 7-bit LEB128 integer where MSB >= 0x80 marks the last byte."""
    val = 0
    pos = offset
    for shift in range(0, 64, 7):
        if pos >= len(buf):
            raise EOFError("Unexpected EOF while reading zchunk compressed integer")
        byte = buf[pos]
        pos += 1
        if byte >= 0x80:
            val += (byte & 0x7F) << shift
            return val, pos
        val += byte << shift
    raise ValueError("Overflow while reading zchunk compressed integer")


def _zck_digest(hash_type: int, data: bytes | memoryview) -> bytes:
    spec = _ZCK_HASH_SPECS.get(hash_type)
    if spec is None:
        raise UnsupportedMetadataCompression(
            f"Unsupported zchunk checksum algorithm {hash_type}"
        )
    algorithm, digest_len = spec
    return hashlib.new(algorithm, data).digest()[:digest_len]


def _decompress_zck_bytes(payload: bytes) -> bytes:
    """Validate and decompress a complete ``.zck`` (zchunk v1) byte payload."""
    if len(payload) > _MAX_ZCK_FILE_SIZE:
        raise ValueError("Zchunk metadata file exceeds maximum allowed size")
    if len(payload) < 5:
        raise EOFError("Truncated zchunk file")
    magic = payload[:5]
    if magic == _ZCK_DETACHED_MAGIC:
        raise UnsupportedMetadataCompression(
            "Detached zchunk headers (.zhr) do not contain repository metadata."
        )
    if magic != _ZCK_MAGIC:
        raise ValueError("Invalid zchunk lead magic bytes")

    view = memoryview(payload)
    pos = 5
    lead_hash_type, pos = _read_zck_compint(view, pos)
    if lead_hash_type not in {0, 1}:
        raise UnsupportedMetadataCompression(
            f"Unsupported zchunk lead hash type {lead_hash_type}"
        )
    lead_digest_len = _ZCK_HASH_SPECS[lead_hash_type][1]
    header_length, pos = _read_zck_compint(view, pos)
    if header_length <= 0 or header_length > _MAX_ZCK_FILE_SIZE:
        raise ValueError(f"Invalid zchunk header length {header_length}")
    hdr_digest_loc = pos
    if pos + lead_digest_len + header_length > len(payload):
        raise EOFError("Truncated zchunk header")
    expected_hdr_digest = payload[pos : pos + lead_digest_len]
    lead_size = pos + lead_digest_len

    hdr_hasher = hashlib.new(_ZCK_HASH_SPECS[lead_hash_type][0])
    hdr_hasher.update(view[:hdr_digest_loc])
    hdr_hasher.update(view[lead_size : lead_size + header_length])
    if hdr_hasher.digest()[:lead_digest_len] != expected_hdr_digest:
        raise ValueError("Zchunk header checksum verification failed")

    header_view = view[lead_size : lead_size + header_length]
    hpos = 0
    if hpos + lead_digest_len > header_length:
        raise EOFError("Truncated zchunk preface digest")
    expected_data_digest = bytes(header_view[hpos : hpos + lead_digest_len])
    hpos += lead_digest_len

    flags, hpos = _read_zck_compint(header_view, hpos)
    if flags & 0x01:
        raise UnsupportedMetadataCompression("Zchunk stream mode is not supported.")
    has_optional_elems = bool(flags & 0x02)
    has_uncompressed_source = bool(flags & 0x04)
    if flags & ~0x07:
        raise UnsupportedMetadataCompression(
            f"Unsupported zchunk header flags: {flags:#x}"
        )

    comp_type, hpos = _read_zck_compint(header_view, hpos)
    if comp_type not in {_ZCK_COMP_NONE, _ZCK_COMP_ZSTD}:
        raise UnsupportedMetadataCompression(
            f"Unsupported zchunk compression type {comp_type}"
        )

    if has_optional_elems:
        opt_count, hpos = _read_zck_compint(header_view, hpos)
        if opt_count > 1024:
            raise ValueError("Too many optional elements in zchunk header")
        for _ in range(opt_count):
            _opt_id, hpos = _read_zck_compint(header_view, hpos)
            opt_size, hpos = _read_zck_compint(header_view, hpos)
            if opt_size > len(header_view) - hpos:
                raise EOFError("Truncated optional element in zchunk header")
            hpos += opt_size

    index_size, hpos = _read_zck_compint(header_view, hpos)
    if index_size > len(header_view) - hpos:
        raise EOFError("Truncated zchunk index")

    idx_view = header_view[hpos : hpos + index_size]
    hpos += index_size
    ipos = 0
    chunk_hash_type, ipos = _read_zck_compint(idx_view, ipos)
    if chunk_hash_type not in _ZCK_HASH_SPECS:
        raise UnsupportedMetadataCompression(
            f"Unsupported zchunk chunk hash type {chunk_hash_type}"
        )
    chunk_digest_len = _ZCK_HASH_SPECS[chunk_hash_type][1]
    chunk_count, ipos = _read_zck_compint(idx_view, ipos)
    if chunk_count == 0 or chunk_count > _MAX_ZCK_CHUNKS:
        raise ValueError(f"Invalid zchunk chunk count {chunk_count}")

    entries: list[_ZckIndexEntry] = []
    total_comp_size = 0
    total_uncomp_size = 0
    for _ in range(chunk_count):
        if ipos + chunk_digest_len > len(idx_view):
            raise EOFError("Truncated zchunk index digest")
        digest = bytes(idx_view[ipos : ipos + chunk_digest_len])
        ipos += chunk_digest_len
        digest_uncomp = b""
        if has_uncompressed_source:
            if ipos + chunk_digest_len > len(idx_view):
                raise EOFError("Truncated zchunk uncompressed digest")
            digest_uncomp = bytes(idx_view[ipos : ipos + chunk_digest_len])
            ipos += chunk_digest_len
        comp_len, ipos = _read_zck_compint(idx_view, ipos)
        uncomp_len, ipos = _read_zck_compint(idx_view, ipos)
        total_comp_size += comp_len
        total_uncomp_size += uncomp_len
        if total_uncomp_size > _MAX_DECOMPRESSED_METADATA_BYTES:
            raise ValueError("Zchunk uncompressed payload exceeds maximum allowed size")
        entries.append(
            _ZckIndexEntry(
                digest=digest,
                digest_uncompressed=digest_uncomp,
                comp_length=comp_len,
                uncomp_length=uncomp_len,
            )
        )
    if ipos != len(idx_view):
        raise ValueError("Trailing bytes in zchunk index")

    sig_count, sig_pos = _read_zck_compint(header_view[hpos:], 0)
    if sig_count > 0:
        raise UnsupportedMetadataCompression(
            "Signed zchunk metadata files are not supported."
        )
    if hpos + sig_pos != len(header_view):
        raise ValueError("Trailing bytes in zchunk header")

    data_offset = lead_size + header_length
    body = view[data_offset:]
    if len(body) < total_comp_size:
        raise EOFError("Truncated zchunk data body")
    if not has_uncompressed_source and (
        _zck_digest(lead_hash_type, body[:total_comp_size]) != expected_data_digest
    ):
        raise ValueError("Zchunk full data checksum verification failed")

    zero_chunk_digest = b"\x00" * chunk_digest_len
    cursor = 0
    zstd_dict: bytes | None = None
    dict_entry = entries[0]
    if dict_entry.comp_length == 0:
        if dict_entry.uncomp_length != 0:
            raise ValueError("Zchunk dictionary decompressed size mismatch")
    else:
        dict_raw = body[cursor : cursor + dict_entry.comp_length]
        cursor += dict_entry.comp_length
        if _zck_digest(chunk_hash_type, dict_raw) != dict_entry.digest:
            raise ValueError("Zchunk dictionary chunk checksum verification failed")
        if comp_type == _ZCK_COMP_NONE:
            dict_bytes = bytes(dict_raw)
        else:
            dict_bytes = _decompress_zstd_bytes(
                bytes(dict_raw),
                max_output_size=dict_entry.uncomp_length,
            )
        if len(dict_bytes) != dict_entry.uncomp_length:
            raise ValueError("Zchunk dictionary decompressed size mismatch")
        zstd_dict = dict_bytes

    out = bytearray()
    for entry in entries[1:]:
        chunk_raw = body[cursor : cursor + entry.comp_length]
        cursor += entry.comp_length
        if has_uncompressed_source and entry.digest == zero_chunk_digest:
            if _zck_digest(chunk_hash_type, chunk_raw) != entry.digest_uncompressed:
                raise ValueError("Zchunk uncompressed chunk checksum mismatch")
            decompressed = bytes(chunk_raw)
        else:
            if _zck_digest(chunk_hash_type, chunk_raw) != entry.digest:
                raise ValueError("Zchunk chunk checksum verification failed")
            if comp_type == _ZCK_COMP_NONE or entry.comp_length == 0:
                decompressed = bytes(chunk_raw)
            else:
                decompressed = _decompress_zstd_bytes(
                    bytes(chunk_raw),
                    zstd_dict=zstd_dict,
                    max_output_size=entry.uncomp_length,
                )
            if (
                has_uncompressed_source
                and entry.digest_uncompressed
                and entry.digest_uncompressed != zero_chunk_digest
                and _zck_digest(chunk_hash_type, decompressed)
                != entry.digest_uncompressed
            ):
                raise ValueError("Zchunk uncompressed chunk checksum mismatch")
        if len(decompressed) != entry.uncomp_length:
            raise ValueError("Zchunk chunk decompressed size mismatch")
        out.extend(decompressed)

    return bytes(out)


@contextmanager
def open_compressed_metadata(file_path: str) -> Iterator[Any]:
    """Yield a bounded binary stream for a supported local XML or YAML metadata file.

    Unsupported compression formats fail explicitly rather than producing a
    misleading parser error.
    """
    lower_path = file_path.lower()
    if lower_path.endswith(".gz"):
        with gzip.open(file_path, "rb") as stream:
            yield _BoundedReadStream(stream, _MAX_DECOMPRESSED_METADATA_BYTES)
        return
    if lower_path.endswith(".bz2"):
        with bz2.open(file_path, "rb") as stream:
            yield _BoundedReadStream(stream, _MAX_DECOMPRESSED_METADATA_BYTES)
        return
    if lower_path.endswith(".xz"):
        with lzma.open(file_path, "rb") as stream:
            yield _BoundedReadStream(stream, _MAX_DECOMPRESSED_METADATA_BYTES)
        return
    if lower_path.endswith((".zst", ".zstd")):
        stdlib_zstd, backports_zstd, third_party_zstd = _active_zstd_codecs()
        if stdlib_zstd is not None:
            with stdlib_zstd.open(file_path, "rb") as stream:
                yield _BoundedReadStream(stream, _MAX_DECOMPRESSED_METADATA_BYTES)
            return
        if backports_zstd is not None:
            with backports_zstd.open(file_path, "rb") as stream:
                yield _BoundedReadStream(stream, _MAX_DECOMPRESSED_METADATA_BYTES)
            return
        if third_party_zstd is not None:
            with open(file_path, "rb") as compressed_stream:
                decompressor = third_party_zstd.ZstdDecompressor()
                with decompressor.stream_reader(compressed_stream) as stream:
                    yield _BoundedReadStream(stream, _MAX_DECOMPRESSED_METADATA_BYTES)
            return
        if _zstd_cli_binary():
            yield io.BytesIO(_decompress_zstd_cli_file(file_path))
            return
        raise UnsupportedMetadataCompression(
            "Zstandard-compressed repository metadata needs Python 3.14+, "
            "backports.zstd, zstandard, or the zstd CLI."
        )
    if lower_path.endswith(".zck"):
        payload = _read_bounded_regular_file(
            file_path, _MAX_ZCK_FILE_SIZE, kind="Zchunk metadata file"
        )
        yield io.BytesIO(_decompress_zck_bytes(payload))
        return

    with open(file_path, "rb") as stream:
        yield _BoundedReadStream(stream, _MAX_DECOMPRESSED_METADATA_BYTES)


@contextmanager
def open_compressed_xml_metadata(file_path: str) -> Iterator[Any]:
    """Yield a binary XML stream for a supported local metadata file."""
    with open_compressed_metadata(file_path) as stream:
        yield stream


def _local_name(tag: object) -> str:
    """Return an XML local name for both namespaced and legacy metadata."""
    text = str(tag)
    return text.rsplit("}", 1)[-1]


def _children(element: Any, name: str) -> list[Any]:
    return [child for child in element if _local_name(child.tag) == name]


def _first_child(element: Any, name: str) -> Any | None:
    return next(iter(_children(element, name)), None)


def _strip_yaml_comment(line: str) -> str:
    """Strip an unquoted ``#`` YAML comment while preserving quoted ``#``."""
    in_single = False
    in_double = False
    escaped = False
    for index, ch in enumerate(line):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index].rstrip()
    return line.rstrip()


def _split_yaml_key_value(content: str) -> tuple[str, str] | None:
    """Split a ``key: value`` mapping line outside quotes and flow brackets."""
    in_single = False
    in_double = False
    escaped = False
    flow_depth = 0
    for index, ch in enumerate(content):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch in "[{":
            flow_depth += 1
        elif ch in "]}":
            flow_depth = max(0, flow_depth - 1)
        elif ch == ":" and flow_depth == 0:
            next_is_sep = index + 1 == len(content) or content[index + 1].isspace()
            if next_is_sep:
                return content[:index].strip(), content[index + 1 :].lstrip()
    return None


def _split_yaml_flow_items(inner: str) -> list[str]:
    """Split top-level comma-separated items inside a YAML flow literal."""
    items: list[str] = []
    start = 0
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for index, ch in enumerate(inner):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            part = inner[start:index].strip()
            if part:
                items.append(part)
            start = index + 1
    tail = inner[start:].strip()
    if tail:
        items.append(tail)
    return items


def _unquote_yaml_scalar(raw: str) -> str:
    if len(raw) >= 2 and raw.startswith("'") and raw.endswith("'"):
        return raw[1:-1].replace("''", "'")
    if len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
        return _DOUBLE_QUOTE_ESCAPE_RE.sub(
            lambda match: _DOUBLE_QUOTE_ESCAPES[match.group(1)], raw[1:-1]
        )
    return raw


def _parse_yaml_scalar(raw: str, *, depth: int = 0) -> Any:
    """Parse a YAML scalar or bounded flow collection safely."""
    value = raw.strip()
    if not value:
        return None
    if value.startswith(("'", '"')) and len(value) >= 2 and value[-1] == value[0]:
        return _unquote_yaml_scalar(value)
    if depth < 16 and value.startswith("[") and value.endswith("]"):
        return [
            _parse_yaml_scalar(item, depth=depth + 1)
            for item in _split_yaml_flow_items(value[1:-1])
        ]
    if depth < 16 and value.startswith("{") and value.endswith("}"):
        mapping: dict[str, Any] = {}
        for item in _split_yaml_flow_items(value[1:-1]):
            pair = _split_yaml_key_value(item)
            if pair is not None:
                key_raw, val_raw = pair
                key = str(_unquote_yaml_scalar(key_raw))
                mapping[key] = _parse_yaml_scalar(val_raw, depth=depth + 1)
        return mapping
    lowered = value.lower()
    if lowered in {"null", "~"}:
        return None
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if value.startswith("!"):
        return None
    return value


def _consume_yaml_block_scalar(
    lines: list[str],
    start_index: int,
    parent_indent: int,
    spec_text: str,
) -> tuple[str, int]:
    """Read a YAML literal (``|``) or folded (``>``) block scalar."""
    match = _BLOCK_SCALAR_RE.match(spec_text)
    if match is None:
        return "", start_index
    style, chomp, indent_digit = match.groups()
    explicit_indent = parent_indent + int(indent_digit) if indent_digit else None
    block_indent: int | None = explicit_indent
    collected: list[str] = []
    idx = start_index
    while idx < len(lines):
        raw_line = lines[idx]
        if raw_line.lstrip() == "":
            collected.append("")
            idx += 1
            continue
        if (
            idx > 0
            and raw_line.startswith(("---", "..."))
            and (len(raw_line) == 3 or raw_line[3].isspace())
        ):
            break
        line_indent = len(raw_line) - len(raw_line.lstrip(" "))
        if block_indent is None:
            if line_indent <= parent_indent:
                break
            block_indent = line_indent
        elif line_indent < block_indent:
            break
        collected.append(raw_line[block_indent:])
        idx += 1

    while collected and collected[-1] == "":
        collected.pop()
    if style == "|":
        text = "\n".join(collected)
    else:
        paragraphs: list[str] = []
        current: list[str] = []
        for entry in collected:
            if entry == "":
                if current:
                    paragraphs.append(" ".join(current))
                    current = []
                else:
                    paragraphs.append("")
            else:
                current.append(entry)
        if current:
            paragraphs.append(" ".join(current))
        text = "\n\n".join(paragraphs)
    if chomp == "+":
        return f"{text}\n" if text else "", idx
    if chomp == "-":
        return text.rstrip("\n"), idx
    return text, idx


def _pop_yaml_stack(
    stack: list[tuple[Any, ...]],
    target_indent: int,
    *,
    pop_equal_seq: bool,
) -> None:
    """Unwind active YAML block frames above ``target_indent``."""
    while len(stack) > 1:
        top = stack[-1]
        kind = top[0]
        frame_indent = top[1]
        if kind == "pending":
            should_pop = (
                frame_indent >= target_indent
                if pop_equal_seq
                else frame_indent > target_indent
            )
            if not should_pop:
                break
            top[2][top[3]] = None
            stack.pop()
            continue
        if kind == "seq":
            should_pop = (
                frame_indent >= target_indent
                if pop_equal_seq
                else frame_indent > target_indent
            )
            if not should_pop:
                break
            stack.pop()
            continue
        if frame_indent > target_indent:
            stack.pop()
            continue
        break


def _materialize_pending_container(
    stack: list[tuple[Any, ...]],
    child_indent: int,
    *,
    expect_sequence: bool,
) -> list[Any] | dict[str, Any] | None:
    """Turn a pending ``key:`` slot on top of ``stack`` into a list or dict."""
    top = stack[-1]
    if top[0] != "pending":
        return None
    pending_indent, parent_map, pending_key = top[1], top[2], top[3]
    if expect_sequence:
        if pending_indent > child_indent:
            return None
        new_seq: list[Any] = []
        parent_map[pending_key] = new_seq
        stack[-1] = ("seq", child_indent, new_seq)
        return new_seq
    if pending_indent >= child_indent:
        return None
    new_map: dict[str, Any] = {}
    parent_map[pending_key] = new_map
    stack[-1] = ("map", child_indent, new_map)
    return new_map


def _parse_dep11_yaml_stream(stream: Any) -> list[dict[str, Any]]:
    """Parse DEP-11 multi-document YAML safely using PyYAML or pure Python."""
    raw_bytes = stream.read(_MAX_DEP11_YAML_BYTES + 1)
    if len(raw_bytes) > _MAX_DEP11_YAML_BYTES:
        raise ValueError("DEP-11 YAML file exceeds maximum supported size.")
    text = raw_bytes.decode("utf-8")
    pyyaml_mod = _facade_attr("_pyyaml", _pyyaml)
    if pyyaml_mod is not None:
        return [
            dict(doc)
            for doc in pyyaml_mod.safe_load_all(text)
            if isinstance(doc, Mapping)
        ]

    lines = text.splitlines()
    documents: list[dict[str, Any]] = []
    current_doc: dict[str, Any] = {}
    stack: list[tuple[Any, ...]] = [("map", 0, current_doc)]
    has_content = False

    def _flush_doc() -> None:
        nonlocal current_doc, stack, has_content
        _pop_yaml_stack(stack, -1, pop_equal_seq=True)
        if has_content and current_doc:
            documents.append(current_doc)
        current_doc = {}
        stack = [("map", 0, current_doc)]
        has_content = False

    idx = 0
    line_count = len(lines)
    while idx < line_count:
        raw_line = lines[idx]
        idx += 1
        stripped_leading = raw_line.lstrip(" ")
        if not stripped_leading or stripped_leading.startswith("#"):
            continue
        indent = len(raw_line) - len(stripped_leading)
        if indent == 0 and (
            stripped_leading in {"---", "..."}
            or stripped_leading.startswith(("--- ", "... "))
        ):
            _flush_doc()
            continue

        cleaned = _strip_yaml_comment(stripped_leading)
        if not cleaned:
            continue

        is_seq_line = cleaned == "-" or cleaned.startswith("- ")
        if is_seq_line:
            _pop_yaml_stack(stack, indent, pop_equal_seq=False)
            seq_obj = _materialize_pending_container(
                stack, indent, expect_sequence=True
            )
            if seq_obj is None and stack[-1][0] == "seq" and stack[-1][1] == indent:
                seq_obj = stack[-1][2]
            if not isinstance(seq_obj, list):
                continue
            has_content = True
            item_text = cleaned[1:].lstrip(" ")
            if not item_text:
                seq_obj.append(None)
                continue
            block_match = _BLOCK_SCALAR_RE.match(item_text)
            if block_match is not None:
                scalar_text, idx = _consume_yaml_block_scalar(
                    lines, idx, indent, item_text
                )
                seq_obj.append(scalar_text)
                continue
            pair = _split_yaml_key_value(item_text)
            if pair is not None:
                key_raw, val_raw = pair
                key = str(_unquote_yaml_scalar(key_raw))
                item_map: dict[str, Any] = {}
                seq_obj.append(item_map)
                key_col = indent + (len(cleaned) - len(item_text))
                stack.append(("map", key_col, item_map))
                if not val_raw:
                    stack.append(("pending", key_col, item_map, key))
                elif _BLOCK_SCALAR_RE.match(val_raw) is not None:
                    scalar_text, idx = _consume_yaml_block_scalar(
                        lines, idx, key_col, val_raw
                    )
                    item_map[key] = scalar_text
                else:
                    item_map[key] = _parse_yaml_scalar(val_raw)
                continue
            seq_obj.append(_parse_yaml_scalar(item_text))
            continue

        pair = _split_yaml_key_value(cleaned)
        if pair is None:
            continue
        _pop_yaml_stack(stack, indent, pop_equal_seq=True)
        _materialize_pending_container(stack, indent, expect_sequence=False)
        if stack[-1][0] != "map":
            continue
        target_map = stack[-1][2]
        has_content = True
        key_raw, val_raw = pair
        key = str(_unquote_yaml_scalar(key_raw))
        if not val_raw:
            stack.append(("pending", indent, target_map, key))
        elif _BLOCK_SCALAR_RE.match(val_raw) is not None:
            scalar_text, idx = _consume_yaml_block_scalar(lines, idx, indent, val_raw)
            target_map[key] = scalar_text
        else:
            target_map[key] = _parse_yaml_scalar(val_raw)

    _flush_doc()
    return documents


def _xdg_data_home() -> str:
    """Resolve ``XDG_DATA_HOME`` dynamically, ignoring invalid relative paths."""
    configured = os.environ.get("XDG_DATA_HOME", "").strip()
    if configured:
        expanded = os.path.expanduser(configured)
        if os.path.isabs(expanded):
            return expanded
    return os.path.expanduser("~/.local/share")


def _xdg_cache_home() -> str:
    """Resolve ``XDG_CACHE_HOME`` dynamically, ignoring invalid relative paths."""
    configured = os.environ.get("XDG_CACHE_HOME", "").strip()
    if configured:
        expanded = os.path.expanduser(configured)
        if os.path.isabs(expanded):
            return expanded
    return os.path.expanduser("~/.cache")


def _dir_has_entries(directory: str) -> bool:
    """Return True when ``directory`` exists and has at least one child entry."""
    try:
        with os.scandir(directory) as entries:
            return next(entries, None) is not None
    except OSError:
        return False


def _metadata_fingerprint(paths: Sequence[str]) -> list[list[Any]] | None:
    """Return an ``(path, mtime_ns, size)`` fingerprint list for ``paths``."""
    fingerprint: list[list[Any]] = []
    for file_path in paths:
        try:
            st = os.stat(file_path)
        except OSError:
            return None
        fingerprint.append([file_path, st.st_mtime_ns, st.st_size])
    return fingerprint


def _read_bounded_regular_file(
    file_path: str, max_bytes: int, *, kind: str = "Metadata file"
) -> bytes:
    """Open ``file_path`` non-blockingly, verify it is a regular file, and read up to ``max_bytes``."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(file_path, flags)
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{kind} must be a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"{kind} exceeds maximum allowed size")
        handle = os.fdopen(fd, "rb")
        fd_owned = False
        with handle:
            raw = handle.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError(f"{kind} exceeds maximum allowed size")
        return raw
    finally:
        if fd_owned:
            with suppress(OSError):
                os.close(fd)


def _reject_non_standard_json_constant(value: str) -> Any:
    """Reject ``NaN``/``Infinity``/``-Infinity``, which are not valid JSON.

    ``json.loads`` accepts these extensions by default; a cache carrying them is
    treated as corrupt and regenerated rather than trusted (ASVS v5.0.0 safe
    deserialization / consistent-parser guidance).
    """
    raise ValueError(f"Non-standard JSON constant rejected: {value}")


def _read_validated_json_cache(
    cache_path: str,
    expected_fingerprint: list[list[Any]],
    *,
    expected_version: int,
) -> dict[str, Any] | None:
    """Read a bounded JSON index cache only when its exact fingerprint matches."""
    try:
        raw = _read_bounded_regular_file(
            cache_path, _MAX_JSON_CACHE_BYTES, kind="JSON cache file"
        )
        if not raw:
            return None
        data = json.loads(
            raw.decode("utf-8"), parse_constant=_reject_non_standard_json_constant
        )
    except (OSError, RecursionError, ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    version = data.get("version")
    if isinstance(version, bool) or version != expected_version:
        return None
    if data.get("fingerprint") != expected_fingerprint:
        return None
    return data


def _write_json_cache_atomically(cache_path: str, payload: Mapping[str, Any]) -> None:
    """Persist ``payload`` as JSON atomically; ignore read-only cache errors."""
    cache_dir = os.path.dirname(cache_path)
    tmp_path = ""
    try:
        os.makedirs(cache_dir, mode=0o700, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(dir=cache_dir, prefix=".tmp-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, separators=(",", ":"))
        os.replace(tmp_path, cache_path)
    except BaseException as exc:
        if tmp_path:
            with suppress(OSError):
                os.unlink(tmp_path)
        if not isinstance(exc, OSError):
            raise


def _unlink_quietly(path: str) -> None:
    with suppress(OSError):
        os.unlink(path)


def _strip_compression_suffix(filename: str) -> tuple[str, str]:
    """Return ``(base_filename, compression_suffix)`` for a metadata filename."""
    for suffix in _COMPRESSION_SUFFIXES:
        if filename.endswith(suffix):
            return filename[: -len(suffix)], suffix
    return filename, ""


def _compression_rank_map() -> dict[str, int]:
    """Return preference order (lower is better) for compressed sibling files."""
    zstd_supported = _zstd_available()
    zck_supported = _python_zstd_available()
    return {
        ".zst": 0 if zstd_supported else 99,
        ".zstd": 0 if zstd_supported else 99,
        ".xz": 1,
        ".bz2": 2,
        ".gz": 3,
        "": 4,
        ".zck": 5 if zck_supported else 99,
    }


def _select_deduplicated_catalog_files(
    directory: str,
    base_suffixes: tuple[str, ...],
) -> list[str]:
    """Return catalog file paths in ``directory`` skipping duplicate siblings."""
    try:
        entries = sorted(os.listdir(directory))
    except OSError:
        LOGGER.warning(
            "Could not enumerate AppStream metadata directory %s; skipping it.",
            directory,
            exc_info=True,
        )
        return []

    rank = _compression_rank_map()
    chosen: dict[str, tuple[int, str]] = {}
    for filename in entries:
        base_name, comp_suffix = _strip_compression_suffix(filename.lower())
        if not base_name.endswith(base_suffixes):
            continue
        file_rank = rank.get(comp_suffix, 50)
        previous = chosen.get(base_name)
        if previous is None or file_rank < previous[0]:
            chosen[base_name] = (file_rank, os.path.join(directory, filename))
    return [chosen[key][1] for key in sorted(chosen)]


def _unique_clean_strings(
    values: Iterable[object], *, lower: bool = False
) -> tuple[str, ...]:
    seen: list[str] = []
    seen_set: set[str] = set()
    for raw in values:
        if raw is None:
            continue
        text = str(raw).strip()
        if lower:
            text = text.lower()
        if text and text not in seen_set:
            seen_set.add(text)
            seen.append(text)
    return tuple(seen)


__all__ = (
    "UnsupportedMetadataCompression",
    "open_compressed_metadata",
    "open_compressed_xml_metadata",
)
