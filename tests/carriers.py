"""Minimal valid PNG and WAV carrier builders for tests and vector generation.

Uses only Python standard-library modules (`binascii`, `struct`, `zlib`).
"""

from __future__ import annotations

import binascii
import struct
import zlib

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

_PNG_COLOR_CHANNELS = {
    0: 1,  # grayscale
    2: 3,  # RGB
    3: 1,  # indexed palette
    4: 2,  # grayscale + alpha
    6: 4,  # RGBA
}


def png_chunk(chunk_type: bytes, data: bytes = b"") -> bytes:
    """Build a single PNG chunk with big-endian length, type, payload, and CRC-32."""
    if len(chunk_type) != 4:
        raise ValueError("PNG chunk type must be exactly 4 bytes")
    crc = binascii.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def make_ihdr(
    width: int = 1,
    height: int = 1,
    *,
    bit_depth: int = 8,
    color_type: int = 2,
    compression: int = 0,
    filter_method: int = 0,
    interlace: int = 0,
) -> bytes:
    """Build the 13-byte IHDR payload."""
    return struct.pack(
        ">IIBBBBB",
        width,
        height,
        bit_depth,
        color_type,
        compression,
        filter_method,
        interlace,
    )


def make_idat_payload(
    width: int = 1,
    height: int = 1,
    *,
    bit_depth: int = 8,
    color_type: int = 2,
) -> bytes:
    """Build a valid zlib-compressed scanline payload for the given dimensions."""
    channels = _PNG_COLOR_CHANNELS.get(color_type, 3)
    bits_per_pixel = channels * bit_depth
    row_bytes = (width * bits_per_pixel + 7) // 8
    raw = (b"\x00" + (b"\x00" * row_bytes)) * height
    return zlib.compress(raw)


def make_png(
    width: int = 1,
    height: int = 1,
    *,
    bit_depth: int = 8,
    color_type: int = 2,
    compression: int = 0,
    filter_method: int = 0,
    interlace: int = 0,
    signature: bytes = PNG_SIGNATURE,
    ihdr_data: bytes | None = None,
    ihdr_first: bool = True,
    idat_chunks: list[bytes] | None = None,
    extra_before_idat: list[tuple[bytes, bytes]] | None = None,
    extra_after_idat: list[tuple[bytes, bytes]] | None = None,
    include_iend: bool = True,
    after_iend_chunks: list[tuple[bytes, bytes]] | None = None,
    trailing: bytes = b"",
) -> bytes:
    """Build a minimal PNG byte sequence with optional structural overrides for tests."""
    ihdr = ihdr_data if ihdr_data is not None else make_ihdr(
        width,
        height,
        bit_depth=bit_depth,
        color_type=color_type,
        compression=compression,
        filter_method=filter_method,
        interlace=interlace,
    )

    parts: list[bytes] = [signature]
    if ihdr_first:
        parts.append(png_chunk(b"IHDR", ihdr))

    for ctype, cdata in extra_before_idat or []:
        parts.append(png_chunk(ctype, cdata))

    if not ihdr_first:
        parts.append(png_chunk(b"IHDR", ihdr))

    if idat_chunks is None:
        idat_chunks = [make_idat_payload(width, height, bit_depth=bit_depth, color_type=color_type)]
    for idat in idat_chunks:
        parts.append(png_chunk(b"IDAT", idat))

    for ctype, cdata in extra_after_idat or []:
        parts.append(png_chunk(ctype, cdata))

    if include_iend:
        parts.append(png_chunk(b"IEND", b""))

    for ctype, cdata in after_iend_chunks or []:
        parts.append(png_chunk(ctype, cdata))

    if trailing:
        parts.append(trailing)

    return b"".join(parts)


def wav_chunk(chunk_id: bytes, data: bytes) -> bytes:
    """Build a single RIFF/WAVE subchunk with 4-byte ID, little-endian size, and data."""
    if len(chunk_id) != 4:
        raise ValueError("WAV chunk ID must be exactly 4 bytes")
    return chunk_id + struct.pack("<I", len(data)) + data


def make_fmt_payload(
    *,
    audio_format: int = 1,
    channels: int = 1,
    sample_rate: int = 44100,
    bits_per_sample: int = 16,
    block_align: int | None = None,
    byte_rate: int | None = None,
    extra: bytes = b"",
) -> bytes:
    """Build a WAVE `fmt ` chunk payload."""
    if block_align is None:
        block_align = channels * max(1, bits_per_sample // 8)
    if byte_rate is None:
        byte_rate = sample_rate * block_align
    return (
        struct.pack(
            "<HHIIHH",
            audio_format,
            channels,
            sample_rate,
            byte_rate,
            block_align,
            bits_per_sample,
        )
        + extra
    )


def make_wav(
    sample_count: int = 100,
    *,
    channels: int = 1,
    sample_rate: int = 44100,
    bits_per_sample: int = 16,
    audio_format: int = 1,
    block_align: int | None = None,
    byte_rate: int | None = None,
    fmt_extra: bytes = b"",
    data_bytes: bytes | None = None,
    extra_before_data: list[tuple[bytes, bytes]] | None = None,
    extra_after_data: list[tuple[bytes, bytes]] | None = None,
    data_before_fmt: bool = False,
    riff_id: bytes = b"RIFF",
    wave_id: bytes = b"WAVE",
    riff_size_delta: int = 0,
    trailing: bytes = b"",
) -> bytes:
    """Build a minimal 16-bit PCM WAV byte sequence with optional overrides for tests."""
    computed_block_align = (
        block_align if block_align is not None else channels * max(1, bits_per_sample // 8)
    )
    fmt_payload = make_fmt_payload(
        audio_format=audio_format,
        channels=channels,
        sample_rate=sample_rate,
        bits_per_sample=bits_per_sample,
        block_align=computed_block_align,
        byte_rate=byte_rate,
        extra=fmt_extra,
    )
    if data_bytes is None:
        data_bytes = b"\x00" * (sample_count * computed_block_align)

    fmt_subchunk = wav_chunk(b"fmt ", fmt_payload)
    data_subchunk = wav_chunk(b"data", data_bytes)

    subchunks: list[bytes] = []
    if data_before_fmt:
        subchunks.append(data_subchunk)
        for cid, cdata in extra_before_data or []:
            subchunks.append(wav_chunk(cid, cdata))
        subchunks.append(fmt_subchunk)
    else:
        subchunks.append(fmt_subchunk)
        for cid, cdata in extra_before_data or []:
            subchunks.append(wav_chunk(cid, cdata))
        subchunks.append(data_subchunk)

    for cid, cdata in extra_after_data or []:
        subchunks.append(wav_chunk(cid, cdata))

    body = b"".join(subchunks)
    riff_size = 4 + len(body) + riff_size_delta
    return riff_id + struct.pack("<I", riff_size) + wave_id + body + trailing
