"""Read-only structural scanner for PNG and WAV stego carriers.

# SECURITY: This module is a strict content-validation gate, not an antivirus.
# It inspects headers, chunk lengths, CRCs, and ordering without ever inflating,
# decoding, or modifying pixel/sample data, and fails closed on any parse error.
"""

from __future__ import annotations

import binascii
import struct
from typing import Any

from config import Config

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_ALLOWED_CHUNKS = frozenset(
    {"IHDR", "PLTE", "IDAT", "IEND", "tRNS", "sRGB", "gAMA", "cHRM", "pHYs", "sBIT"}
)
PNG_ANIMATED_CHUNKS = frozenset({"acTL", "fcTL", "fdAT"})
PNG_VALID_COLOR_DEPTHS: dict[int, frozenset[int]] = {
    0: frozenset({1, 2, 4, 8, 16}),
    2: frozenset({8, 16}),
    3: frozenset({1, 2, 4, 8}),
    4: frozenset({8, 16}),
    6: frozenset({8, 16}),
}
PNG_COLOR_CHANNELS: dict[int, int] = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
MAX_RAW_IMAGE_BYTES = 64 * 1024 * 1024  # 64 MiB arithmetic decompression-bomb cap

WAV_MIN_SAMPLE_RATE = 8000
WAV_MAX_SAMPLE_RATE = 192000


def _add_code(codes: list[str], code: str) -> None:
    if code not in codes:
        codes.append(code)


def _is_ascii_letters(raw: bytes) -> bool:
    return len(raw) == 4 and all((65 <= b <= 90) or (97 <= b <= 122) for b in raw)


def _is_printable_ascii_fourcc(raw: bytes) -> bool:
    return len(raw) == 4 and all(32 <= b <= 126 for b in raw)


def _result(codes: list[str]) -> dict[str, Any]:
    return {"verdict": "blocked" if codes else "clean", "codes": codes}


def scan_png(
    data: bytes | bytearray | memoryview,
    *,
    max_dim: int | None = None,
    max_pixels: int | None = None,
) -> dict[str, Any]:
    """Validate PNG container structure, CRCs, chunk order, and IHDR limits.

    Never inflates IDAT streams or decodes pixel data.
    """
    codes: list[str] = []
    try:
        if isinstance(data, memoryview):
            mv = data
        elif isinstance(data, (bytes, bytearray)):
            mv = memoryview(data)
        else:
            return _result(["png_bad_signature"])

        total_len = len(mv)
        if total_len < 8 or mv[:8].tobytes() != PNG_SIGNATURE:
            return _result(["png_bad_signature"])

        dim_cap = Config.SCAN_MAX_IMAGE_DIM if max_dim is None else max_dim
        pixel_cap = Config.SCAN_MAX_IMAGE_PIXELS if max_pixels is None else max_pixels

        offset = 8
        chunk_index = 0
        seen_ihdr = False
        seen_idat = False
        in_idat = False
        ended_idat = False
        seen_iend = False

        while offset < total_len:
            if seen_iend:
                # Distinguish a valid PNG chunk placed after IEND (png_chunk_order)
                # from raw non-chunk trailing bytes such as an appended archive.
                if total_len - offset >= 12:
                    trail_len = struct.unpack_from(">I", mv, offset)[0]
                    trail_type = mv[offset + 4 : offset + 8].tobytes()
                    if (
                        trail_len <= total_len - offset - 12
                        and _is_ascii_letters(trail_type)
                        and (
                            binascii.crc32(mv[offset + 4 : offset + 8 + trail_len]) & 0xFFFFFFFF
                        )
                        == struct.unpack_from(">I", mv, offset + 8 + trail_len)[0]
                    ):
                        _add_code(codes, "png_chunk_order")
                        offset += 12 + trail_len
                        continue
                _add_code(codes, "png_trailing_data")
                break

            if total_len - offset < 12:
                _add_code(codes, "png_truncated")
                break

            chunk_len = struct.unpack_from(">I", mv, offset)[0]
            # SECURITY: compare length against remaining bytes before reading or slicing
            # so a huge declared length (near 2^32) never triggers an allocation.
            if chunk_len > total_len - offset - 12:
                _add_code(codes, "png_truncated")
                break

            chunk_type_bytes = mv[offset + 4 : offset + 8].tobytes()
            expected_crc = struct.unpack_from(">I", mv, offset + 8 + chunk_len)[0]
            actual_crc = binascii.crc32(mv[offset + 4 : offset + 8 + chunk_len]) & 0xFFFFFFFF
            if actual_crc != expected_crc:
                _add_code(codes, "png_bad_crc")

            chunk_data_start = offset + 8
            offset += 12 + chunk_len

            if not _is_ascii_letters(chunk_type_bytes):
                _add_code(codes, "png_chunk_not_allowed")
                chunk_index += 1
                continue

            ctype = chunk_type_bytes.decode("ascii")

            if chunk_index == 0 and ctype != "IHDR":
                _add_code(codes, "png_bad_ihdr")
            elif ctype == "IHDR":
                if chunk_index != 0 or seen_ihdr:
                    _add_code(codes, "png_bad_ihdr")
                elif chunk_len != 13:
                    _add_code(codes, "png_bad_ihdr")
                else:
                    width, height, bit_depth, color_type, compression, filter_method, interlace = (
                        struct.unpack_from(">IIBBBBB", mv, chunk_data_start)
                    )
                    valid_depths = PNG_VALID_COLOR_DEPTHS.get(color_type)
                    if (
                        valid_depths is None
                        or bit_depth not in valid_depths
                        or compression != 0
                        or filter_method != 0
                        or interlace != 0
                    ):
                        _add_code(codes, "png_bad_ihdr")
                    else:
                        channels = PNG_COLOR_CHANNELS[color_type]
                        row_bytes = (width * channels * bit_depth + 7) // 8
                        raw_bytes = height * row_bytes
                        # SECURITY: reject zero, oversized, or decompression-bomb dimensions
                        # using integer arithmetic on IHDR fields only.
                        if (
                            width == 0
                            or height == 0
                            or width > dim_cap
                            or height > dim_cap
                            or (width * height) > pixel_cap
                            or raw_bytes > MAX_RAW_IMAGE_BYTES
                        ):
                            _add_code(codes, "png_dimensions")
                seen_ihdr = True
            elif ctype in PNG_ANIMATED_CHUNKS:
                _add_code(codes, "png_animated")
                if in_idat:
                    ended_idat = True
                    in_idat = False
            elif ctype not in PNG_ALLOWED_CHUNKS:
                _add_code(codes, "png_chunk_not_allowed")
                if in_idat:
                    ended_idat = True
                    in_idat = False
            elif ctype == "IDAT":
                if ended_idat:
                    _add_code(codes, "png_chunk_order")
                seen_idat = True
                in_idat = True
            elif ctype == "PLTE":
                if in_idat:
                    ended_idat = True
                    in_idat = False
                if seen_idat:
                    _add_code(codes, "png_chunk_order")
            elif ctype == "IEND":
                if in_idat:
                    ended_idat = True
                    in_idat = False
                seen_iend = True
            else:
                if in_idat:
                    ended_idat = True
                    in_idat = False

            chunk_index += 1

        if not seen_iend and "png_truncated" not in codes:
            _add_code(codes, "png_truncated")
        if seen_iend and not seen_idat and "png_truncated" not in codes:
            _add_code(codes, "png_missing_idat")
    except Exception:
        # SECURITY: fail closed on any unexpected parse error.
        _add_code(codes, "png_truncated")

    return _result(codes)


def scan_wav(data: bytes | bytearray | memoryview) -> dict[str, Any]:
    """Validate canonical 16-bit PCM RIFF/WAVE structure: RIFF -> fmt -> data."""
    codes: list[str] = []
    try:
        if isinstance(data, memoryview):
            mv = data
        elif isinstance(data, (bytes, bytearray)):
            mv = memoryview(data)
        else:
            return _result(["wav_bad_header"])

        total_len = len(mv)
        if total_len < 44 or mv[:4].tobytes() != b"RIFF" or mv[8:12].tobytes() != b"WAVE":
            return _result(["wav_bad_header"])

        riff_size = struct.unpack_from("<I", mv, 4)[0]

        offset = 12
        chunk_index = 0
        seen_fmt = False
        seen_data = False
        end_of_data: int | None = None

        fmt_audio_format = 0
        fmt_channels = 0
        fmt_bits_per_sample = 0
        fmt_block_align = 0

        while offset < total_len:
            if seen_data:
                # If the RIFF header ends right at end_of_data, remaining bytes are
                # trailing data outside the RIFF container (e.g. appended EXE).
                if offset >= 8 + riff_size:
                    _add_code(codes, "wav_trailing_data")
                    break
                if total_len - offset < 8:
                    _add_code(codes, "wav_trailing_data")
                    break
                cid = mv[offset : offset + 4].tobytes()
                csize = struct.unpack_from("<I", mv, offset + 4)[0]
                if not _is_printable_ascii_fourcc(cid) or csize > total_len - offset - 8:
                    _add_code(codes, "wav_trailing_data")
                    break
                if cid in (b"fmt ", b"data"):
                    _add_code(codes, "wav_chunk_order")
                else:
                    _add_code(codes, "wav_chunk_not_allowed")
                pad = csize & 1
                offset += 8 + csize + pad
                continue

            if total_len - offset < 8:
                _add_code(codes, "wav_bad_header")
                break

            cid = mv[offset : offset + 4].tobytes()
            csize = struct.unpack_from("<I", mv, offset + 4)[0]
            # SECURITY: bound chunk length against remaining bytes before reading.
            if csize > total_len - offset - 8:
                if cid == b"fmt ":
                    _add_code(codes, "wav_bad_fmt")
                elif cid == b"data":
                    _add_code(codes, "wav_data_size")
                else:
                    _add_code(codes, "wav_bad_header")
                break

            cdata_start = offset + 8
            pad = csize & 1
            next_offset = offset + 8 + csize + pad

            if cid == b"fmt ":
                if seen_fmt or seen_data:
                    _add_code(codes, "wav_chunk_order")
                if csize != 16:
                    _add_code(codes, "wav_bad_fmt")
                if csize >= 16:
                    (
                        fmt_audio_format,
                        fmt_channels,
                        sample_rate,
                        byte_rate,
                        fmt_block_align,
                        fmt_bits_per_sample,
                    ) = struct.unpack_from("<HHIIHH", mv, cdata_start)
                    if fmt_audio_format != 1 or fmt_bits_per_sample != 16:
                        _add_code(codes, "wav_not_pcm16")
                    if fmt_channels not in (1, 2):
                        _add_code(codes, "wav_bad_fmt")
                    if sample_rate < WAV_MIN_SAMPLE_RATE or sample_rate > WAV_MAX_SAMPLE_RATE:
                        _add_code(codes, "wav_sample_rate")
                    if fmt_audio_format == 1 and fmt_bits_per_sample == 16:
                        expected_block_align = fmt_channels * 2
                        if (
                            fmt_block_align != expected_block_align
                            or byte_rate != sample_rate * fmt_block_align
                        ):
                            _add_code(codes, "wav_bad_fmt")
                seen_fmt = True
            elif cid == b"data":
                if not seen_fmt or seen_data:
                    _add_code(codes, "wav_chunk_order")
                seen_data = True
                if csize == 0 or (csize % 2) != 0:
                    _add_code(codes, "wav_data_size")
                elif (
                    fmt_audio_format == 1
                    and fmt_bits_per_sample == 16
                    and fmt_channels in (1, 2)
                    and fmt_block_align == fmt_channels * 2
                    and (csize % fmt_block_align) != 0
                ):
                    _add_code(codes, "wav_data_size")
                end_of_data = min(next_offset, total_len)
            else:
                _add_code(codes, "wav_chunk_not_allowed")

            chunk_index += 1
            offset = next_offset

        if not seen_fmt or not seen_data:
            if not codes:
                _add_code(codes, "wav_bad_header")
        elif "wav_trailing_data" not in codes and (8 + riff_size) != total_len:
            _add_code(codes, "wav_riff_size")
        elif (
            "wav_trailing_data" in codes
            and end_of_data is not None
            and (8 + riff_size) != end_of_data
        ):
            _add_code(codes, "wav_riff_size")
    except Exception:
        # SECURITY: fail closed on any unexpected parse error.
        _add_code(codes, "wav_bad_header")

    return _result(codes)
