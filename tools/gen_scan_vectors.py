"""Generate shared PNG and WAV scan test vectors (`tests/scan_vectors.json`)."""

from __future__ import annotations

import base64
import json
import struct
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from tests.carriers import (  # noqa: E402
    PNG_SIGNATURE,
    make_idat_payload,
    make_ihdr,
    make_png,
    make_wav,
    png_chunk,
)


def _vec(name: str, kind: str, data: bytes, verdict: str, codes: list[str]) -> dict:
    return {
        "name": name,
        "kind": kind,
        "data_b64": base64.b64encode(data).decode("ascii"),
        "expected_verdict": verdict,
        "expected_codes": codes,
    }


def _flip_last_idat_crc_byte(png_bytes: bytes) -> bytes:
    """Return a copy of `png_bytes` with the last byte of the IDAT CRC flipped."""
    # Minimal PNG has IEND (12 bytes) at the end; IDAT's CRC ends right before IEND.
    iend_offset = png_bytes.rfind(b"IEND") - 4
    crc_last_byte = iend_offset - 1
    buf = bytearray(png_bytes)
    buf[crc_last_byte] ^= 0xFF
    return bytes(buf)


def build_vectors() -> list[dict]:
    """Construct all PNG and WAV test vectors covering every scanner rule code."""
    vectors: list[dict] = []

    # --- PNG vectors ---
    valid_png = make_png(1, 1)
    vectors.append(_vec("png_valid_minimal", "png", valid_png, "clean", []))
    vectors.append(
        _vec(
            "png_valid_allowed_ancillary",
            "png",
            make_png(
                1,
                1,
                extra_before_idat=[
                    (b"sRGB", b"\x00"),
                    (b"pHYs", struct.pack(">IIB", 2835, 2835, 1)),
                ],
            ),
            "clean",
            [],
        )
    )

    vectors.append(
        _vec(
            "png_bad_signature",
            "png",
            make_png(1, 1, signature=b"NOTAPNG\x00"),
            "blocked",
            ["png_bad_signature"],
        )
    )
    vectors.append(_vec("png_empty", "png", b"", "blocked", ["png_bad_signature"]))
    vectors.append(_vec("png_one_byte", "png", b"\x89", "blocked", ["png_bad_signature"]))

    vectors.append(
        _vec(
            "png_truncated_mid_chunk",
            "png",
            valid_png[:-10],
            "blocked",
            ["png_truncated"],
        )
    )
    vectors.append(
        _vec(
            "png_truncated_missing_iend",
            "png",
            make_png(1, 1, include_iend=False),
            "blocked",
            ["png_truncated"],
        )
    )
    vectors.append(
        _vec(
            "png_truncated_huge_length",
            "png",
            PNG_SIGNATURE + png_chunk(b"IHDR", make_ihdr(1, 1)) + b"\xff\xff\xff\xffIDAT\x00\x00",
            "blocked",
            ["png_truncated"],
        )
    )

    vectors.append(
        _vec(
            "png_bad_ihdr_not_first",
            "png",
            make_png(1, 1, ihdr_first=False, extra_before_idat=[(b"sRGB", b"\x00")]),
            "blocked",
            ["png_bad_ihdr"],
        )
    )
    vectors.append(
        _vec(
            "png_bad_ihdr_wrong_length",
            "png",
            make_png(1, 1, ihdr_data=make_ihdr(1, 1)[:-1]),
            "blocked",
            ["png_bad_ihdr"],
        )
    )
    vectors.append(
        _vec(
            "png_bad_ihdr_bad_color_depth",
            "png",
            make_png(1, 1, bit_depth=4, color_type=2, idat_chunks=[make_idat_payload(1, 1)]),
            "blocked",
            ["png_bad_ihdr"],
        )
    )
    vectors.append(
        _vec(
            "png_bad_ihdr_interlaced",
            "png",
            make_png(1, 1, interlace=1),
            "blocked",
            ["png_bad_ihdr"],
        )
    )

    vectors.append(
        _vec(
            "png_bad_crc_flipped_byte",
            "png",
            _flip_last_idat_crc_byte(valid_png),
            "blocked",
            ["png_bad_crc"],
        )
    )

    vectors.append(
        _vec(
            "png_chunk_not_allowed_text",
            "png",
            make_png(1, 1, extra_before_idat=[(b"tEXt", b"Comment\x00hello")]),
            "blocked",
            ["png_chunk_not_allowed"],
        )
    )
    vectors.append(
        _vec(
            "png_chunk_not_allowed_exif",
            "png",
            make_png(1, 1, extra_before_idat=[(b"eXIf", b"MM\x00*\x00\x00\x00\x08")]),
            "blocked",
            ["png_chunk_not_allowed"],
        )
    )

    vectors.append(
        _vec(
            "png_animated_actl",
            "png",
            make_png(1, 1, extra_before_idat=[(b"acTL", struct.pack(">II", 2, 0))]),
            "blocked",
            ["png_animated"],
        )
    )

    idat_bytes = make_idat_payload(1, 1)
    vectors.append(
        _vec(
            "png_chunk_order_split_idat",
            "png",
            PNG_SIGNATURE
            + png_chunk(b"IHDR", make_ihdr(1, 1))
            + png_chunk(b"IDAT", idat_bytes)
            + png_chunk(b"pHYs", struct.pack(">IIB", 2835, 2835, 1))
            + png_chunk(b"IDAT", idat_bytes)
            + png_chunk(b"IEND", b""),
            "blocked",
            ["png_chunk_order"],
        )
    )
    vectors.append(
        _vec(
            "png_chunk_order_plte_after_idat",
            "png",
            make_png(1, 1, extra_after_idat=[(b"PLTE", b"\x00\x00\x00")]),
            "blocked",
            ["png_chunk_order"],
        )
    )
    vectors.append(
        _vec(
            "png_chunk_order_chunk_after_iend",
            "png",
            make_png(1, 1, after_iend_chunks=[(b"pHYs", struct.pack(">IIB", 2835, 2835, 1))]),
            "blocked",
            ["png_chunk_order"],
        )
    )

    vectors.append(
        _vec(
            "png_missing_idat",
            "png",
            make_png(1, 1, idat_chunks=[]),
            "blocked",
            ["png_missing_idat"],
        )
    )

    vectors.append(
        _vec(
            "png_trailing_data_100",
            "png",
            make_png(1, 1, trailing=b"\x00" * 100),
            "blocked",
            ["png_trailing_data"],
        )
    )
    vectors.append(
        _vec(
            "png_trailing_data_zip",
            "png",
            make_png(1, 1, trailing=b"PK\x03\x04\x14\x00\x00\x00\x00\x00" + b"\x00" * 20),
            "blocked",
            ["png_trailing_data"],
        )
    )

    vectors.append(
        _vec(
            "png_dimensions_width_5000",
            "png",
            make_png(5000, 1),
            "blocked",
            ["png_dimensions"],
        )
    )
    vectors.append(
        _vec(
            "png_dimensions_zero",
            "png",
            make_png(0, 1, idat_chunks=[idat_bytes]),
            "blocked",
            ["png_dimensions"],
        )
    )
    vectors.append(
        _vec(
            "png_dimensions_bomb_raw_size",
            "png",
            make_png(4096, 4096, bit_depth=16, color_type=6, idat_chunks=[idat_bytes]),
            "blocked",
            ["png_dimensions"],
        )
    )

    # --- WAV vectors ---
    valid_wav_mono = make_wav(100, channels=1, sample_rate=44100)
    valid_wav_stereo = make_wav(100, channels=2, sample_rate=48000)
    vectors.append(_vec("wav_valid_mono", "wav", valid_wav_mono, "clean", []))
    vectors.append(_vec("wav_valid_stereo", "wav", valid_wav_stereo, "clean", []))

    vectors.append(
        _vec(
            "wav_bad_header_not_riff",
            "wav",
            make_wav(10, riff_id=b"NOTR"),
            "blocked",
            ["wav_bad_header"],
        )
    )
    vectors.append(
        _vec(
            "wav_bad_header_not_wave",
            "wav",
            make_wav(10, wave_id=b"OGGS"),
            "blocked",
            ["wav_bad_header"],
        )
    )
    vectors.append(
        _vec(
            "wav_bad_header_too_short",
            "wav",
            valid_wav_mono[:20],
            "blocked",
            ["wav_bad_header"],
        )
    )
    vectors.append(_vec("wav_empty", "wav", b"", "blocked", ["wav_bad_header"]))
    vectors.append(_vec("wav_one_byte", "wav", b"R", "blocked", ["wav_bad_header"]))

    vectors.append(
        _vec(
            "wav_riff_size_off_by_one",
            "wav",
            make_wav(100, riff_size_delta=1),
            "blocked",
            ["wav_riff_size"],
        )
    )

    vectors.append(
        _vec(
            "wav_chunk_not_allowed_list_before_data",
            "wav",
            make_wav(100, extra_before_data=[(b"LIST", b"INFO\x00\x00\x00\x00")]),
            "blocked",
            ["wav_chunk_not_allowed"],
        )
    )
    vectors.append(
        _vec(
            "wav_chunk_not_allowed_list_after_data",
            "wav",
            make_wav(100, extra_after_data=[(b"LIST", b"INFO\x00\x00\x00\x00")]),
            "blocked",
            ["wav_chunk_not_allowed"],
        )
    )

    vectors.append(
        _vec(
            "wav_chunk_order_data_before_fmt",
            "wav",
            make_wav(100, data_before_fmt=True),
            "blocked",
            ["wav_chunk_order"],
        )
    )

    vectors.append(
        _vec(
            "wav_bad_fmt_size_18",
            "wav",
            make_wav(100, fmt_extra=b"\x00\x00"),
            "blocked",
            ["wav_bad_fmt"],
        )
    )
    vectors.append(
        _vec(
            "wav_bad_fmt_channels_3",
            "wav",
            make_wav(100, channels=3),
            "blocked",
            ["wav_bad_fmt"],
        )
    )
    vectors.append(
        _vec(
            "wav_bad_fmt_inconsistent_block_align",
            "wav",
            make_wav(100, channels=1, bits_per_sample=16, block_align=4, byte_rate=44100 * 2),
            "blocked",
            ["wav_bad_fmt"],
        )
    )

    vectors.append(
        _vec(
            "wav_not_pcm16_8bit",
            "wav",
            make_wav(100, bits_per_sample=8),
            "blocked",
            ["wav_not_pcm16"],
        )
    )
    vectors.append(
        _vec(
            "wav_not_pcm16_24bit",
            "wav",
            make_wav(100, bits_per_sample=24),
            "blocked",
            ["wav_not_pcm16"],
        )
    )
    vectors.append(
        _vec(
            "wav_not_pcm16_float",
            "wav",
            make_wav(100, audio_format=3, bits_per_sample=32),
            "blocked",
            ["wav_not_pcm16"],
        )
    )
    vectors.append(
        _vec(
            "wav_not_pcm16_compressed",
            "wav",
            make_wav(100, audio_format=2, bits_per_sample=16),
            "blocked",
            ["wav_not_pcm16"],
        )
    )
    vectors.append(
        _vec(
            "wav_not_pcm16_extensible",
            "wav",
            make_wav(100, audio_format=0xFFFE, bits_per_sample=16),
            "blocked",
            ["wav_not_pcm16"],
        )
    )

    vectors.append(
        _vec(
            "wav_sample_rate_1",
            "wav",
            make_wav(100, sample_rate=1),
            "blocked",
            ["wav_sample_rate"],
        )
    )
    vectors.append(
        _vec(
            "wav_sample_rate_too_high",
            "wav",
            make_wav(100, sample_rate=384000),
            "blocked",
            ["wav_sample_rate"],
        )
    )

    vectors.append(
        _vec(
            "wav_data_size_odd",
            "wav",
            make_wav(data_bytes=b"\x00\x01\x02"),
            "blocked",
            ["wav_data_size"],
        )
    )
    vectors.append(
        _vec(
            "wav_data_size_zero",
            "wav",
            make_wav(data_bytes=b""),
            "blocked",
            ["wav_data_size"],
        )
    )
    vectors.append(
        _vec(
            "wav_data_size_not_block_align_multiple",
            "wav",
            make_wav(channels=2, bits_per_sample=16, data_bytes=b"\x00\x00"),
            "blocked",
            ["wav_data_size"],
        )
    )

    vectors.append(
        _vec(
            "wav_trailing_data_100",
            "wav",
            make_wav(100, trailing=b"\x00" * 100),
            "blocked",
            ["wav_trailing_data"],
        )
    )
    vectors.append(
        _vec(
            "wav_trailing_data_exe",
            "wav",
            make_wav(100, trailing=b"MZ\x90\x00" + b"\x00" * 60),
            "blocked",
            ["wav_trailing_data"],
        )
    )

    return vectors


def main() -> None:
    out_path = ROOT_DIR / "tests" / "scan_vectors.json"
    payload = {"vectors": build_vectors()}
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(payload['vectors'])} vectors to {out_path}")


if __name__ == "__main__":
    main()
