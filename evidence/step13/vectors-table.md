# Step 13 Shared Vector Results Table

Generated from `tests/scan_vectors.json` (51 vectors: 25 PNG, 26 WAV).

| # | Vector | Kind | Expected Verdict | Expected Codes | Python Result | JS Result | Parity |
| ---: | --- | --- | --- | --- | --- | --- | --- |
| 1 | `png_valid_minimal` | `png` | `clean` | `-` | `clean` (`-`) | `clean` (`-`) | PASS |
| 2 | `png_valid_allowed_ancillary` | `png` | `clean` | `-` | `clean` (`-`) | `clean` (`-`) | PASS |
| 3 | `png_bad_signature` | `png` | `blocked` | `png_bad_signature` | `blocked` (`png_bad_signature`) | `blocked` (`png_bad_signature`) | PASS |
| 4 | `png_empty` | `png` | `blocked` | `png_bad_signature` | `blocked` (`png_bad_signature`) | `blocked` (`png_bad_signature`) | PASS |
| 5 | `png_one_byte` | `png` | `blocked` | `png_bad_signature` | `blocked` (`png_bad_signature`) | `blocked` (`png_bad_signature`) | PASS |
| 6 | `png_truncated_mid_chunk` | `png` | `blocked` | `png_truncated` | `blocked` (`png_truncated`) | `blocked` (`png_truncated`) | PASS |
| 7 | `png_truncated_missing_iend` | `png` | `blocked` | `png_truncated` | `blocked` (`png_truncated`) | `blocked` (`png_truncated`) | PASS |
| 8 | `png_truncated_huge_length` | `png` | `blocked` | `png_truncated` | `blocked` (`png_truncated`) | `blocked` (`png_truncated`) | PASS |
| 9 | `png_bad_ihdr_not_first` | `png` | `blocked` | `png_bad_ihdr` | `blocked` (`png_bad_ihdr`) | `blocked` (`png_bad_ihdr`) | PASS |
| 10 | `png_bad_ihdr_wrong_length` | `png` | `blocked` | `png_bad_ihdr` | `blocked` (`png_bad_ihdr`) | `blocked` (`png_bad_ihdr`) | PASS |
| 11 | `png_bad_ihdr_bad_color_depth` | `png` | `blocked` | `png_bad_ihdr` | `blocked` (`png_bad_ihdr`) | `blocked` (`png_bad_ihdr`) | PASS |
| 12 | `png_bad_ihdr_interlaced` | `png` | `blocked` | `png_bad_ihdr` | `blocked` (`png_bad_ihdr`) | `blocked` (`png_bad_ihdr`) | PASS |
| 13 | `png_bad_crc_flipped_byte` | `png` | `blocked` | `png_bad_crc` | `blocked` (`png_bad_crc`) | `blocked` (`png_bad_crc`) | PASS |
| 14 | `png_chunk_not_allowed_text` | `png` | `blocked` | `png_chunk_not_allowed` | `blocked` (`png_chunk_not_allowed`) | `blocked` (`png_chunk_not_allowed`) | PASS |
| 15 | `png_chunk_not_allowed_exif` | `png` | `blocked` | `png_chunk_not_allowed` | `blocked` (`png_chunk_not_allowed`) | `blocked` (`png_chunk_not_allowed`) | PASS |
| 16 | `png_animated_actl` | `png` | `blocked` | `png_animated` | `blocked` (`png_animated`) | `blocked` (`png_animated`) | PASS |
| 17 | `png_chunk_order_split_idat` | `png` | `blocked` | `png_chunk_order` | `blocked` (`png_chunk_order`) | `blocked` (`png_chunk_order`) | PASS |
| 18 | `png_chunk_order_plte_after_idat` | `png` | `blocked` | `png_chunk_order` | `blocked` (`png_chunk_order`) | `blocked` (`png_chunk_order`) | PASS |
| 19 | `png_chunk_order_chunk_after_iend` | `png` | `blocked` | `png_chunk_order` | `blocked` (`png_chunk_order`) | `blocked` (`png_chunk_order`) | PASS |
| 20 | `png_missing_idat` | `png` | `blocked` | `png_missing_idat` | `blocked` (`png_missing_idat`) | `blocked` (`png_missing_idat`) | PASS |
| 21 | `png_trailing_data_100` | `png` | `blocked` | `png_trailing_data` | `blocked` (`png_trailing_data`) | `blocked` (`png_trailing_data`) | PASS |
| 22 | `png_trailing_data_zip` | `png` | `blocked` | `png_trailing_data` | `blocked` (`png_trailing_data`) | `blocked` (`png_trailing_data`) | PASS |
| 23 | `png_dimensions_width_5000` | `png` | `blocked` | `png_dimensions` | `blocked` (`png_dimensions`) | `blocked` (`png_dimensions`) | PASS |
| 24 | `png_dimensions_zero` | `png` | `blocked` | `png_dimensions` | `blocked` (`png_dimensions`) | `blocked` (`png_dimensions`) | PASS |
| 25 | `png_dimensions_bomb_raw_size` | `png` | `blocked` | `png_dimensions` | `blocked` (`png_dimensions`) | `blocked` (`png_dimensions`) | PASS |
| 26 | `wav_valid_mono` | `wav` | `clean` | `-` | `clean` (`-`) | `clean` (`-`) | PASS |
| 27 | `wav_valid_stereo` | `wav` | `clean` | `-` | `clean` (`-`) | `clean` (`-`) | PASS |
| 28 | `wav_bad_header_not_riff` | `wav` | `blocked` | `wav_bad_header` | `blocked` (`wav_bad_header`) | `blocked` (`wav_bad_header`) | PASS |
| 29 | `wav_bad_header_not_wave` | `wav` | `blocked` | `wav_bad_header` | `blocked` (`wav_bad_header`) | `blocked` (`wav_bad_header`) | PASS |
| 30 | `wav_bad_header_too_short` | `wav` | `blocked` | `wav_bad_header` | `blocked` (`wav_bad_header`) | `blocked` (`wav_bad_header`) | PASS |
| 31 | `wav_empty` | `wav` | `blocked` | `wav_bad_header` | `blocked` (`wav_bad_header`) | `blocked` (`wav_bad_header`) | PASS |
| 32 | `wav_one_byte` | `wav` | `blocked` | `wav_bad_header` | `blocked` (`wav_bad_header`) | `blocked` (`wav_bad_header`) | PASS |
| 33 | `wav_riff_size_off_by_one` | `wav` | `blocked` | `wav_riff_size` | `blocked` (`wav_riff_size`) | `blocked` (`wav_riff_size`) | PASS |
| 34 | `wav_chunk_not_allowed_list_before_data` | `wav` | `blocked` | `wav_chunk_not_allowed` | `blocked` (`wav_chunk_not_allowed`) | `blocked` (`wav_chunk_not_allowed`) | PASS |
| 35 | `wav_chunk_not_allowed_list_after_data` | `wav` | `blocked` | `wav_chunk_not_allowed` | `blocked` (`wav_chunk_not_allowed`) | `blocked` (`wav_chunk_not_allowed`) | PASS |
| 36 | `wav_chunk_order_data_before_fmt` | `wav` | `blocked` | `wav_chunk_order` | `blocked` (`wav_chunk_order`) | `blocked` (`wav_chunk_order`) | PASS |
| 37 | `wav_bad_fmt_size_18` | `wav` | `blocked` | `wav_bad_fmt` | `blocked` (`wav_bad_fmt`) | `blocked` (`wav_bad_fmt`) | PASS |
| 38 | `wav_bad_fmt_channels_3` | `wav` | `blocked` | `wav_bad_fmt` | `blocked` (`wav_bad_fmt`) | `blocked` (`wav_bad_fmt`) | PASS |
| 39 | `wav_bad_fmt_inconsistent_block_align` | `wav` | `blocked` | `wav_bad_fmt` | `blocked` (`wav_bad_fmt`) | `blocked` (`wav_bad_fmt`) | PASS |
| 40 | `wav_not_pcm16_8bit` | `wav` | `blocked` | `wav_not_pcm16` | `blocked` (`wav_not_pcm16`) | `blocked` (`wav_not_pcm16`) | PASS |
| 41 | `wav_not_pcm16_24bit` | `wav` | `blocked` | `wav_not_pcm16` | `blocked` (`wav_not_pcm16`) | `blocked` (`wav_not_pcm16`) | PASS |
| 42 | `wav_not_pcm16_float` | `wav` | `blocked` | `wav_not_pcm16` | `blocked` (`wav_not_pcm16`) | `blocked` (`wav_not_pcm16`) | PASS |
| 43 | `wav_not_pcm16_compressed` | `wav` | `blocked` | `wav_not_pcm16` | `blocked` (`wav_not_pcm16`) | `blocked` (`wav_not_pcm16`) | PASS |
| 44 | `wav_not_pcm16_extensible` | `wav` | `blocked` | `wav_not_pcm16` | `blocked` (`wav_not_pcm16`) | `blocked` (`wav_not_pcm16`) | PASS |
| 45 | `wav_sample_rate_1` | `wav` | `blocked` | `wav_sample_rate` | `blocked` (`wav_sample_rate`) | `blocked` (`wav_sample_rate`) | PASS |
| 46 | `wav_sample_rate_too_high` | `wav` | `blocked` | `wav_sample_rate` | `blocked` (`wav_sample_rate`) | `blocked` (`wav_sample_rate`) | PASS |
| 47 | `wav_data_size_odd` | `wav` | `blocked` | `wav_data_size` | `blocked` (`wav_data_size`) | `blocked` (`wav_data_size`) | PASS |
| 48 | `wav_data_size_zero` | `wav` | `blocked` | `wav_data_size` | `blocked` (`wav_data_size`) | `blocked` (`wav_data_size`) | PASS |
| 49 | `wav_data_size_not_block_align_multiple` | `wav` | `blocked` | `wav_data_size` | `blocked` (`wav_data_size`) | `blocked` (`wav_data_size`) | PASS |
| 50 | `wav_trailing_data_100` | `wav` | `blocked` | `wav_trailing_data` | `blocked` (`wav_trailing_data`) | `blocked` (`wav_trailing_data`) | PASS |
| 51 | `wav_trailing_data_exe` | `wav` | `blocked` | `wav_trailing_data` | `blocked` (`wav_trailing_data`) | `blocked` (`wav_trailing_data`) | PASS |

All 51 vectors match between expected, Python (`scanner.py`), and JavaScript (`static/js/scanner.js`): **True**.
