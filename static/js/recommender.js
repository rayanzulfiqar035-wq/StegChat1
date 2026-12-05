/** Local advisory selector. No message content or carrier files are transmitted. */
const integer = (n, min = 0) => Number.isSafeInteger(n) && n >= min;
const fits = (id, label, capacity, bytes, available, note) => ({
  id, label, capacity, available, compatible: capacity !== null && bytes <= capacity,
  note,
});

export function recommend({ bytes, units, image, audio, text, available = {},
  preferred = "any", imageLimit = 3145728, audioLimit = 10485760,
  textLimit = 16384 } = {}) {
  if (!integer(bytes, 1) || !integer(units, 1) || units > 2000 || bytes < units || bytes > units * 3)
    throw new Error("Enter a valid UTF-8 message size and 1–2000 UTF-16 code units.");
  const options = [];
  const imageValid = image && integer(image.width, 256) && image.width <= 4096
    && integer(image.height, 256) && image.height <= 4096 && image.opaque === true;
  const imageCapacity = imageValid ? Math.floor(image.width * image.height * 3 * 0.5 / 8) - 32 : null;
  options.push(fits("image", "PNG image", imageCapacity, bytes, available.image === true,
    imageValid ? "Opaque PNG; final encoded file must fit the " + imageLimit + " byte server limit."
      : "Requires an opaque PNG, 256–4096 pixels on each side."));
  const audioValid = audio && integer(audio.samples, 32) && integer(audio.fileBytes, 44)
    && audio.samples <= Math.floor((audio.fileBytes - 44) / 2) && audio.fileBytes <= audioLimit
    && audio.pcm16 === true;
  options.push(fits("audio", "Audio / voice (WAV)", audioValid ? Math.max(0, Math.floor(audio.samples * 0.1 / 8) - 32) : null,
    bytes, available.audio === true, audioValid ? "16-bit PCM WAV; voice recordings must be converted to this format."
      : "Requires 16-bit PCM WAV and a file within the audio upload limit."));
  const textValid = text && integer(text.coverUnits, 1) && text.coverUnits <= 2000
    && text.hasJoiners === false && text.nonBlank === true;
  // Conservative outer-envelope bound: base64 expansion + room for signed metadata.
  const textCapacity = textValid ? Math.max(0, Math.min(
    Math.floor((2000 - text.coverUnits) / 8) - 104,
    Math.floor((Math.floor((textLimit - 512) / 4) * 3 - 16 - 3 * text.coverUnits) / 24) - 104
  )) : null;
  options.push(fits("text", "Text carrier", textCapacity, bytes, available.text === true,
    textValid ? "Zero-width text frame; capacity includes encryption and an estimated outer envelope."
      : "Requires nonblank cover text without U+200C or U+200D."));
  options.push(fits("encrypted", "Encrypted chat (no carrier)", Math.max(0, Math.floor((textLimit - 512) / 4) * 3 - 16),
    bytes, true, "Fallback: encrypted messaging without steganography."));
  for (const [id, label] of [["video", "Video"], ["document", "Document / other file"]])
    options.push(fits(id, label, null, bytes, false, "Not implemented in the repository."));
  const rank = (o) => o.compatible && o.available ? (o.id === "encrypted" ? 2 : 0)
    : o.compatible ? 1 : 3;
  options.sort((a, b) => rank(a) - rank(b) ||
    Number(b.id === preferred) - Number(a.id === preferred));
  return { best: options.find(o => o.compatible && o.available) ?? null, options };
}
