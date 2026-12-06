/**
 * Client-side encrypted image attachment pipelines (Step 14 Part C).
 *
 * // SECURITY:
 * - Never trust filenames or browser-reported file.type; detect PNG/JPEG from magic bytes only.
 * - Scan raw input bytes BEFORE calling createImageBitmap (blocks decompression bombs and bad containers).
 * - Re-encode via Canvas to drop EXIF/GPS, comments, smuggled chunks, and trailing bytes.
 * - Receiver scans decrypted bytes with scanAttachment BEFORE creating any Blob, object URL, <img>, or download link.
 * - Decrypted attachment bytes live only in memory and are never persisted to IndexedDB/localStorage/sessionStorage.
 */

import {
  scanPng,
  scanJpeg,
  scanAttachment,
  ATTACH_IMAGE_MAX_EDGE,
  ATTACH_IMAGE_JPEG_QUALITY,
  ATTACH_INPUT_MAX_BYTES,
  DEFAULT_MAX_IMAGE_DIM,
  DEFAULT_MAX_IMAGE_PIXELS,
} from "./scanner.js";

const PNG_MAGIC = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const DEFAULT_MAX_ATTACH_IMAGE_BYTES = 3145728;
const MAX_SHRINK_RETRIES = 3;
const activeObjectUrls = new Set();

function trackObjectUrl(blob) {
  const url = URL.createObjectURL(blob);
  activeObjectUrls.add(url);
  return url;
}

function revokeTrackedUrl(url) {
  if (!url) return;
  URL.revokeObjectURL(url);
  activeObjectUrls.delete(url);
}

/**
 * Revoke all tracked attachment object URLs (e.g. on pagehide).
 */
export function revokeAllAttachmentUrls() {
  for (const url of activeObjectUrls) {
    URL.revokeObjectURL(url);
  }
  activeObjectUrls.clear();
}

/**
 * Detect PNG or JPEG solely from leading magic bytes.
 *
 * @param {Uint8Array} bytes
 * @returns {{ mime: "image/png" | "image/jpeg" } | null}
 */
export function detectImageFormat(bytes) {
  if (!(bytes instanceof Uint8Array)) return null;
  if (bytes.byteLength >= 8 && PNG_MAGIC.every((b, idx) => bytes[idx] === b)) {
    return { mime: "image/png" };
  }
  if (bytes.byteLength >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return { mime: "image/jpeg" };
  }
  return null;
}

function canvasHasTransparency(ctx, width, height) {
  const { data } = ctx.getImageData(0, 0, width, height);
  for (let i = 3; i < data.length; i += 4) {
    if (data[i] < 255) return true;
  }
  return false;
}

function canvasToBlob(canvas, mime, quality) {
  return new Promise((resolve, reject) => {
    canvas.toBlob(
      (blob) => {
        if (blob) resolve(blob);
        else reject(new Error("Could not encode image."));
      },
      mime,
      quality
    );
  });
}

function drawResized(bitmap, width, height) {
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("Canvas context unavailable.");
  ctx.drawImage(bitmap, 0, 0, width, height);
  return { canvas, ctx };
}

/**
 * Sender image pipeline (Step 14 Part C):
 * 1. Read bytes and enforce 25 MiB input cap.
 * 2. Detect PNG/JPEG by magic bytes and scan raw input BEFORE createImageBitmap.
 * 3. Decode with createImageBitmap(blob, { imageOrientation: "from-image" }).
 * 4. Downscale longest edge to <= 1600 px.
 * 5. Re-encode via canvas.toBlob (PNG if transparent PNG, else JPEG 0.85), shrinking by 25% up to 3 times if > limit.
 * 6. Self-test output bytes with scanAttachment.
 *
 * @param {File} file
 * @param {object} [options]
 * @returns {Promise<{ bytes: Uint8Array, blob: Blob, mime: string, width: number, height: number }>}
 */
export async function prepareImageAttachment(
  file,
  {
    maxInputBytes = ATTACH_INPUT_MAX_BYTES,
    maxOutputBytes = DEFAULT_MAX_ATTACH_IMAGE_BYTES,
    maxEdge = ATTACH_IMAGE_MAX_EDGE,
    jpegQuality = ATTACH_IMAGE_JPEG_QUALITY,
    maxDim = DEFAULT_MAX_IMAGE_DIM,
    maxPixels = DEFAULT_MAX_IMAGE_PIXELS,
  } = {}
) {
  if (!file || typeof file.arrayBuffer !== "function") {
    throw new Error("Choose a PNG or JPEG image file.");
  }
  if (typeof file.size === "number" && file.size > maxInputBytes) {
    throw new Error("Image exceeds the 25 MiB upload limit.");
  }

  const rawBytes = new Uint8Array(await file.arrayBuffer());
  if (rawBytes.byteLength === 0) {
    throw new Error("Selected file is empty.");
  }
  if (rawBytes.byteLength > maxInputBytes) {
    throw new Error("Image exceeds the 25 MiB upload limit.");
  }

  // SECURITY: format comes strictly from magic bytes, never file.name or file.type.
  const detected = detectImageFormat(rawBytes);
  if (!detected) {
    throw new Error("Blocked unsupported image format (attach_unsupported_type). Only PNG and JPEG are allowed.");
  }

  // SECURITY: validate container structure and dimension caps BEFORE createImageBitmap
  // so decompression bombs, animated PNGs, EXIF/COM/trailing data, etc. never reach the decoder.
  let rawScan;
  try {
    rawScan = detected.mime === "image/png"
      ? scanPng(rawBytes, { maxDim, maxPixels })
      // SECURITY: allow at most one Exif\0\0 APP1 on sender raw input so phone
      // orientation is applied by createImageBitmap before Canvas drops EXIF/GPS.
      : scanJpeg(rawBytes, { maxDim, maxPixels, allowInputExif: true });
  } catch {
    rawScan = { verdict: "blocked", codes: ["scan_error"] };
  }
  if (rawScan.verdict !== "clean") {
    throw new Error(`Blocked unsafe image (${rawScan.codes.join(", ")}).`);
  }

  const inputBlob = new Blob([rawBytes], { type: detected.mime });
  const bitmap = await createImageBitmap(inputBlob, { imageOrientation: "from-image" });

  let outBytes = null;
  let outMime = null;
  let targetWidth = 0;
  let targetHeight = 0;

  try {
    if (!bitmap.width || !bitmap.height) {
      throw new Error("Invalid image dimensions.");
    }
    const longest = Math.max(bitmap.width, bitmap.height);
    const scale = longest > maxEdge ? maxEdge / longest : 1;
    targetWidth = Math.max(1, Math.round(bitmap.width * scale));
    targetHeight = Math.max(1, Math.round(bitmap.height * scale));

    let { canvas, ctx } = drawResized(bitmap, targetWidth, targetHeight);
    const keepPng = detected.mime === "image/png" && canvasHasTransparency(ctx, targetWidth, targetHeight);
    const encodeMime = keepPng ? "image/png" : "image/jpeg";
    const quality = encodeMime === "image/jpeg" ? jpegQuality : undefined;

    let encodedBlob = await canvasToBlob(canvas, encodeMime, quality);
    for (let attempt = 0; attempt < MAX_SHRINK_RETRIES && encodedBlob.size > maxOutputBytes; attempt++) {
      targetWidth = Math.max(1, Math.round(targetWidth * 0.75));
      targetHeight = Math.max(1, Math.round(targetHeight * 0.75));
      ({ canvas } = drawResized(bitmap, targetWidth, targetHeight));
      encodedBlob = await canvasToBlob(canvas, encodeMime, quality);
    }

    if (encodedBlob.size > maxOutputBytes) {
      throw new Error("Cleaned image exceeds the 3 MiB attachment limit.");
    }

    outBytes = new Uint8Array(await encodedBlob.arrayBuffer());
    // SECURITY: self-test the re-encoded bytes before allowing preview or send.
    let selfScan;
    try {
      selfScan = scanAttachment(outBytes, "attach_image", { maxDim, maxPixels });
    } catch {
      selfScan = { verdict: "blocked", codes: ["scan_error"], mime: null };
    }
    if (selfScan.verdict !== "clean" || !selfScan.mime) {
      throw new Error(`Cleaned image failed safety check (${selfScan.codes.join(", ")}).`);
    }
    outMime = selfScan.mime;
  } finally {
    if (typeof bitmap.close === "function") bitmap.close();
  }

  return {
    bytes: outBytes,
    blob: new Blob([outBytes], { type: outMime }),
    mime: outMime,
    width: targetWidth,
    height: targetHeight,
  };
}

/**
 * Receiver attachment gate: run scanAttachment on decrypted bytes BEFORE
 * creating any Blob, object URL, <img>, or download link.
 *
 * @param {Uint8Array} plainBytes
 * @param {string} kind
 * @param {object} [options]
 * @returns {{ kind: string, blob: Blob, mime: string, codes: string[] }}
 */
export function validateReceivedAttachment(
  plainBytes,
  kind,
  { maxDim = DEFAULT_MAX_IMAGE_DIM, maxPixels = DEFAULT_MAX_IMAGE_PIXELS } = {}
) {
  // SECURITY: receiver is the authoritative gate; fail closed on any scanner error.
  let scan;
  try {
    scan = scanAttachment(plainBytes, kind, { maxDim, maxPixels });
  } catch {
    scan = { verdict: "blocked", codes: ["scan_error"], mime: null };
  }
  if (scan?.verdict !== "clean" || !scan.mime) {
    const error = new Error("unsafe file");
    error.code = "unsafe_file";
    throw error;
  }
  // SECURITY: MIME type comes strictly from the byte scan, never from the sender.
  const blob = new Blob([plainBytes], { type: scan.mime });
  return { kind, blob, mime: scan.mime, codes: scan.codes };
}

/**
 * Build the DOM media block for a verified image attachment bubble.
 * Uses DOM APIs (createElement/textContent) only and revokes the object URL on removal.
 *
 * @param {object} params
 * @param {Blob} params.blob
 * @param {string} params.mime
 * @param {number} params.ts
 * @param {() => void} [params.onRemove]
 * @returns {{ element: HTMLElement, revoke: () => void }}
 */
export function createAttachmentMediaElement({ blob, mime, ts, onRemove }) {
  const mediaContainer = document.createElement("div");
  mediaContainer.className = "message-media";

  const objectUrl = trackObjectUrl(blob);
  const ext = mime === "image/png" ? "png" : "jpg";
  const safeTs = Number.isSafeInteger(ts) && ts > 0 ? ts : Date.now();

  const imgEl = document.createElement("img");
  imgEl.className = "message-image";
  imgEl.alt = "Encrypted image attachment";
  imgEl.src = objectUrl;

  const actions = document.createElement("div");
  actions.className = "message-media-actions";

  const downloadLink = document.createElement("a");
  downloadLink.className = "btn btn--ghost btn--small download-link";
  downloadLink.href = objectUrl;
  downloadLink.download = `image-${safeTs}.${ext}`;
  downloadLink.textContent = "Download image";

  const removeBtn = document.createElement("button");
  removeBtn.type = "button";
  removeBtn.className = "btn btn--ghost btn--small remove-attachment-btn";
  removeBtn.textContent = "Remove";

  const revoke = () => revokeTrackedUrl(objectUrl);
  removeBtn.addEventListener("click", () => {
    revoke();
    if (typeof onRemove === "function") onRemove();
  });

  actions.append(downloadLink, removeBtn);
  mediaContainer.append(imgEl, actions);
  return { element: mediaContainer, revoke };
}

/**
 * Wire the paperclip picker and cleaned-image preview UI in ordinary chat.
 *
 * @param {object} params
 * @param {HTMLElement} params.chatPanel
 * @param {(staged: { bytes: Uint8Array, blob: Blob, mime: string }) => Promise<boolean>} params.onSendAttachment
 * @param {() => void} params.onStateChange
 * @param {(text: string, type?: string) => void} params.setStatus
 */
export function createImageAttachmentComposer({ chatPanel, onSendAttachment, onStateChange, setStatus }) {
  const attachBtn = document.getElementById("attach-image-btn");
  const attachInput = document.getElementById("attach-image-input");
  const previewBox = document.getElementById("attach-preview");
  const previewImg = document.getElementById("attach-preview-img");
  const previewInfo = document.getElementById("attach-preview-info");
  const sendAttachBtn = document.getElementById("attach-send-btn");
  const removeAttachBtn = document.getElementById("attach-remove-btn");

  if (!attachBtn || !attachInput || !previewBox || !previewImg || !sendAttachBtn || !removeAttachBtn) {
    return null;
  }

  const maxOutputBytes = Number(chatPanel.dataset.maxAttachImageBytes || DEFAULT_MAX_ATTACH_IMAGE_BYTES);
  const maxDim = Number(chatPanel.dataset.scanMaxImageDim || DEFAULT_MAX_IMAGE_DIM);
  const maxPixels = Number(chatPanel.dataset.scanMaxImagePixels || DEFAULT_MAX_IMAGE_PIXELS);

  let staged = null;
  let previewUrl = null;
  let loading = false;
  let requestCounter = 0;

  const clearPreview = () => {
    ++requestCounter;
    staged = null;
    loading = false;
    if (previewUrl) {
      revokeTrackedUrl(previewUrl);
      previewUrl = null;
    }
    previewImg.removeAttribute("src");
    if (previewInfo) previewInfo.textContent = "";
    previewBox.classList.add("is-hidden");
    attachInput.value = "";
    sendAttachBtn.disabled = true;
    onStateChange();
  };

  attachBtn.addEventListener("click", () => {
    if (!loading) attachInput.click();
  });

  attachInput.addEventListener("change", async () => {
    const file = attachInput.files?.[0];
    if (!file) {
      clearPreview();
      return;
    }
    const requestId = ++requestCounter;
    if (previewUrl) {
      revokeTrackedUrl(previewUrl);
      previewUrl = null;
    }
    previewImg.removeAttribute("src");
    previewBox.classList.add("is-hidden");
    staged = null;
    loading = true;
    sendAttachBtn.disabled = true;
    onStateChange();
    setStatus("Scanning and cleaning image...");

    try {
      const prepared = await prepareImageAttachment(file, {
        maxOutputBytes,
        maxDim,
        maxPixels,
      });
      if (requestId !== requestCounter) return;
      staged = prepared;
      previewUrl = trackObjectUrl(prepared.blob);
      previewImg.src = previewUrl;
      if (previewInfo) {
        const formatLabel = prepared.mime === "image/png" ? "PNG" : "JPEG";
        previewInfo.textContent = `${formatLabel} • ${prepared.width}×${prepared.height} • ${(prepared.bytes.byteLength / 1024).toFixed(1)} KB (metadata stripped)`;
      }
      previewBox.classList.remove("is-hidden");
      setStatus("Image cleaned and ready to send.");
    } catch (error) {
      if (requestId !== requestCounter) return;
      staged = null;
      attachInput.value = "";
      previewBox.classList.add("is-hidden");
      setStatus(error?.message || "Could not prepare image attachment.", "error");
    } finally {
      if (requestId === requestCounter) {
        loading = false;
        onStateChange();
      }
    }
  });

  removeAttachBtn.addEventListener("click", () => {
    clearPreview();
    setStatus("Image attachment removed.");
  });

  sendAttachBtn.addEventListener("click", async () => {
    if (!staged || loading) return;
    const toSend = staged;
    sendAttachBtn.disabled = true;
    try {
      const sent = await onSendAttachment(toSend);
      if (sent && staged === toSend) {
        clearPreview();
      }
    } finally {
      onStateChange();
    }
  });

  window.addEventListener("pagehide", (event) => {
    if (!event.persisted) revokeAllAttachmentUrls();
  });

  return {
    hasStaged: () => staged !== null,
    isLoading: () => loading,
    syncReady: (canSend) => {
      sendAttachBtn.disabled = !staged || loading || !canSend;
      attachBtn.disabled = loading;
    },
    clear: clearPreview,
  };
}
