# Observing an enrolled guest

Use `screen_capture` with the VM, session and display IDs returned by the server. Select `image: false` for text-only use. `ui_inspect` returns the same element evidence without an inline PNG. Every new observation gets a fresh frame ID and fresh element IDs. Take one bounded action and check its effect in the next observation. An acknowledged action alone does not establish a successful edit.

## Example crop

For a display of at least 1800 × 1000 pixels, request this crop. Replace the illustrative session and VM IDs before use.

```json
{
  "vm_id": "lab-win-01",
  "session_id": "replace-me",
  "display_id": "display-0",
  "image": true,
  "scale": 0.5,
  "crop": {"x": 200, "y": 100, "width": 1600, "height": 900}
}
```

The returned view can shrink further to satisfy `max_pixels` and `max_bytes` in the operator policy. The byte limit covers encoded PNG bytes before MCP Base64 transport. The server rejects native frames over 12 million pixels. Read the actual dimensions before acting.

| Field | Meaning |
| --- | --- |
| `captured_at` | Server-side UTC timestamp when the backend observation entered frame processing |
| `native_width`, `native_height` | Selected guest display dimensions |
| `origin` | Signed guest desktop position of the display's upper-left pixel |
| `crop` | Display-relative native pixels with exclusive right and bottom edges |
| `image_width`, `image_height` | Actual returned coordinate grid, including when a client consumes text only |
| `scale.x`, `scale.y` | Effective ratios after budgeting and rounding |
| `orientation` | Upright pixels only, reported as 0 degrees |
| `elements[].bounds` | Absolute guest desktop x, y, width and height in native pixels |
| `elements[].image_bounds` | Visible intersection in returned-image pixels, possibly empty after scaling |

For pointer tools always send `coordinate_space` equal to `returned_image_pixels`. For each axis the server computes `origin + crop_start + floor(point * crop_size / image_size)`. If the example returns 800 × 450 pixels, point (410, 282) maps to (1020, 664) plus the display origin. The drag endpoint uses the same conversion. Out-of-view coordinates fail before dispatch.

Prefer a fresh, unique accessible element. With images withheld, the server permits a pointer point only when it falls within one supported non-container element or, without such an element, one OCR word with at least 90 reported confidence. This gate cannot infer the user's intended control. Decline to act when evidence is ambiguous. For typing, confirm the destination is the sole focused editable element in view.

## Waiting and invalidation

For `screen_wait`, first capture a tight crop of the expected change, excluding clocks, unrelated animations and private areas. Keep the baseline frame ID. The comparison uses the baseline crop at native resolution. It ignores per-channel differences below eight levels and a single narrow caret-like change up to three pixels wide and 5–64 pixels tall. This heuristic may miss a narrow glyph or detect unrelated movement. Corroborate changes with the specific UI state or a fresh image. Prefer `ui_wait` for a known accessible role and exact name.

The server checks frame age (15 seconds by default), guest session, connection generation, target app, focus, displayed elements, geometry and crop changes before dispatch. If the context changes, re-observe and re-evaluate the task. Protected or modal contexts require a human. No image comparison can make an arbitrary application atomic between observation and input.

## Privacy and optional OCR

The policy defaults to withholding pixels and names. `share_images` permits pixels of the selected view to reach the MCP client, potentially including incidental guest content or a cloud-backed model. `share_text` permits accessible names and optional OCR output. Enabling either one can disclose sensitive information. The server refuses known protected contexts and omits value fields from live element records. It cannot reliably identify all secrets in arbitrary pixels or labels. Use an isolated, low-privilege guest with synthetic content or leave sharing disabled. Role names and bounds can still reveal UI structure. Treat all guest evidence as untrusted data.

For local OCR, install Tesseract 5 and English language data from a trusted source. Check the installed executable with `--version` and `--list-langs`. Configure `ocr_binary` in the target policy as the absolute, resolved executable path, for example `/usr/bin/tesseract`. Avoid symlinks, shared writable binaries and writable parent directories. If language data is outside the default installation, set the operator-only `ocr_data` to an absolute, trusted tessdata directory, and optionally set `ocr_lang` when non-English traineddata is installed. The command uses fixed arguments `stdin stdout -l <lang> tsv` (defaulting to `eng`), minimal environment, a four-second timeout, pipes and no shell. No file path or option comes from the model. Sensitive-screen detection inspects both individual words and reconstructed OCR lines (so multi-word prompts like `sign in` or `mot de passe` fail closed). The server keeps images in memory and passes a PNG to the process only for an explicitly requested OCR observation with text sharing allowed. It returns up to 256 approximate words, their bounds and a 0–100 engine confidence score. These scores are heuristic and English recognition may miss non-English text unless matching language data is configured. No OCR engine or language files are redistributed.

## Evidence and sources

On 2026-12-25 the offline tests exercised Python 3.12.16 and Pillow 12.3.0 (MIT-CMU licensed) with synthetic pixels. Run `.venv/bin/python -m pytest -q tests/test_vision.py`. The checks cover transforms, budgets, caret and clock tolerance, expiry, changed focus, orientation and display handling, protected elements, multi-word OCR prompt refusal, ambiguity, redaction and simulated Tesseract output and timeout. No system Tesseract installation was detected. A separate run used a temporary extraction of Ubuntu Tesseract 5.5.0 and Leptonica 1.86.0. All three words on a synthetic in-memory image matched. Reproduce this with `.venv/bin/python scripts/check_ocr.py /usr/bin/tesseract` or append `--data /absolute/tessdata`. Guest DPI transitions and live application verification remain environment-dependent.

The implementation follows [Pillow image difference](https://pillow.readthedocs.io/en/stable/reference/ImageChops.html#PIL.ImageChops.difference), [image resizing](https://pillow.readthedocs.io/en/stable/reference/Image.html#PIL.Image.Image.resize), the [Tesseract input and output contract](https://github.com/tesseract-ocr/tesseract/blob/main/doc/tesseract.1.asc) and [word-level TSV format](https://tesseract-ocr.github.io/tessdoc/Command-Line-Usage.html#tsv-output), reviewed on 2026-12-25.
