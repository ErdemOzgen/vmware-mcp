"""Optional Tesseract check against a known in-memory synthetic image."""

import argparse

from PIL import Image, ImageDraw, ImageFont

from vmcontrol.errors import Fault
from vmcontrol.vision import encode, ocr


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--data")
    args = parser.parse_args()
    image = Image.new("RGB", (900, 150), "white")
    ImageDraw.Draw(image).text(
        (25, 35), "amber apple camera", fill="black", font=ImageFont.load_default(size=60)
    )
    try:
        words = ocr(args.binary, encode(image), *image.size, args.data)
    except Fault as exc:
        parser.exit(2, f"{exc.message}\n")
    if [w["text"] for w in words] != ["amber", "apple", "camera"]:
        parser.exit(1, "OCR sample did not match. Check the engine and English data.\n")
    print("PASS local OCR on synthetic pixels. Confidence scores", [w["confidence"] for w in words])


if __name__ == "__main__":
    main()
