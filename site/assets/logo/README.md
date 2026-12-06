# pqcmap logo

The pqcmap logo is a crosshatched engraving of a tardigrade (water bear) in side view, facing right, with a ringed
mouth and clawed legs. Next to it stands the word `pqcmap`.

## Provenance

Illustration supplied by the project owner, WEBDEPLOY Srl, 2026-12-06. It replaces the earlier drawing. The master is `tardigrade-master.png`
(1536 x 1024, 8-bit grayscale, lossless, metadata stripped). Every other file is derived from it by cleaning,
cropping to the drawing (20 px margin), converting white to transparency, recolouring, tracing or silhouetting. The anatomy and the drawing itself
are unchanged.

## Wordmark

The word `pqcmap` is set in Libertinus Serif Semibold, licensed under the SIL Open Font License 1.1. The glyph outlines
were converted to SVG paths, so the SVG files need no font and no font file is in this repository.

## Files

| File | Use |
| --- | --- |
| `tardigrade-master.png` | Grayscale master of the illustration, on a white background. Start here for any new derivative. |
| `pqcmap-logo.png`, `pqcmap-logo.svg` | Mascot and wordmark, horizontal, in ink. The PNG is 1030 x 240 px (2x, shown at 515 x 120 px in the site header). The SVG embeds a raster copy of the mascot. |
| `pqcmap-mascot.png` | Mascot alone, in ink, on transparent, 413 x 240 px (2x). |
| `pqcmap-mascot.webp` | The same image as WebP. |
| `pqcmap-mascot-black.png` | The same image in pure black, for print and one-colour uses. |
| `pqcmap-mascot.svg` | Vector trace of the mascot in ink (potrace, about 440 KB). Use it where a vector is needed; for ordinary web use the PNG is much smaller. |
| `pqcmap-mono.png` | Mascot and wordmark in pure black on transparent. |
| `favicon.svg`, `favicon-16.png`, `favicon-32.png` | Solid silhouette of the tardigrade on a white tile, for 16 to 64 px. |
| `apple-touch-icon.png` | 180 x 180 px silhouette on white. |
| `og-image.png` | 1200 x 630 px social preview: engraving, wordmark and tagline on white. |

All transparent images are ink on alpha, made from the luminance of the drawing, so they have no white halo and work on
any light background.

## Palette

| Name | Hex | Used for |
| --- | --- | --- |
| Ink | `#15283c` | The engraving, the wordmark, text and borders |
| Black | `#000000` | One-colour and print versions only |
| White | `#ffffff` | Page, header band, favicon tile, social-image background |

## Clear space

Keep a margin around the logo equal to the height of the wordmark's `x` (the lowercase letter height), on every side.
Do not place other elements inside it.

## Size rules

- Logo with wordmark: at least 160 px wide on screen.
- Mascot alone: at least 64 px wide. The fine hatching does not survive below about 64 px.
- Below 64 px use the solid silhouette (`favicon.svg` and its PNGs), never a shrunken engraving.

## Usage

- Use the ink versions on light backgrounds. The ink outline disappears on dark ones.
- Do not stretch, rotate, recolour or add effects, and do not redraw the illustration.
- Alt text: "pqcmap logo: an engraving of a tardigrade".
