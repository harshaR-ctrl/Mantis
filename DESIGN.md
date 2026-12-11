---
name: MANTIS
description: Post-quantum delegated payment authority, printed like security paper.
colors:
  paper: "#e9efe4"
  paper-note: "#f2f6ee"
  paper-inset: "#dde6d6"
  paper-well: "#f8fbf5"
  paper-field: "#fbfdf9"
  rule: "#b9c7b4"
  note-green: "#1f4d3d"
  note-green-light: "#2e6a55"
  intaglio: "#20262b"
  intaglio-soft: "#4f5d56"
  bronze: "#8a6a24"
  ink-good: "#0f6b2a"
  ink-warning: "#8a5300"
  ink-warning-fill: "#c98a00"
  ink-serious: "#a3461b"
  ink-critical: "#b3261e"
  ink-neutral: "#7b877f"
  engraving-classic: "#8f9b93"
typography:
  wordmark:
    fontFamily: "Libre Franklin, system-ui, sans-serif"
    fontSize: "21px"
    fontWeight: 900
    letterSpacing: "0.3em"
  figure:
    fontFamily: "Libre Franklin, system-ui, sans-serif"
    fontSize: "30px"
    fontWeight: 800
    letterSpacing: "-0.01em"
  headline:
    fontFamily: "Libre Franklin, system-ui, sans-serif"
    fontSize: "19px"
    fontWeight: 800
    letterSpacing: "-0.01em"
  title:
    fontFamily: "Libre Franklin, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 700
  body:
    fontFamily: "Libre Franklin, system-ui, sans-serif"
    fontSize: "15px"
    fontWeight: 400
    lineHeight: 1.5
  table:
    fontFamily: "Libre Franklin, system-ui, sans-serif"
    fontSize: "13.5px"
    fontWeight: 400
  label:
    fontFamily: "Libre Franklin, system-ui, sans-serif"
    fontSize: "12px"
    fontWeight: 700
    letterSpacing: "0.04em"
  stamp:
    fontFamily: "Libre Franklin, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 800
    letterSpacing: "0.18em"
  mono:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "12.5px"
    fontWeight: 400
  serial-line:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "13px"
    fontWeight: 400
    letterSpacing: "0.12em"
  microprint:
    fontFamily: "JetBrains Mono, ui-monospace, Consolas, monospace"
    fontSize: "7px"
    fontWeight: 400
    letterSpacing: "0.22em"
rounded:
  hairline: "3px"
  chip: "4px"
  inner: "10px"
  node: "12px"
  note: "18px"
  pill: "999px"
spacing:
  xs: "6px"
  sm: "10px"
  md: "16px"
  lg: "24px"
  xl: "32px"
components:
  note-panel:
    backgroundColor: "{colors.paper-note}"
    textColor: "{colors.intaglio}"
    rounded: "{rounded.note}"
    padding: "22px 24px"
  button:
    backgroundColor: "{colors.paper-note}"
    textColor: "{colors.intaglio}"
    rounded: "{rounded.pill}"
    padding: "8px 16px"
    height: "40px"
  button-hover:
    backgroundColor: "{colors.paper-inset}"
  button-primary:
    backgroundColor: "{colors.note-green}"
    textColor: "{colors.paper}"
    rounded: "{rounded.pill}"
    padding: "8px 16px"
    height: "40px"
  button-primary-hover:
    backgroundColor: "{colors.note-green-light}"
  tab:
    backgroundColor: "transparent"
    textColor: "{colors.note-green}"
    rounded: "{rounded.pill}"
    padding: "8px 16px"
  tab-active:
    backgroundColor: "{colors.note-green}"
    textColor: "{colors.paper}"
  input:
    backgroundColor: "{colors.paper-field}"
    textColor: "{colors.intaglio}"
    rounded: "{rounded.inner}"
    padding: "9px 14px"
    height: "44px"
  pill:
    backgroundColor: "{colors.paper-note}"
    textColor: "{colors.intaglio}"
    rounded: "{rounded.pill}"
    padding: "4px 11px"
  tag:
    backgroundColor: "{colors.paper-inset}"
    textColor: "{colors.intaglio}"
    rounded: "{rounded.pill}"
    padding: "1px 8px 1px 4px"
  stamp:
    textColor: "{colors.ink-good}"
    typography: "{typography.stamp}"
    rounded: "{rounded.pill}"
    padding: "7px 16px"
  inset-well:
    backgroundColor: "{colors.paper-well}"
    rounded: "{rounded.inner}"
    padding: "14px 16px"
  feed-item-selected:
    backgroundColor: "{colors.paper-field}"
    rounded: "{rounded.inner}"
    padding: "10px 12px"
  table-header:
    backgroundColor: "{colors.paper-note}"
    textColor: "{colors.intaglio-soft}"
    typography: "{typography.label}"
    padding: "9px 10px"
---

# Design System: MANTIS

## Overview
**Creative North Star: "The Security Note"**

MANTIS is printed like security paper: authority you cannot forge, so every proof reads as a numbered impression on a note. The ground is pale mint security paper, structure is engraved in deep note-green ink, text is intaglio near-black, and every serial number and microprint line is struck in bronze. Linework is real geometry: guilloche rosettes and border bands are computed hypotrochoids and phase-shifted sine interlaces rendered as SVG, never raster texture.

The world deliberately refuses the dark neon security console the category ships. It is not a SOC or threat tool, not a hacker terminal, and not a generic SaaS admin. It is light, calm and legible at a live-demo pace: measured facts first, then the verdict as a stamped impression.

**Key Characteristics:**
- Mint paper ground with note panels framed by a double rule (solid green frame, paper gap, hairline outer rule).
- Guilloche rosette and guilloche border band as the only ornament, at low opacity, aria-hidden.
- Bronze monospace for serial numbers, hashes-as-serials and microprint; never for prose.
- Status is always an ink color plus a circular icon plus a word.
- Verdicts are rendered as a rotated rubber stamp, the one place uppercase letterspacing is used.
- Pill-shaped controls; generous note radius; tabular numerals for every measurement.

## Colors
A single-ink banknote palette: one green for structure, one near-black for text, one bronze for numbering, and light-ground status inks.

### Primary
- **Note Green** (#1f4d3d): Structure and primary action: note frames, headings, the masthead double rule, active tab, primary button, guilloche linework, engraving bars, focus rings.
- **Note Green Light** (#2e6a55): Hover for primary controls and hover border for secondary buttons; hash text.

### Secondary
- **Bronze** (#8a6a24): Serial numbers (`№ XXXX XXXX XXXX`), the masthead serial line, transaction ids and microprint. Text-safe on paper.

### Neutral
- **Security Paper** (#e9efe4): Page ground.
- **Note Paper** (#f2f6ee): Note panel fill, secondary button fill, sticky table header.
- **Inset Paper** (#dde6d6): Hover fill, tags, engraving troughs, reason chips.
- **Well Paper** (#f8fbf5): Inset wells: KEM node boxes, signed-bytes block, callouts, React Flow canvas.
- **Field Paper** (#fbfdf9): Text inputs, command lines, selected feed item.
- **Rule** (#b9c7b4): Hairlines, table borders, outer frame rule.
- **Intaglio** (#20262b): Body text.
- **Intaglio Soft** (#4f5d56): Secondary text, table headers, metadata.

### Status inks
- **Good** (#0f6b2a): Allowed / Verified. **Warning** (#8a5300 text, #c98a00 icon fill): Needs review. **Serious** (#a3461b): Revoked. **Critical** (#b3261e): Blocked / Rejected / tampered rows. **Neutral** (#7b877f): Not applicable, outlined icon.

### Named Rules
**The Three Inks Rule.** Structure is note green, text is intaglio, numbering is bronze; a fourth hue appears only as a status ink.

**The Icon-and-Word Rule.** Every status ink is paired with its circular status icon and a label; color never carries a verdict alone.

## Typography
**Body and Display Font:** Libre Franklin (self-hosted variable woff2, 100 to 900), fallback system-ui. A sturdy grotesque that holds both the heavy wordmark and dense tables.
**Mono Font:** JetBrains Mono (self-hosted, 100 to 800), fallback ui-monospace, Consolas. Used for code, bytes, serials and microprint.

### Hierarchy
- **Wordmark** (900, 21px, 0.3em tracking): "MANTIS" in note green, masthead only.
- **Figure** (800, 30px; slip figure 26px): Large amounts and measured sizes on slips; unit suffix drops to 18px or 15px at 600 in intaglio soft.
- **Headline** (800, 19px, -0.01em, balanced wrap): Note titles (h2) in note green.
- **Title** (700, 14px; 15px in proof steps): Sub-heads (h3) in note green.
- **Body** (400, 15px/1.5, pretty wrap): Prose and takeaways, max 62ch.
- **Table** (13.5px): Tables, key-value lists, serial lists.
- **Label** (700, 12px, 0.04em): Table headers in intaglio soft.
- **Mono** (12.5px): Code and signed bytes; serial line 13px at 0.12em in bronze.
- **Microprint** (7px mono, 0.22em, bronze, 85% opacity): Decorative, aria-hidden algorithm band under the masthead.

**The Tabular Rule.** Every measured number (bytes, microseconds, sequence) uses tabular numerals and right alignment in tables.

## Layout
- Content column max 1640px, padded 24px 32px 48px; 20px gap between notes.
- Overview: two columns, fluid comparison note plus a 400px right column (latest request stamp, signatures, session); single column below 1180px.
- Live proof: 400px feed column plus fluid proof; collapses below 1100px with the proof first.
- Playground: fluid note plus 400px simulator note; inner grid of two equal slips collapsing below 900px.
- Comparison rows: 250px name, fluid engraving bar, 96px value, 150px time; below 760px the bar wraps to its own line and time hides.
- Sticky masthead with 92% paper and 8px blur. Below 760px tabs wrap to a full-width row, serial line and pills hide.
- Spacing rhythm observed: 6, 10, 16, 24, 32px.

## Elevation & Depth
Flat paper with printed frames, not lifted cards. Depth comes from rules and one soft ambient shadow on notes.

**Shadow Vocabulary**
- Note frame: `0 1px 0 var(--paper-2), 0 0 0 5px var(--paper), 0 0 0 6px var(--rule), 0 10px 24px -14px rgba(31,77,61,0.35)`; draws the paper gap and outer hairline of the double-rule frame plus a faint green ambient.
- Stamp inner rule: `inset 0 0 0 3px var(--paper-2), inset 0 0 0 4px currentColor`; second ring inside the stamp border.
- Requester node ring: `0 0 0 3px var(--paper-2), 0 0 0 5px var(--note)`.
- Bad tag: `inset 0 0 0 1px var(--critical)`.

**The Double-Rule Rule.** Framing is drawn as rules (2px green frame, paper gap, 1px hairline; masthead `3px double`), never as heavy drop shadows.

## Shapes
- Notes 18px; inner wells, inputs, feed items 10px; graph nodes 12px; engraving bars 3px; source chips 4px; reason chips 6px.
- Controls, pills, tags and the stamp are full pills (999px). Step numbers and status icons are circles.
- Engraving: bars and KEM arrows fill with `repeating-linear-gradient(90deg, note 0 2px, transparent 2px 4px)`, a hatched intaglio line; classical rows hatch in #8f9b93.
- Revoked graph nodes switch to a dashed critical border.

## Components
### Note panel
The note: Note Paper fill, 2px note-green frame, 18px radius, the double-rule shadow, 22px 24px padding (16px on mobile). Header row `.note-head` pairs h2 with metadata, baseline-aligned.

### Guilloche (signature)
Rosette: three families of rotated hypotrochoids (30, 26, 18 copies), 0.55px note-green strokes at 0.22 opacity, placed off the comparison note's right edge and masked to fade left. Border band: seven phase-shifted sine lines tiled in a 48 by 14px SVG (14px rotated for verticals), inset 8px inside the comparison note (6px and 7px band on mobile). Both aria-hidden and pointer-events none.

### Microprint
A 7px bronze mono band repeating the algorithm names (ML-DSA-65 FIPS 204, ML-KEM-768 FIPS 203, SHA3-256 FIPS 202, AES-256-GCM), under the masthead with a hairline rule. Not selectable, aria-hidden.

### Stamp
Verdict impression: full pill, 2px currentColor border with inner ring, 800 weight, 14px uppercase, 0.18em tracking, rotated -3deg, status icon at 18px. Tones: good "Verified", warning "Review", critical "Rejected", serious "Revoked".

### Serial numbers
SHA3 digests shown as `№ XXXX XXXX XXXX` in bronze mono with 0.06em tracking; transaction ids in `.serialno` (12.5px, 0.04em). Masthead serial line 13px at 0.12em.

### Status
16px circular icon (filled ink circle, white 1.8px glyph: check, x, alert, minus) plus a 600-weight label in the matching ink. Warning icon uses #c98a00 fill with dark glyph; neutral is outlined.

### Buttons
Pill, Note Paper fill, rule border, 600 weight, 40px min height. Hover: inset paper fill and note-green-light border. Active: scale 0.97. Focus: 2px note-green outline offset 2px. Disabled: 55% opacity, progress cursor. Primary: note-green fill with paper text, hover note-green-light. Copy: 30px height, 12px, soft text. Follow toggle: 32px, pulse dot, turns good-ink when on.

### Tabs
Transparent pill buttons in note-green text; active tab fills note green with paper text. Four tabs: Overview, Live proof, Playground, Audit chain.

### Inputs
Field Paper fill, rule border, 10px radius, 9px 14px padding, 44px min height, note-green focus outline.

### Tables
Full-width collapsed, 13.5px, 9px 10px cells, rule bottom borders, sticky Note Paper header in 12px label style. Numeric cells right-aligned tabular. Tampered rows tint `rgba(179,38,30,0.07)`; dim rows soft text. On mobile the denominations table restacks into labelled blocks.

### Feed items
Full-width transparent buttons, 10px radius, title plus crypto tags on the left, outcome (icon plus word) and time on the right. Hover inset paper; selected Field Paper with note-green border. Terminal source chip in note green on 12% green tint.

### Proof steps
Ordered list of steps separated by hairlines, 18px vertical padding; each h3 led by a 24px circular step number with 1.5px note-green border.

### KEM flow
Five-column flow: Well Paper node boxes alternating with hatched arrows labelled above in 12px note-green 600; stacks to one column below 900px.

### Playground slips
`.slip.inset`: Well Paper, rule border, 10px radius, 16px padding, no shadow. Key-value list (`max-content 1fr`), verdicts separated by a top hairline.

### Pills and tags
Pill: Note Paper, rule border, 12.5px; alert variant critical border and text. Tag: inset paper, 12px; bad variant critical inset ring; dim variant soft text.

### Live indicator
8px good-ink dot pulsing a 9px ring every 2s; label turns good when live, critical when offline.

## Do's and Don'ts
### Do:
- **Do** frame every top-level panel as a note: 2px #1f4d3d frame, 18px radius, paper gap and #b9c7b4 hairline.
- **Do** print serials, hashes and ids in bronze (#8a6a24) JetBrains Mono.
- **Do** pair every status ink with its circular icon and a word.
- **Do** keep guilloche linework at low opacity (0.22 rosette, 0.55 band) and aria-hidden.
- **Do** use tabular numerals for every byte count and timing.
- **Do** honor reduced motion: all animation off, transitions 0ms.

### Don't:
- **Don't** use a dark or neon console look, terminal green-on-black, or SOC threat styling.
- **Don't** use bronze for prose or headings; it is the numbering ink.
- **Don't** use uppercase letterspaced text outside the stamp and wordmark.
- **Don't** add raster or bitmap textures for security-print effects; linework is computed SVG or hatched repeating gradients.
- **Don't** signal a verdict by color alone.
