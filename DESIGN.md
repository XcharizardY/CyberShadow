---
name: CyberShadow
description: A permission-scoped, evidence-first knowledge workspace typeset as a living annotated manual, distilled to its essential parts.
colors:
  oxblood: "#7f0002"
  oxblood-hover: "#650002"
  oxblood-deep: "#4d0001"
  oxblood-on-dark: "#ff3b30"
  oxblood-hover-night: "#9a0a0c"
  oxblood-tint: "rgba(127, 0, 2, 0.055)"
  oxblood-tint-night: "rgba(190, 30, 34, 0.16)"
  oxblood-line-night: "rgba(255, 59, 48, 0.32)"
  graphite-rail: "#191c1a"
  sheet: "#fbfbf8"
  sheet-2: "#f4f5f0"
  sheet-3: "#eaede6"
  paper: "#f7f8f3"
  ground: "#e9ebe6"
  ink: "#191c1a"
  ink-soft: "#303531"
  muted: "#575e57"
  faint: "#636b63"
  border: "#d8dcd3"
  border-strong: "#bfc5ba"
  rule: "#e6e8e1"
  rail-ink: "#eef0ea"
  rail-faint: "#99a29a"
  rail-line: "#2c322d"
  folio: "#dfe2da"
  night-rail: "#0e1110"
  night-ground: "#0a0c0b"
  night-sheet: "#131614"
  night-sheet-2: "#191d19"
  night-sheet-3: "#212620"
  night-ink: "#ecefe9"
  night-ink-soft: "#d4dad2"
  night-muted: "#aab2a8"
  night-faint: "#899287"
  night-rail-faint: "#8a948b"
  night-folio: "#283028"
  night-border: "#2a3029"
  night-border-strong: "#475046"
  night-rule: "#232922"
  night-tab-active: "#1b211c"
  signal-green: "#1e6a45"
  signal-green-on-dark: "#77cd9a"
  caution-amber: "#855b06"
  caution-amber-on-dark: "#e6b95f"
typography:
  display:
    fontFamily: "Georgia, 'Iowan Old Style', 'Palatino Linotype', 'Times New Roman', serif"
    fontSize: "40px"
    fontWeight: 500
    lineHeight: 1.05
    letterSpacing: "-0.028em"
  headline:
    fontFamily: "Georgia, 'Iowan Old Style', 'Palatino Linotype', 'Times New Roman', serif"
    fontSize: "34px"
    fontWeight: 500
    lineHeight: 1.08
    letterSpacing: "-0.025em"
  title:
    fontFamily: "Georgia, 'Iowan Old Style', 'Palatino Linotype', 'Times New Roman', serif"
    fontSize: "24px"
    fontWeight: 500
    lineHeight: 1.2
    letterSpacing: "-0.018em"
  reading:
    fontFamily: "Georgia, 'Iowan Old Style', 'Palatino Linotype', 'Times New Roman', serif"
    fontSize: "16px"
    fontWeight: 400
    lineHeight: 1.75
    letterSpacing: "0em"
  body:
    fontFamily: "'Segoe UI Variable', 'Segoe UI', ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, Roboto, 'Helvetica Neue', Arial, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: "-0.006em"
  label:
    fontFamily: "'Segoe UI Variable', 'Segoe UI', ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, Roboto, 'Helvetica Neue', Arial, sans-serif"
    fontSize: "11px"
    fontWeight: 550
    lineHeight: 1.3
    letterSpacing: "0em"
  data:
    fontFamily: "ui-monospace, 'Cascadia Mono', 'Segoe UI Mono', Consolas, monospace"
    fontSize: "11px"
    fontWeight: 500
    lineHeight: 1.4
    letterSpacing: "0em"
rounded:
  sm: "2px"
  md: "3px"
  lg: "5px"
  xl: "6px"
  pill: "999px"
spacing:
  "2xs": "4px"
  xs: "8px"
  sm: "12px"
  md: "16px"
  lg: "24px"
  xl: "36px"
  page-block: "40px"
  page-inline: "48px"
components:
  button-primary:
    backgroundColor: "{colors.oxblood}"
    textColor: "#ffffff"
    typography: "{typography.label}"
    rounded: "{rounded.md}"
    padding: "0 14px"
    height: "36px"
  button-primary-hover:
    backgroundColor: "{colors.oxblood-hover}"
    textColor: "#ffffff"
  button-outline:
    backgroundColor: "{colors.sheet}"
    textColor: "{colors.ink}"
    typography: "{typography.label}"
    rounded: "{rounded.md}"
    padding: "0 14px"
    height: "36px"
  button-ghost:
    backgroundColor: "transparent"
    textColor: "{colors.muted}"
    typography: "{typography.label}"
    rounded: "{rounded.md}"
    padding: "0 10px"
    height: "36px"
  field-input:
    backgroundColor: "{colors.sheet}"
    textColor: "{colors.ink}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "9px 11px"
  tag-status:
    backgroundColor: "{colors.sheet-2}"
    textColor: "{colors.muted}"
    typography: "{typography.label}"
    rounded: "{rounded.md}"
    padding: "4px 8px"
  nav-item:
    backgroundColor: "transparent"
    textColor: "{colors.rail-ink}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "0 10px"
    height: "40px"
  nav-item-active-light:
    backgroundColor: "{colors.sheet}"
    textColor: "{colors.ink}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
  nav-item-active-dark:
    backgroundColor: "{colors.night-sheet-3}"
    textColor: "{colors.night-ink}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
  panel:
    backgroundColor: "transparent"
    textColor: "{colors.ink}"
    padding: "26px 0 8px"
  sources-card:
    backgroundColor: "{colors.sheet-2}"
    textColor: "{colors.ink}"
    rounded: "{rounded.xl}"
    padding: "24px"
---

# Design System: CyberShadow

## Overview

**Creative North Star: "The Annotated Manual, distilled"**

CyberShadow is a private reference manual that answers back. The workspace keeps the parts that carry meaning: a graphite rail, cool paper pages, a serif reading voice and one oxblood seal. Every answer is a typeset page and every claim can be traced to a permitted source. The edition furniture is gone: no numbered navigation, no folios, no stamps, no punched holes, no acetate leaf, no heavy structural rules. What remains is a calm, generously spaced manual that knows exactly which marks are evidence.

The same grammar serves employees and administrators. Employee surfaces stay calm and reading-first; administrative and security surfaces tighten into a precise console with denser rows, measurements and compact controls. Density changes by task, never by fashion, and neither audience gets a weaker version of the system. The visitor should recognize one product whether they are reading a policy answer or scanning firewall telemetry.

Depth is quiet. Surfaces sit flat and are separated by tone, a 1px hairline or a soft corner. Only the login sheet, the command palette, menus and the phone drawer lift off the page. Motion is short and mechanical, never cinematic. The world is built from local system fonts and drawn geometry, so it works offline and at phone width without losing its voice.

**Key Characteristics:**
- A 248px graphite rail, a 64px quiet topbar and a full-height paper sheet in both themes.
- Oxblood `#7F0002` as the sole identity, primary-action and data-mark color. Dark-theme accent text is a clear red (`#FF3B30`), never pink.
- Serif for reading, sans for controls, mono only for measurements and identifiers.
- Soft 3–6px corners on controls, composers, bounded cards and overlays; structural sections use 1px hairlines.
- Numbered claim and source circles as the only ordinal marks left in the manual.
- One signature effect: selecting a claim tints its row and marks the passage that proves it in the Sources card.
- A 340px Sources rail on desktop, a full-height reading page at 65ch, and a designed phone layout rather than a squeezed desktop.

## Colors

The palette is cool gray-green paper under graphite ink, with a single oxblood seal and two state-only signals.

### Primary
- **Oxblood**: the binding identity, primary-action and data-mark color. It fills the primary button, marks the active icon, numbers claims and sources, and carries the seal. Its rarity is what makes it read as a seal rather than a theme.
- **Pressed Oxblood**: the hover and pressed fill for primary actions. It is a darker material response, not a second hue.
- **Deep Oxblood**: the reserved deepest step for text on tinted oxblood grounds and for pressed destructive states.
- **Oxblood on Graphite**: the dark-theme text and mark tone. Oxblood itself is too dark to read on graphite, so the identity becomes a clear red `#FF3B30`. It stays red: no pastel, salmon or pink substitute.
- **Pressed Oxblood on Graphite**: the dark-theme fill for primary hover and pressed states. It lightens so the pressed response stays visible against a night sheet.
- **Oxblood Wash**: the 5.5% light-theme and 16% dark-theme tint behind an active claim, selected settings row and validation surface. It should never cover more than a small region.

### Secondary (state only)
- **Signal Green**: healthy, completed, current, permitted. It appears in status dots, tags and health lines only.
- **Signal Green on Graphite**: the dark-theme step, lightened for night sheet and rail. It is still state-only.

### Tertiary (state only)
- **Caution Amber**: warning, partial, superseded-but-readable, import attention. It appears in state tags and alert tops only.
- **Caution Amber on Graphite**: the dark-theme step, lightened for night sheet and rail. It is still state-only.

### Neutral
- **Graphite Rail**: the navigation rail and login cover in both themes. Light rail `#191C1A`; dark rail `#0E1110`. The chrome never turns into paper.
- **Sheet White**: the primary page surface and the topbar in light mode (`#FBFBF8`).
- **Tinted Sheet**: bands, hovered register rows, selected controls and quiet card grounds (`#F4F5F0`).
- **Manual Paper**: the soft page step used behind the shell and in reading regions (`#F7F8F3`).
- **Desk Ground**: the cool ground behind the sheet and around the login shell (`#E9EBE6`).
- **Graphite Ink**: primary text (`#191C1A`) and the darker end of the border family.
- **Soft Ink**: answer prose and long-form reading, slightly softer than headings and controls (`#303531`).
- **Muted Ink**: ledes, supporting copy, secondary labels and metadata that must remain comfortably readable (`#575E57`).
- **Faint Ink**: the lightest text permitted on paper: field labels, dates, counts and marginalia (`#636B63`). It clears 5:1 on the tinted sheet.
- **Hairline**, **Strong Hairline**, **Rule Mist**: the three border weights (`#D8DCD3`, `#BFC5BA`, `#E6E8E1`). Hairline separates regions, strong hairline bounds controls, rule mist draws internal register and list rules.
- **Rail Ink**, **Rail Faint**: primary and secondary text on graphite. Rail Faint is for group labels and identity, never for long copy.
- **Folio Gray**: the light watermark tone behind oversized marks (`#DFE2DA`). It is no longer used for page numerals.
- **Night Rail**, **Night Ground**, **Night Sheet**, **Night Sheet 2**, **Night Sheet 3**, **Night Border**, **Night Border Strong**, **Night Rule**: the dark-theme surface family. The ground goes near-black (`#0A0C0B`), the sheet becomes graphite (`#131614`), and the rail stays graphite (`#0E1110`). Borders and rules recede rather than brighten.
- **Night Ink**, **Night Ink Soft**, **Night Muted**, **Night Faint**: the dark-theme text family. Night Faint is `#899287` and sits at the contrast floor.

### Named Rules
**The One Seal Rule.** Oxblood is the only identity color. Use it for the seal, the active icon, primary actions, claim and source numbers and destructive states. Never use it as a page wash, a chart series or a decorative gradient.

**The Graphite Frame Rule.** Navigation chrome is graphite in both themes. Content is always paper (or night sheet). A light sidebar or a paper login cover is off-world.

**The Red Not Pink Rule.** On dark surfaces the accent text and line are red (`#FF3B30`, `#FF6B60` for destructive copy). Never shift the accent toward pink, salmon or pale oxblood to soften it. The login headline's emphasized phrase is red in both themes.

**The Signal Reserve Rule.** Green and amber communicate state only. They never become identity accents, section colors or illustration colors.

**The Contrast Floor Rule.** Faint Ink is the lightest text allowed on paper. Do not lighten it for elegance; it is already at the accessibility floor. On dark surfaces, Night Faint replaces it and Night Muted carries secondary copy.

## Typography

**Display Font:** Georgia (with Iowan Old Style, Palatino Linotype, Times New Roman, serif)
**Body Font:** Segoe UI Variable (with Segoe UI, system-ui, sans-serif)
**Label/Mono Font:** ui-monospace (with Cascadia Mono, Segoe UI Mono, Consolas, monospace)

**Character:** A reading serif with a quiet UI sans and a measurement mono. The serif gives answers and headings the authority of a printed manual; the sans keeps controls and forms out of the way; the mono makes counts, identifiers, dates and scores feel exact rather than decorative.

### Hierarchy
- **Display** (500, 38–40px, 1.05, -0.028em): page titles and the Ask title. The Ask title caps at 18ch so it breaks like a chapter opener. Login headings sit at 34–42px.
- **Headline** (500, 34px, 1.08, -0.025em): console titles for Security and Firewall. Panel and card headings use the same voice at 22–26px.
- **Title** (500, 22–24px, 1.2, -0.018em): panel heads, settings sections and source-card titles.
- **Reading** (400, 16px, 1.75, max 64ch): answer prose. Document excerpts use 14px/1.7. The serif is never used below 12px.
- **Body** (400, 13.5–14px, 1.5, -0.006em): shell copy, navigation and controls. Ledes are 14px/1.6 and cap at 72ch; console notes cap at 82ch.
- **Label** (550, 11px, 1.3, 0 tracking, sentence case): field labels, group labels, tags and control captions. Labels are never uppercase and never smaller than 10.5px.
- **Data** (500, 10–11px, mono, 0 tracking): dates, counts, scores, file metadata and table heads. Do not use mono for prose or labels.

### Named Rules
**The Reading Voice Rule.** If a person reads it as a sentence, set it in the serif. If they operate it, set it in the sans. If they measure or identify it, set it in the mono. Do not mix roles inside one phrase.

**The Sentence-Case Label Rule.** UI labels are sentence case with no tracking. Uppercase is reserved for acronyms and key names. Do not reach for small caps, stamps or tracked micro-type; that furniture has been removed.

**The Tabular Count Rule.** Stats, register numbers, scores and dates use tabular numerals. A count that shifts width while loading or updating is a defect.

## Layout

The shell is a 248px graphite rail, a 64px topbar and a paper content area with no inset frame. Content pages fill the available width up to 1400px, with 40px block and 48px inline padding. There are no centered card stacks and no decorative gutters.

Ask is the reference layout: a reading column plus a 340px Sources rail divided by a 1px hairline. The main column uses 44px top, 48px inline and 56px bottom padding. Security and Firewall reuse the console head and stack their working registers inside the same paper page. Documents is a full-width four-column register (Record / Access / Status / Actions). Settings is a 220px index beside a panel workspace; Chat is a 240px room list beside the message sheet; Assistant is a reading page with a 300px context rail.

The reading measure is 64–65ch for answers, 72ch for page ledes, 78ch for panel copy and 82ch for console notes. Wider is never better; the margin is where sources and metadata live.

Spacing follows a 4/6/8/10/12/16/18/24/30/36 rhythm. Page heads end with 30px of space. Panels use 26px top padding around a 1px top rule. Register rows use 20px vertical padding. The page is the scroll container; only the Sources rail, the command palette and true drawers scroll independently.

### Responsive Behavior
- **≤1360px**: register columns widen their record and access tracks and the gap tightens; Ask keeps its rail.
- **≤1180px**: the register drops to `1.6fr / 1fr / 104px / auto`; segmented tabs stay on one line.
- **≤1020px**: Ask becomes one column and Sources moves inline beneath the answer; the register header hides and rows become a stacked record with access, status and actions; Settings narrows to a 196px index, Chat to 200px, Assistant to one column.
- **≤860px**: the sidebar becomes a 288px drawer over a scrim; the topbar drops to 58px with an icon-only search; a fixed 64px bottom navigation carries five primary destinations plus More; content padding becomes `26px 20px 96px`.
- **≤640px**: page actions wrap with the search on its own line; the register's More panel becomes a fixed bottom sheet; Settings becomes one column; the login shell becomes a single sheet.

### Named Rules
**The Full-Bleed Page Rule.** Inside the shell, pages are full sheets that fill the content area. Do not float a page inside a padded card or center it in a decorative frame.

**The 65ch Rule.** Answer prose and document excerpts never exceed 65ch. Sources, metadata and quiet controls take the remaining width; text does not.

**The One Scroll Rule.** The page is the scroll container. Nested scrolling is reserved for the Sources rail, the command palette and drawers.

## Elevation & Depth

The system is flat by default. Surfaces do not lift: they are separated by paper tone, 1px hairlines and soft corners. Selecting a row changes its tint, not its elevation. Depth is reserved for the login sheet, overlays, menus and drawers.

### Shadow Vocabulary
- **Hairline shadow** (`0 1px 2px rgba(24, 28, 24, 0.04)`): a quiet edge under a small control; barely visible.
- **Resting shadow** (`0 2px 6px rgba(24, 28, 24, 0.06)`): the default lift for a menu or popover.
- **Sheet shadow** (`0 18px 44px rgba(24, 28, 24, 0.12)`): the login sheet and the largest bounded surface.
- **Overlay shadow** (`0 32px 84px rgba(24, 28, 24, 0.22)`): the command palette and dialogs above the page.
- **Drawer shadow** (`12px 0 48px rgba(0, 0, 0, 0.4)`): the phone navigation drawer.
- In dark mode the same roles deepen: the login sheet uses `0 20px 48px rgba(0, 0, 0, 0.5)` and overlays use `0 36px 90px rgba(0, 0, 0, 0.64)`.

### Named Rules
**The Flat-By-Default Rule.** Surfaces are flat at rest. Shadows appear only as a response to state (hover, overlay, drag) or as the single lift of the login sheet.

**The One Lift Rule.** Only the login sheet, the command palette, menus and the phone drawer get a shadow. Panels, stats, registers and source cards never float.

**The No Theatre Rule.** Do not reintroduce torn edges, punched holes, rotated stamps, acetate overlays or heavy double rules. Separation comes from tone and hairlines, not costume.

## Shapes

Structure is drawn with hairlines and soft containers. The default corner is 3px; 5px is used for bounded cards, composers and panels with a fill; 6px is reserved for the login sheet, the command palette and large empty states. Pills are reserved for status chips that must read as a single token, never for primary controls.

Recurring geometry:
- **Numbered circles**: claim and source numbers are 24px circles with a 1px hairline and oxblood text. The active claim fills its circle with oxblood.
- **Segmented tabs**: 40px tall, transparent, with a 2px oxblood underline on the active tab. No filled capsules.
- **Source rows**: a 24px numbered circle, filename, score and excerpt, separated by 1px Rule Mist. The selected source marks its passage with an oxblood-tinted `mark`.
- **Status dots**: 7px circles, the only other circles in the system.

### The Mark
The CyberShadow lock mark is supplied artwork, not a drawn glyph. Its own palette is charcoal `#3A3D40`, oxblood `#7A0F14`, paper `#F2EFE8`, trace gray `#8A8D90` and trace-on-paper `#5B5F63`; these are asset values, not product tokens, and the artwork is integrated unchanged.

- **Size floor**: 16px. Never render the mark below 16px.
- **Detail ladder**: 16/24/32px use the silhouette only (32px keeps a shadow); 64px adds traces; the master (≥128px) adds the seal dot. The seal dot is master-only.
- **Contrast ladder**: on charcoal the 16px keyhole becomes a paper cutout with no red, because oxblood on charcoal is 1.01:1. From 24px up, a paper rim carries the oxblood body.
- **In-product sizes**: 32px inverse artwork in the sidebar rail, 48px inverse artwork on the login cover. Both surfaces are graphite in either theme, so the inverse piece is used year-round.
- **Favicon / app icon**: the master PNG plus the 32px SVG. The master is the only place the seal dot appears.

### Named Rules
**The Quiet Corner Rule.** Corners are 3px on controls, 5px on cards and 6px on the login sheet and palette. Never use large SaaS radii or fully rounded primary controls.

**The No Edition Furniture Rule.** No folios, stamps, punched holes, acetate leaves, numbered navigation or 2px section rules. Numbered claim and source circles are the only ordinal marks allowed.

**The Mark Rule.** Use the supplied lock artwork at its intended size and tone. Never recolor it to the product oxblood, redraw the keyhole, or render the seal dot below master size.

## Components

### Buttons
- **Shape:** 3px corners, 36px tall, 14px inline padding. Label is 13px/550 sans, sentence case, no tracking.
- **Primary:** oxblood fill, white text, oxblood border. Hover shifts to Pressed Oxblood. This is the only filled button in the system.
- **Outline:** sheet fill with a Strong Hairline border and Graphite Ink text. Hover darkens the border to ink and fills with Tinted Sheet.
- **Ghost:** no border, Muted Ink text. Hover adds a Hairline border and Tinted Sheet fill. Used for row actions and quiet dismissals.
- **Danger:** text-only oxblood; hover adds an oxblood wash and line. A destructive action arms before it commits.
- **Small:** 30px tall, 12.5px label, for dense registers and source actions.
- **Icon buttons:** 32px square, 3px radius, transparent until hover. Focus uses the global 2px oxblood outline (red on graphite) at 2px offset.

### Chips and Tags
- **Style:** 3px radius, 11px/550 sans, sentence case, `4px 8px` padding. The default tag is a neutral Tinted Sheet with Muted Ink text.
- **States:** healthy tags use Signal Green with a green-tinted ground; warning tags use Caution Amber; error/denied tags use oxblood with a wash. Tags never dominate a row.
- **Selection:** segmented controls use an oxblood underline, never a filled capsule or a pill.

### Cards and Containers
- **Bounded cards** (composers, login, source rail, upload panel, empty states, chat shell) use a 1px Hairline border, 5–6px radius, a sheet or tinted-sheet fill and no shadow.
- **Open sections** (`panel`) are ruled: a 1px Hairline top border, transparent fill, 26px top padding. No shadow, no heavy ink rule.
- **Panel head:** 32px tinted icon tile at left, serif 24px title, 13.5px Muted Ink copy capped at 78ch.
- **Stat strips:** 1px Hairline top and bottom rules, columns divided by 1px Hairlines, 32px serif numbers with tabular figures. No boxes, no fills.
- **Register:** 1px Hairline top rule, 11px sans column heads, 20px rows, 1px Hairline separators, no hover fill. The record name is 13px/600 sans with a metadata line for folder, type and date; the status is a tinted tag; actions are Open plus a More disclosure.
- **Login sheet:** 1px Hairline border, 8px radius, sheet shadow, split reading cover and access card. The cover is graphite; the card has a 1px left divider and boxed fields.

### Inputs and Fields
- **Style:** 3px radius, 1px Strong Hairline border, sheet fill, 13.5px sans, `9px 11px` padding. Placeholder is Faint Ink.
- **Focus:** 1px oxblood border plus a 3px Oxblood Wash ring. Never remove the ring; it is the keyboard's location.
- **Login and search:** boxed fields, never underline-only. Login fields are 44px tall; the topbar search is a bordered 280px command button with the shortcut in Faint Ink.
- **Error / disabled:** errors use an oxblood top rule and wash on an alert band, not a red border around every field. Disabled controls keep their shape; primary actions drop to Tinted Sheet with Faint Ink.

### Navigation
- **Rail:** 248px graphite, 24px top padding, brand block at the top, three sentence-case groups below, identity at the foot. Items are 40px tall, 13px sans, with an 18px icon column. Navigation icons are outlined at rest and filled for the active item; the solid is the same drawing, so selection changes weight, not silhouette. Active items become a paper tab in light mode and a quiet `#212620` tab in dark mode, with an oxblood icon. No numbers, no locator, no edition marks.
- **Topbar:** 64px Sheet White with a 1px Hairline bottom. Search sits at the left; theme and connection status sit at the right. There is no locator strip and no workspace footer.
- **Mobile:** at ≤860px the rail becomes a 288px drawer over a scrim, the topbar drops to 58px, the search becomes an icon with the accessible name preserved, and a fixed 64px bottom navigation carries five destinations plus More.
- **Settings:** a quiet index, not a card menu. Each row is a 3px-radius item with an 18px icon, a 13px sans label and an 11.5px faint description. The active row is an oxblood wash with oxblood text.

### Signature: Claim Ledger and Sources
- **Claims:** each substantive answer claim is a row with a 24px numbered circle. The row is separated by a 1px Rule Mist line. The active claim gets an oxblood wash and a 2px inset oxblood mark; its number fills oxblood.
- **Sources card:** a 340px bounded card in the right rail, titled Sources, with a short context line and numbered source rows. Each row carries filename, match score, excerpt and an Open source action. The selected source marks its matching passage in the document view with an oxblood-tinted `mark`.
- **Phone behavior:** below 1020px the rail disappears and the same source list renders inline beneath the answer. The evidence never leaves the reading column.

### Signature: Console Head
- **Shape:** a 34px serif title, an optional kicker chip, a 13.5px note capped at 82ch, and a 1px Hairline bottom rule. Segmented tabs sit below the lede on their own line and span the content width.
- **Tabs:** 40px tall, 13px sans sentence case, 2px transparent bottom border; the active tab turns oxblood with a 2px oxblood underline. This is the shared grammar for Security and Firewall and keeps them inside the manual rather than turning them into a separate dashboard.

## Do's and Don'ts

### Do:
- **Do** start every page with a serif title and a short lede; close the header with generous space, not a heavy rule.
- **Do** use Oxblood for one job per region: the seal, the primary action, the active icon, the active claim, or a source number. Let the rest of the page be ink and paper.
- **Do** keep answers at 65ch and put sources and metadata in the 340px rail.
- **Do** draw separation with 1px hairlines, paper tone and 3–5px corners before considering a shadow.
- **Do** use the Sources card for citation: filename, score, excerpt, audience and an open action, tied to a numbered claim.
- **Do** use the supplied mark at 32px in the rail and 48px on login, with inverse artwork on graphite in both themes.
- **Do** preserve the 16px mark floor, the size ladder, and the master-only seal dot.
- **Do** design empty, loading, error, denied and overlong states as quiet parts of the page, not as afterthoughts.
- **Do** keep both themes on the same grammar: graphite chrome, paper content, oxblood seal, red accent text on graphite.

### Don't:
- **Don't** reintroduce folios, stamps, punched holes, acetate leaves, numbered navigation or heavy double rules; the edition furniture is gone.
- **Don't** use oxblood as a background wash across a page, a chart series, an illustration tint or a decorative gradient.
- **Don't** shift the dark-theme accent toward pink, salmon or pale oxblood. Accent text on graphite is red.
- **Don't** use green or amber as identity accents; they are state colors only.
- **Don't** lighten Faint Ink below its contrast floor, and don't set body copy in Faint Ink.
- **Don't** set labels in uppercase small caps or track body copy.
- **Don't** replace the serif reading voice with the UI sans for answers, questions or document names.
- **Don't** render the logo below 16px, recolor it to the product oxblood, show the seal dot below master size, or use the master artwork in the 32px rail slot.
- **Don't** make the sidebar light, the login cover paper, or the topbar a different material; the graphite frame is constant.
- **Don't** turn Security or Firewall into a generic dashboard of shadowed stat cards; they are indexed consoles inside the same manual.
