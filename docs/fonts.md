# Fonts

A program in the emulator sees the fonts of its emulation root, and it is told of them what GDI tells on Windows:
which fonts there are, which one it gets for a name, and how large each of them is. The rules below were measured on
Windows 11, with the fonts of a PC and with fonts made for the purpose. FreeType draws the letters.

## Where the fonts come from

- The font files that the registry of the root names (`HKLM\Software\Microsoft\Windows NT\CurrentVersion\Fonts`), in
  its order and after `marlett.ttf`, which Windows loads before all others. Files that the root lacks are passed over.
- Every other `.ttf`, `.ttc` and `.otf` file in `C:\Windows\Fonts`. On Windows a file that only lies there is no font
  yet. Here copying it into the root is enough. With `-p c:/windows/fonts C:/Windows/Fonts` a program has all the
  fonts of the host.
- What the program adds itself, from a file (`AddFontResourceEx`) or from its memory (`AddFontMemResourceEx`). A file
  is there until it has been removed as often as it was added.

`create-root.bat` copies the fonts that GDI falls back on and those that most programs ask for. In a root without any
font a built-in one of 8 by 8 pixels takes their place.

## The list of fonts

`EnumFonts`, `EnumFontFamilies` and `EnumFontFamiliesEx` list the fonts in the order in which they were loaded, those
that a program has added for itself last. The first style of a family is one that is neither bold nor italic, if there
is one.

- `EnumFontFamiliesEx` lists a font once for each of its character sets. They are the code pages that its table `OS/2`
  names, in an order of GDI's own. A font too old to name any has the sets whose letters it has. A font whose set the
  registry only links to it (`FontLink\SystemLink`) is listed for that set when a program asks for it.
- A program can ask for a family by its name in any language, for a single font by its full name, or by a name that
  stands for another one in the registry (`FontSubstitutes`). The entries carry the name that was asked for then.
- A font for the scripts of East Asia is listed once more with an `@` before its name.
- The numbers are those of the font at 32 pixels: GDI rounds the height of a line first, and all others follow from
  the rounded one.
- A font from memory and one that was added with `FR_NOT_ENUM` are not listed. The program gets them if it asks for
  their name.

## The font for a request

- The character set counts more than the name. A font that lacks the letters asked for is not taken, whatever it is
  called. Only `Symbol` and `MS Shell Dlg` are taken by their name alone.
- Of the fonts that have the name GDI takes the one with the nearest weight and slant, and of two that are equally
  near the one that was loaded first. The font is made bolder for a weight more than 150 above its own, and slanted if
  a slant is asked for that it does not have.
- If no font has the name, the pitch, the kind (`FF_ROMAN`, `FF_MODERN`...) and the character set decide: Arial, Times
  New Roman, Courier New or Consolas for western letters, Wingdings or Symbol for symbols, MS Gothic, SimSun and
  Leelawadee UI for Japanese, Chinese and Thai.
- `GetTextFace` gives the name in the spelling of the font if the program has asked for its family, and the one that
  was asked for if that is a full name or stands for another one.
- A letter that the font lacks comes from another font: from those that the registry links to it, or else from one
  that has it.

## The numbers of a font

- A line is as high as the font wants it on Windows (`usWinAscent` and `usWinDescent` of its table `OS/2`), and the
  room between two lines is what that leaves of the gap in `hhea`. FreeType has other numbers for fonts like Consolas.
  The greatest width is that of the box around all letters.
- A program that asks for the height of a line (a positive `lfHeight`), or for the width of the letters (`lfWidth`),
  gets a font of just that size, and seldom is it a whole number of pixels. A font with a table of heights for certain
  sizes (`VDMX`) has whole ones there: the first whose line has the height, or else the one before.
- A letter that is made bolder grows by a pixel to its right, by half a pixel more for every fifty of the size, and
  from there on to its top too; the next one is always a single pixel further away.
- The kind of a font (`tmPitchAndFamily`) comes from its PANOSE number, its range of characters from what it maps, and
  `GetOutlineTextMetrics` gives the numbers and the names that are in the file. `GetFontData` gives the file itself.
- The symbols of a font like Wingdings are found by the characters of the western code page, and they are always said
  to be all there.

## What is missing

- Windows has fonts made of pixels (Courier, Fixedsys, MS Sans Serif, MS Serif, Small Fonts, System, Terminal) and of
  single lines (Modern, Roman, Script). Here a font with outlines stands in for them: a program gets it under their
  name, for the character set that they have, and does not find them in the list.
- A font that holds a whole range of weights and widths (Bahnschrift, Cascadia, Segoe UI Variable, Sitka) is known by
  its default style alone. The others are neither listed nor chosen.
- The letters of a font with an `@` before its name are not turned on their side.
- A font that a program adds is there for that program only, even without `FR_PRIVATE`.
- `GetFontRealizationInfo` says of every font that it is one of pixels. For one with outlines DirectWrite would ask
  for the file next, by system calls that are not there.

## The code

All of it is in `src/emulators/windows-emulator/windowing/`:

| File | What it does |
|------|--------------|
| `gdi_font_catalog.cpp` | reads what the registry and the folder say of the fonts of a root |
| `gdi_font_description.cpp` | reads what a font says of itself: names, character sets, the numbers of the list |
| `gdi_font_tables.cpp` | reads single tables of a font as GDI reads them |
| `gdi_font_list.cpp` | makes the list of fonts |
| `gdi_font_choice.cpp` | takes the font for a request |
| `gdi_font_manager.cpp` | keeps the files that a program uses, gives a font its size and draws the letters |

The system calls are in `syscalls/gdi.cpp`. The tests build their fonts themselves
(`src/tests/windows-emulator-test/gdi_font_test_utils.hpp`) and hold the rules to what Windows answered.
