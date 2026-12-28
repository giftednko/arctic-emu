# The window of an emulated program

A program that opens a window in the emulator gets a window on the host. The window shows what the program
draws, and the mouse and the keyboard of the host reach the program through it:

```
arctic.exe -e <root> -p c:\program.exe C:\path\on\the\host\program.exe c:\program.exe
```

Each top-level window of the program is one host window, titled `Arctic - <the program's title>`. Moving the
pointer, the buttons, the wheel, keys and typed characters, closing, moving and resizing the window are handed to
the program as the window messages Windows would send it. Ctrl+Alt+Shift+S asks the emulator for a snapshot and
is not handed on. A program without a window gets none, and runs as before.

A host window takes the keyboard when it opens, as the window of any program does. With the environment variable
`SDL_VIDEODRIVER=dummy` the program's windows are not shown at all, which is the way to run a program that opens
windows unattended.

## Building it

The host window is drawn with SDL3, which is the submodule `deps/SDL`. It is built in when the submodule is
there and `SOGEN_ENABLE_SDL3` is on, which it is by default:

```
git submodule update --init --depth 1 deps/SDL
cmake -S . -B build -DSOGEN_ENABLE_SDL3=ON
```

Without SDL3 the emulator has no host window: a program's windows exist for the program and nobody sees them.
The tests never open a host window; they give the emulator a backend of their own.

## What is the emulator's and what is the host's

The host window only shows pixels and reports input (`src/emulators/windows-emulator/ui_backends/sdl_ui_backend.cpp`,
behind `ui_backend` in `src/core/emulator-platform/platform/ui_backend.hpp`). The windows, their messages and the
drawing are the emulator's USER and GDI (`syscalls/user.cpp`, `syscalls/gdi.cpp`), run by the program's own
`user32.dll` and `gdi32.dll`. `docs/windows-ui-emulation.md` has the history of that emulation and what it lacks:
the clipping region a program selects into a DC is taken and has no effect, and only a part of the controls and of
the drawing calls is there. A program that needs what is missing stops with the name of the system call in the log.

Text is drawn by FreeType with the fonts of the emulation root (`C:\Windows\Fonts`, and those its registry names)
and with those a program has loaded from its own memory (`AddFontMemResourceEx`): the font the program has selected,
or the one nearest to it. In a root without fonts a built-in one of 8 by 8 pixels takes their place.

What a program is told of a font is what GDI says of it, by rules that were measured on Windows 11 and hold there for
all 145 outline fonts of a PC (`windowing/gdi_font_tables.cpp` reads the tables of a font,
`windowing/gdi_font_manager.cpp` gives it a size):

- A line is as high as the font wants it on Windows (`usWinAscent` and `usWinDescent` of its table `OS/2`), and the
  room between two lines is what that leaves of the gap in `hhea`. FreeType has other numbers for fonts like Consolas.
  The greatest width is that of the box around all letters.
- A program that asks for the height of a line (a positive `lfHeight`), or for the width of the letters (`lfWidth`),
  gets a font of just that size, and seldom is it a whole number of pixels. A font with a table of heights for certain
  sizes (`VDMX`) has whole ones there: the first whose line has the height, or else the one before.
- A regular font is made bolder for a weight that is more than 150 above its own. A letter grows by a pixel to its
  right, by half a pixel more for every fifty of the size, and from there on to its top too; the next one is always a
  single pixel further away. Where the family has a bold font, that one takes over at a weight of 612.
- The kind of a font (`tmPitchAndFamily`) comes from its PANOSE number, its range of characters from what it maps, and
  `GetOutlineTextMetrics` gives the numbers and the names that are in the file.

A top-level window and its children share one surface. What a window draws stays inside it and inside the windows it
lies in, off its children if it has `WS_CLIPCHILDREN`, and off the siblings in front of it if it has
`WS_CLIPSIBLINGS`. Three more rules keep the picture right:

- A window is shown to the host when its paint is over. What a program has drawn between `BeginPaint` and
  `EndPaint`, of the window or of one of its children, is a part of the picture, and the host would show it for
  as long as the emulated program takes to draw the rest.
- What a window's children show is kept while the window draws and put back when it has drawn: for a paint
  (`BeginPaint` to `EndPaint`), and from `GetDC` to `ReleaseDC` for a window with `WS_CLIPCHILDREN`. On Windows the
  children of a window that paints over them paint again after it.
- Invalidating a window invalidates its children where they lie in what is invalidated, unless the window has
  `WS_CLIPCHILDREN`, as `InvalidateRect` and `RedrawWindow` do on Windows (`RDW_NOCHILDREN` and `RDW_ALLCHILDREN`
  are honoured).

## Windows presented through Vulkan

A program that renders with Direct3D or Vulkan presents its window through a Vulkan surface of the GPU bridge
(`docs/gpu-paravirtualization.md`), which the backend makes on the host window.

A host window gets its renderer - the thing that shows the pixels of the emulated GDI - when pixels are first
presented into it, not when it is made. A window the program presents only through Vulkan therefore never has
one, and stays the host window it is. Once a window has a Vulkan surface, what the program draws into it by
other means is not shown.

Where pixels were presented into a window before the program made a Vulkan surface on it, the host window is
made again for the surface: on Windows a renderer that has presented binds the window to a swap chain, and the
window goes on showing that swap chain's last picture whatever a Vulkan surface presents. The new host window is
where the old one was and as large, and is shown if the program has its window shown - not if the old host window
happened to be, which somebody outside the emulator may have changed. It takes the keyboard only if the old one
had it, stands where the old one stood among the windows of the desktop (on Windows), and keeps the pointer if
the old one kept it.

## Trying it

`window-sample.exe` (`src/samples/window-sample`) is a window to try this with: the left button marks a point,
the right button picks the next colour, the wheel sizes the marks, typed characters are shown, a button clears
the marks and Esc quits. It prints every input it is handed as a line that begins with `EVENT`.

`WindowSampleTest` in `windows-emulator-test` runs it without a host window: a backend of the test hands the
program clicks, the wheel, a key and a character, and holds the pictures the program shows to what the clicks
must have drawn, pixel by pixel - and no picture may be one in which the window has painted over its button. It
runs the sample with and without `WS_CLIPCHILDREN`. With the environment variable `ARCTIC_UI_DUMP` set to a
directory, the test writes every picture there as a BMP file, which is how to look at what a program shows
without opening a window.

`SdlUiBackendTest` holds the SDL backend itself to the rules for windows presented through Vulkan, by asking SDL
what became of the backend's windows. One test runs with SDL's `dummy` video driver. The two that need a Vulkan
surface run with SDL's `offscreen` driver where the host's Vulkan has surfaces without a window
(`VK_EXT_headless_surface`); where it has not they are skipped, unless the environment variable
`ARCTIC_TEST_HOST_WINDOWS` is set: then they open windows of the host, off the screen and never activated.
