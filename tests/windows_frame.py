"""Measure stock frames on an unlocked Windows 11 desktop (native validation unverified).

Run `py tests/windows_frame.py > frames.jsonl` at each desktop scale, e.g.
100%, 125%, 150%, 175%, 200%. Use --x and --y for another monitor (physical
screen coordinates). Optional --capture DIR needs Pillow and saves actual
screen crops, including anything behind transparent edges or over the window.
Keep the mouse and other windows clear. No input is injected.
"""
import argparse
import ctypes as c
from ctypes import wintypes as w
import json
from pathlib import Path
import sys
import time


# name, style, extended style
cases = [
    ('overlapped', 0xcf0000, 0),
    ('fixed', 0xc80000, 0),
    ('tool', 0x80c80000, 0x80),
    ('modal', 0x80c80000, 1),
    ('client-edge', 0xcf0000, 0x200),
    ('no-menu', 0xc40000, 0),
    ('sizing-only', 0x80040000, 0),
    ('popup', 0x80000000, 0),
    ('scrollbars', 0xff0000, 0),
    ('menu', 0xcf0000, 0),
    ('region', 0xcf0000, 0),
]


def api(lib, name, result, *args):
    fn = getattr(lib, name)
    fn.argtypes = args
    fn.restype = result
    return fn


def checked(result):
    if not result:
        raise c.WinError(c.get_last_error())
    return result


def rect(r):
    return [r.left, r.top, r.right, r.bottom]


def measure(args):
    if args.capture:
        from PIL import ImageGrab
        args.capture.mkdir(parents=True, exist_ok=True)
    u = c.WinDLL('user32', use_last_error=True)
    dwm = c.WinDLL('dwmapi', use_last_error=True)
    kernel = c.WinDLL('kernel32', use_last_error=True)
    ptr, hwnd, uint, integer = c.c_void_p, w.HWND, w.UINT, c.c_int
    checked(api(u, 'SetThreadDpiAwarenessContext', ptr, ptr)(-4))  # PMv2
    instance = checked(api(kernel, 'GetModuleHandleW', ptr, w.LPCWSTR)(None))

    class WindowClass(c.Structure):
        _fields_ = [('style', uint), ('proc', ptr), ('classExtra', integer),
                    ('windowExtra', integer), ('instance', ptr), ('icon', ptr),
                    ('cursor', ptr), ('brush', ptr), ('menu', ptr), ('name', w.LPCWSTR)]

    class WindowInfo(c.Structure):
        _fields_ = [('size', uint), ('window', w.RECT), ('client', w.RECT), ('style', uint),
                    ('exstyle', uint), ('status', uint), ('border_x', uint), ('border_y', uint),
                    ('atom', w.WORD), ('version', w.WORD)]

    class Placement(c.Structure):
        _fields_ = [('size', uint), ('flags', uint), ('show', uint), ('minimum', w.POINT),
                    ('maximum', w.POINT), ('normal', w.RECT)]

    wc = WindowClass(proc=c.cast(u.DefWindowProcW, ptr), instance=instance,
                     brush=6, name='NtemuNativeFrame')  # COLOR_WINDOW + 1
    checked(api(u, 'RegisterClassW', w.WORD, ptr)(c.byref(wc)))
    create = api(u, 'CreateWindowExW', hwnd, uint, w.LPCWSTR, w.LPCWSTR, uint,
                 integer, integer, integer, integer, hwnd, ptr, ptr, ptr)
    destroy = api(u, 'DestroyWindow', w.BOOL, hwnd)
    show = api(u, 'ShowWindow', w.BOOL, hwnd, integer)
    window_rect = api(u, 'GetWindowRect', w.BOOL, hwnd, ptr)
    client_rect = api(u, 'GetClientRect', w.BOOL, hwnd, ptr)
    to_screen = api(u, 'ClientToScreen', w.BOOL, hwnd, ptr)
    get_info = api(u, 'GetWindowInfo', w.BOOL, hwnd, ptr)
    placement = api(u, 'GetWindowPlacement', w.BOOL, hwnd, ptr)
    menu = api(u, 'CreateMenu', ptr)
    append = api(u, 'AppendMenuW', w.BOOL, ptr, uint, c.c_size_t, w.LPCWSTR)
    set_menu = api(u, 'SetMenu', w.BOOL, hwnd, ptr)
    region = api(c.WinDLL('gdi32'), 'CreateRectRgn', ptr, integer, integer, integer, integer)
    set_region = api(u, 'SetWindowRgn', integer, hwnd, ptr, w.BOOL)
    dpi_for = api(u, 'GetDpiForWindow', uint, hwnd)
    metric = api(u, 'GetSystemMetricsForDpi', integer, integer, uint)
    style_for = api(u, 'GetWindowLongW', uint, hwnd, integer)
    foreground = api(u, 'GetForegroundWindow', hwnd)
    zoomed = api(u, 'IsZoomed', w.BOOL, hwnd)
    send = api(u, 'SendMessageW', c.c_ssize_t, hwnd, uint, c.c_size_t, c.c_ssize_t)
    attribute = api(dwm, 'DwmGetWindowAttribute', c.c_long, hwnd, uint, ptr, uint)
    flush = api(dwm, 'DwmFlush', c.c_long)
    peek = api(u, 'PeekMessageW', w.BOOL, ptr, hwnd, uint, uint, uint)
    dispatch = api(u, 'DispatchMessageW', c.c_ssize_t, ptr)

    def sample(h, name):
        msg = w.MSG()
        until = time.monotonic() + 0.5
        while time.monotonic() < until:
            while peek(c.byref(msg), None, 0, 0, 1):
                dispatch(c.byref(msg))
            time.sleep(0.01)
        hr = flush()
        outer, client, origin = w.RECT(), w.RECT(), w.POINT()
        checked(window_rect(h, c.byref(outer)))
        checked(client_rect(h, c.byref(client)))
        checked(to_screen(h, c.byref(origin)))
        info, place = WindowInfo(size=c.sizeof(WindowInfo)), Placement(size=c.sizeof(Placement))
        checked(get_info(h, c.byref(info)))
        checked(placement(h, c.byref(place)))
        dpi = checked(dpi_for(h))
        x, y = outer.left, outer.top
        width, height = outer.right - x, outer.bottom - y
        top = origin.y - y
        attrs = {}
        for key, number, kind in [('nc_rendering', 1, uint), ('caption_buttons', 5, w.RECT),
                                  ('extended_bounds', 9, w.RECT), ('cloaked', 14, uint),
                                  ('dark', 20, uint), ('corner_preference', 33, uint),
                                  ('border_color', 34, uint), ('caption_color', 35, uint),
                                  ('text_color', 36, uint), ('visible_border', 37, uint)]:
            value = kind()
            status = attribute(h, number, c.byref(value), c.sizeof(value))
            attrs[key] = ({'hresult': hex(status & 0xffffffff)} if status < 0 else
                          rect(value) if kind is w.RECT else value.value)

        # Transition coordinates are local to GetWindowRect; WM_NCHITTEST
        # consumes packed signed screen coordinates, including negative origins.
        def transitions(points):
            runs = []
            for offset, (dx, dy) in enumerate(points, -1):
                lp = ((x + dx) & 0xffff) | (((y + dy) & 0xffff) << 16)
                hit = send(h, 0x84, 0, lp)
                if not runs or runs[-1][1] != hit:
                    runs.append([offset, hit])
            return runs

        rows = {j: transitions((i, j) for i in range(-1, width + 1))
                for j in sorted({0, 1, top // 2, top - 1, top, height // 2, height - 1})}
        cols = {i: transitions((i, j) for j in range(-1, height + 1))
                for i in sorted({0, width // 2, width - 24 * dpi // 96, width - 1})}
        record = dict(case=name, build=sys.getwindowsversion().build, dpi=dpi,
                      style=hex(style_for(h, -16)), exstyle=hex(style_for(h, -20)),
                      foreground=foreground() == h, maximized=bool(zoomed(h)),
                      normal=rect(place.normal), show=place.show, borders=[info.border_x, info.border_y],
                      window=rect(outer), client=rect(client), client_origin=[origin.x, origin.y],
                      insets=[origin.x - x, top, outer.right - origin.x - client.right,
                              outer.bottom - origin.y - client.bottom],
                      metrics={key: metric(index, dpi) for key, index in
                               [('caption', 4), ('small_caption', 51), ('frame', 32), ('padding', 92)]},
                      dwm_flush=hr, dwm=attrs, hit_rows=rows, hit_columns=cols)
        if args.capture:
            path = args.capture / f'{name}-{dpi}.png'
            ImageGrab.grab(bbox=tuple(rect(outer)), all_screens=True).save(path)
            record['capture'] = str(path)
        print(json.dumps(record), flush=True)

    for name, style, exstyle in cases:
        h = checked(create(exstyle, wc.name, 'Native frame: ' + name, style,
                           args.x, args.y, 720, 400, None, None, instance, None))
        try:
            if name == 'menu':
                bar = checked(menu())
                checked(append(bar, 0, 1, 'File'))
                checked(set_menu(h, bar))
            if name == 'region':
                checked(set_region(h, checked(region(4, 0, 716, 396)), True))
            show(h, 5)
            sample(h, name)
            if name == 'overlapped':
                show(h, 3)
                sample(h, 'maximized')
                show(h, 9)
                sample(h, 'restored')
        finally:
            checked(destroy(h))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--x', type=int, default=80)
    parser.add_argument('--y', type=int, default=80)
    parser.add_argument('--capture', type=Path)
    options = parser.parse_args()
    if sys.platform != 'win32':
        parser.error('requires a native Windows 11 desktop')
    measure(options)
