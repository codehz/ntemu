#!/usr/bin/env python3
"""Extract the Windows files used by ntemu from a Windows 11 x64 ISO.

usage: scripts/extract_rootfs.py [--iso PATH] [--wim PATH] [--index 3] [--dest rootfs]
                                 [--add 'Windows/System32/foo.dll' ...]

The Windows ISO is not part of this repository and no Windows file is. The script extracts
`sources/install.wim` from the ISO with 7z when needed, then pulls the files ntemu uses out of
the WIM with wimlib-imagex. Extra paths may be added with --add; globs are allowed.
"""
import argparse
import fnmatch
import os
import subprocess
import sys

FILES = [
    "Users/Default/NTUSER.DAT",
    "Windows/Globalization/Sorting/SortDefault.nls",
] + [f"Windows/System32/{name}" for name in (
    "config/SYSTEM", "config/SOFTWARE", "config/SAM", "config/SECURITY", "config/DEFAULT",
    "ntdll.dll", "kernel32.dll", "KernelBase.dll", "apisetschema.dll",
    "ucrtbase.dll", "msvcrt.dll", "kernel.appcore.dll",
    "C_936.NLS", "C_1252.NLS", "l_intl.nls", "locale.nls",
    "cmd.exe", "cmdext.dll", "conhost.exe",
    "findstr.exe", "where.exe", "sort.exe",
    "dbghelp.dll", "dbgcore.dll", "psapi.dll", "shell32.dll",  # Windows Node.js
    "userenv.dll", "winmm.dll", "shcore.dll", "profapi.dll",
    "C_437.NLS",
    "user32.dll", "win32u.dll", "gdi32.dll", "gdi32full.dll", "msvcp_win.dll", "kbdus.dll",
    "TextShaping.dll",  # GDI32Full script cache used by headless USER controls
    "ole32.dll", "oleaut32.dll", "combase.dll",  # Windows Python ctypes (batch IOCP tests)
    "DataExchange.dll",  # OLE DoDragDrop
    "ws2_32.dll", "rpcrt4.dll", "shlwapi.dll", "version.dll", "advapi32.dll", "sechost.dll",
    "mswsock.dll", "WSHTCPIP.DLL", "nsi.dll", "winnsi.dll", "IPHLPAPI.DLL", "dnsapi.dll",
    "dhcpcsvc.dll", "dhcpcsvc6.dll",
    "wship6.dll", "winrnr.dll", "NapiNSP.dll", "dsparse.dll", "FWPUCLNT.DLL",
    "drivers/etc/hosts", "drivers/etc/services", "drivers/etc/protocol",
    "winhttp.dll", "websocket.dll", "wininet.dll", "urlmon.dll", "webio.dll", "winnlsres.dll",
    "zh-CN/winnlsres.dll.mui",
    "iertutil.dll", "windows.storage.dll", "srvcli.dll", "netutils.dll",
    "curl.exe", "Wldap32.dll", "crypt32.dll", "sspicli.dll", "cryptbase.dll", "dpapi.dll", "msasn1.dll",
    "secur32.dll", "normaliz.dll", "wintrust.dll", "bcrypt.dll", "bcryptprimitives.dll",
    "cryptsp.dll", "rsaenh.dll", "ncrypt.dll", "ntasn1.dll",
    "zh-CN/cmd.exe.mui", "zh-CN/findstr.exe.mui", "zh-CN/where.exe.mui", "zh-CN/sort.exe.mui",
    "zh-CN/KernelBase.dll.mui",
    "zh-CN/wininet.dll.mui", "zh-CN/iertutil.dll.mui", "zh-CN/winhttp.dll.mui",
    # Classic desktop applications, their resources and the native common controls.
    "winver.exe", "notepad.exe", "charmap.exe", "comctl32.dll", "comdlg32.dll",
    "imm32.dll", "uxtheme.dll", "dwmapi.dll", "wtsapi32.dll", "winbrand.dll", "imageres.dll",
    # Modern file dialogs check System32's ShellStyle, not the Aero theme copy.
    "shellstyle.dll", "*/shellstyle.dll.mui", "dui70.dll", "duser.dll",
    "zh-CN/dui70.dll.mui", "zh-CN/duser.dll.mui",
    "ExplorerFrame.dll", "zh-CN/explorerframe.dll.mui",
    "Windows.FileExplorer.Common.dll", "zh-CN/Windows.FileExplorer.Common.dll.mui",
    "WinTypes.dll", "zh-CN/wintypes.dll.mui",  # FileExplorer.Common: RoCreatePropertySetSerializer
    "oleacc.dll", "oleaccrc.dll", "zh-CN/oleaccrc.dll.mui",
    "msctf.dll", "usp10.dll", "dwrite.dll", "windowscodecs.dll",
    "IconCodecService.dll", "WindowsCodecsExt.dll", "PhotoMetadataHandler.dll",
    "thumbcache.dll", "zh-CN/thumbcache.dll.mui",
    "fms.dll", "BCP47Langs.dll", "zh-CN/fms.dll.mui",
    "propsys.dll", "aclui.dll", "winspool.drv", "riched20.dll", "msftedit.dll",
    "authz.dll", "getuname.dll", "msls31.dll", "ntdsapi.dll", "ulib.dll", "xmllite.dll",
    "ntmarta.dll", "netapi32.dll", "wkscli.dll", "samcli.dll",
    "winsta.dll", "cfgmgr32.dll", "clbcatq.dll", "powrprof.dll",
    "zh-CN/getuname.dll.mui",
    "zh-CN/winver.exe.mui", "zh-CN/notepad.exe.mui", "zh-CN/charmap.exe.mui",
    "zh-CN/user32.dll.mui", "zh-CN/comctl32.dll.mui", "zh-CN/comdlg32.dll.mui",
    "zh-CN/shell32.dll.mui", "zh-CN/propsys.dll.mui", "zh-CN/uxtheme.dll.mui",
    "zh-CN/windows.storage.dll.mui", "zh-CN/urlmon.dll.mui",
)] + [
    "Windows/regedit.exe", "Windows/zh-CN/regedit.exe.mui",
    "Windows/Branding/Basebrd/basebrd.dll", "Windows/Branding/Basebrd/zh-CN/basebrd.dll.mui",
    "Windows/Resources/Themes/aero.theme",
    "Windows/Resources/Themes/aero/aero.msstyles",
    "Windows/Resources/Themes/aero/*/aero.msstyles.mui",
    "Windows/Resources/Themes/aero/aerolite.msstyles",
    "Windows/Resources/Themes/aero/*/aerolite.msstyles.mui",
    "Windows/Resources/Themes/aero/Shell/NormalColor/shellstyle.dll",
    "Windows/Resources/Themes/aero/Shell/NormalColor/*/shellstyle.dll.mui",
    "Windows/SystemResources/wininet.dll.mun",
    "Windows/SystemResources/comdlg32.dll.mun",
    "Windows/SystemResources/ExplorerFrame.dll.mun",
    "Windows/SystemResources/propsys.dll.mun",
    "Windows/SystemResources/imageres.dll.mun", "Windows/SystemResources/shell32.dll.mun",
    "Windows/WinSxS/amd64_microsoft.windows.common-controls_*/comctl32.dll",
    "Windows/WinSxS/Manifests/amd64_microsoft.windows.common-controls_*.manifest",
] + [f"Windows/Fonts/{name}" for name in (
    "segoeui.ttf", "segoeuib.ttf", "arial.ttf", "tahoma.ttf", "consola.ttf", "msyh.ttc", "marlett.ttf",
)]

# Directories the default environment points at.
DIRS = [
    "Users/user/Desktop", "Users/user/Documents", "Users/user/Downloads",
    "Users/user/AppData/Local/Temp", "Users/user/AppData/Roaming",
    "Users/Public", "Temp", "ProgramData", "Program Files", "Program Files (x86)",
]


def run(cmd, **kw):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, **kw)


def parse_args(root):
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default=None)
    ap.add_argument("--wim", default=os.path.join(root, ".work/sources/install.wim"))
    ap.add_argument("--index", type=int, default=3, help="WIM image index (3 = Windows 11 Pro)")
    ap.add_argument("--dest", default=os.path.join(root, "rootfs"))
    ap.add_argument("--add", action="append", default=[], help="extra file path or glob")
    return ap.parse_args()


def ensure_wim(wim, iso):
    if not os.path.exists(wim):
        if not iso or not os.path.exists(iso):
            sys.exit(f"fatal: WIM not found at {wim} and no ISO given (--iso)")
        os.makedirs(os.path.dirname(wim), exist_ok=True)
        run(["7z", "x", iso, "sources/install.wim", f"-o{os.path.dirname(os.path.dirname(wim))}", "-y"],
            stdout=subprocess.DEVNULL)


def image_paths(wim, index, cache):
    if not os.path.exists(cache):
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        out = subprocess.check_output(["wimlib-imagex", "dir", wim, str(index)], text=True)
        with open(cache, "w") as listing:
            listing.write(out)
    with open(cache) as listing:
        return [line.strip().lstrip("/") for line in listing if line.startswith("/")]


def select_paths(all_paths, requested):
    lower = {p.lower(): p for p in all_paths}

    wanted, missing = [], []
    for extra in requested:
        e = extra.lstrip("/")
        if "*" in e or "?" in e:
            hits = [p for p in all_paths if fnmatch.fnmatch(p.lower(), e.lower()) and not p.endswith("/")]
            if not hits:
                missing.append(extra)
            wanted += hits
        else:
            p = lower.get(e.lower())
            (wanted if p else missing).append(p if p else extra)
    return wanted, missing


def main():
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    args = parse_args(root)
    wim = args.wim
    ensure_wim(wim, args.iso)
    os.makedirs(args.dest, exist_ok=True)

    # Listing is needed for exact case: WIM paths are case-sensitive (KernelBase.dll, HOSTNAME.EXE).
    cache = os.path.join(root, ".work", f"wim{args.index}.list")
    all_paths = image_paths(wim, args.index, cache)
    wanted, missing = select_paths(all_paths, FILES + args.add)
    if missing:
        print("warning: not in the image:", ", ".join(missing), file=sys.stderr)

    if wanted:
        run(["wimlib-imagex", "extract", wim, str(args.index), *wanted, f"--dest-dir={args.dest}",
             "--preserve-dir-structure", "--no-acls", "--no-attributes"])
    for d in DIRS:
        os.makedirs(os.path.join(args.dest, d), exist_ok=True)
    print(f"root ready at {args.dest}")


if __name__ == "__main__":
    main()
