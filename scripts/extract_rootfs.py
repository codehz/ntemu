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
from pathlib import Path
import shutil
import subprocess
import sys

CONDRV = "Windows/System32/drivers/condrv.sys"

FILES = [
    "Users/Default",  # ProfSvc copies the default profile, including empty shell folders.
    "Windows/Globalization/Sorting/SortDefault.nls",
    CONDRV,
] + [f"Windows/System32/{name}" for name in (
    "config/SYSTEM", "config/SOFTWARE", "config/SAM", "config/SECURITY", "config/DEFAULT",
    "ntdll.dll", "kernel32.dll", "KernelBase.dll", "apisetschema.dll",
    "ucrtbase.dll", "msvcrt.dll", "kernel.appcore.dll",
    "C_936.NLS", "C_1252.NLS", "l_intl.nls", "locale.nls",
    "C_28591.NLS",  # WDigest converts HTTP credentials to ISO-8859-1.
    "cmd.exe", "cmdext.dll", "conhost.exe", "zh-CN/Conhost.exe.mui",
    "console.dll", "zh-CN/console.dll.mui",
    "findstr.exe", "where.exe", "sort.exe",
    "dbghelp.dll", "dbgcore.dll", "psapi.dll", "shell32.dll",  # Windows Node.js
    "userenv.dll", "winmm.dll", "shcore.dll", "profapi.dll",
    "profsvc.dll", "profsvcext.dll", "zh-CN/profsvc.dll.mui",
    "C_437.NLS",
    "user32.dll", "win32u.dll", "gdi32.dll", "gdi32full.dll", "msvcp_win.dll", "kbdus.dll",
    "TextShaping.dll",  # GDI32Full script cache used by headless USER controls
    "ole32.dll", "oleaut32.dll", "combase.dll",  # Windows Python ctypes (batch IOCP tests)
    "DataExchange.dll",  # OLE DoDragDrop
    "ws2_32.dll", "rpcrt4.dll", "shlwapi.dll", "version.dll", "advapi32.dll", "sechost.dll",
    "mswsock.dll", "WSHTCPIP.DLL", "nsi.dll", "winnsi.dll", "IPHLPAPI.DLL", "dnsapi.dll",
    "svchost.exe", "nsisvc.dll", "dnsrslvr.dll", "dnsext.dll",
    "dhcpcsvc.dll", "dhcpcsvc6.dll", "dhcpcore.dll", "dhcpcore6.dll", "umpdc.dll",
    "wship6.dll", "winrnr.dll", "NapiNSP.dll", "dsparse.dll", "FWPUCLNT.DLL",
    "drivers/etc/hosts", "drivers/etc/services", "drivers/etc/protocol",
    "winhttp.dll", "websocket.dll", "wininet.dll", "urlmon.dll", "webio.dll", "winnlsres.dll",
    "pacjsworker.exe", "chakra.dll",
    "zh-CN/winnlsres.dll.mui",
    "iertutil.dll", "windows.storage.dll", "srvcli.dll", "netutils.dll",
    "curl.exe", "Wldap32.dll", "crypt32.dll", "sspicli.dll", "cryptbase.dll", "dpapi.dll", "msasn1.dll",
    "secur32.dll", "normaliz.dll", "wintrust.dll", "bcrypt.dll", "bcryptprimitives.dll",
    "cryptsp.dll", "rsaenh.dll", "ncrypt.dll", "ntasn1.dll",
    "keyiso.dll", "ncryptprov.dll", "ncryptsslp.dll", "schannel.dll", "dssenh.dll",
    "rpcss.dll", "RpcEpMap.dll",  # DcomLaunch, RpcSs and RpcEptMapper
    "lsm.dll", "sysntfy.dll", "wmsgapi.dll",  # Local Session Manager
    "dllhost.exe",  # Default COM DLL surrogate
    "services.exe", "devobj.dll", "EventAggregation.dll", "scesrv.dll", "WUDFPlatform.dll",
    "SystemEventsBrokerServer.dll", "BrokerLib.dll", "dab.dll", "dabapi.dll",
    "sc.exe", "zh-CN/sc.exe.mui",
    "wevtsvc.dll", "wevtapi.dll", "wevtutil.exe", "eventcreate.exe", "mpr.dll", "winevt/Logs",
    "zh-CN/wevtsvc.dll.mui", "zh-CN/wevtapi.dll.mui", "zh-CN/wevtutil.exe.mui", "zh-CN/EventCreate.exe.mui",
    "kerberos.dll", "Kerb3961.dll", "KerbClientShared.dll",  # EventLog RPC authentication registration
    # Winmgmt, its COM proxies and the matching precompiled CIM repository.
    "wbemcomn.dll", "ncobjapi.dll", "framedynos.dll", "wmidcom.dll",
    "tscfgwmi.dll", "cfgbkend.dll", "regapi.dll",  # Win32_Service subclass provider
    "wbem/WMIsvc.dll", "wbem/wbemcore.dll", "wbem/wbemsvc.dll", "wbem/repdrvfs.dll",
    "wbem/wbemprox.dll", "wbem/fastprox.dll", "wbem/wmiutils.dll", "wbem/wbemdisp.dll",
    "wbem/esscli.dll", "wbem/wbemess.dll", "wbem/wmiprov.dll", "wbem/WmiPrvSE.exe",
    "wbem/WmiPrvSD.dll", "wbem/cimwin32.dll", "wbem/WinMgmt.exe", "wbem/Repository/*",
    "wbem/zh-CN/WMIsvc.dll.mui", "wbem/zh-CN/WinMgmt.exe.mui",
    "wbem/WinMgmtR.dll", "wbem/zh-CN/WinMgmtR.dll.mui", "wbem/zh-CN/wbemcore.dll.mui",
    "lsass.exe", "lsasrv.dll", "lsaadt.dll", "sspisrv.dll", "samsrv.dll",
    "samlib.dll", "zh-CN/samsrv.dll.mui", "msv1_0.dll", "NtlmShared.dll", "wdigest.dll", "dpapisrv.dll", "dsrole.dll",
    "vbsapi.dll", "wldp.dll", "bcd.dll", "zh-CN/lsasrv.dll.mui",
    "msprivs.dll", "zh-CN/msprivs.dll.mui",
    "zh-CN/cmd.exe.mui", "zh-CN/findstr.exe.mui", "zh-CN/where.exe.mui", "zh-CN/sort.exe.mui",
    "zh-CN/KernelBase.dll.mui",
    "zh-CN/wininet.dll.mui", "zh-CN/iertutil.dll.mui", "zh-CN/winhttp.dll.mui",
    # Classic desktop applications, their resources and the native common controls.
    "winver.exe", "notepad.exe", "charmap.exe", "comctl32.dll", "comdlg32.dll",
    "imm32.dll", "uxtheme.dll", "dwmapi.dll", "wtsapi32.dll", "winbrand.dll", "imageres.dll",
    "themeservice.dll", "zh-CN/themeservice.dll.mui", "UXInit.dll", "rundll32.exe",
    # Modern file dialogs check System32's ShellStyle, not the Aero theme copy.
    "shellstyle.dll", "*/shellstyle.dll.mui", "dui70.dll", "duser.dll",
    "zh-CN/dui70.dll.mui", "zh-CN/duser.dll.mui",
    "ExplorerFrame.dll", "zh-CN/explorerframe.dll.mui",
    "Windows.FileExplorer.Common.dll", "zh-CN/Windows.FileExplorer.Common.dll.mui",
    "WinTypes.dll", "zh-CN/wintypes.dll.mui",  # FileExplorer.Common: RoCreatePropertySetSerializer
    "StructuredQuery.dll", "icu.dll", "Windows.Storage.Search.dll", "zh-CN/Windows.Storage.Search.dll.mui",
    "SearchFolder.dll", "zh-CN/searchfolder.dll.mui",
    # Local search folders, structured storage and the simplified Chinese word breaker.
    "OneCoreCommonProxyStub.dll", "coml2.dll", "policymanager.dll", "mssvp.dll", "zh-CN/mssvp.dll.mui",
    "MSWB70804.dll", "NL7Data0804.dll", "NL7Lexicons0804.dll", "NL7Models0804.dll",
    "actxprxy.dll", "atlthunk.dll",
    "Windows.Globalization.dll", "zh-CN/Windows.Globalization.dll.mui", "Windows.UI.dll",
    "twinapi.appcore.dll", "zh-CN/twinapi.appcore.dll.mui",
    "Windows.System.Launcher.dll", "zh-CN/Windows.System.Launcher.dll.mui",
    "oleacc.dll", "oleaccrc.dll", "zh-CN/oleaccrc.dll.mui",
    "msctf.dll", "usp10.dll", "dwrite.dll", "FntCache.dll", "windowscodecs.dll",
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
    "Windows/WinSxS/amd64_microsoft.windows.c..-controls.resources_*_6.0.*_zh-cn_*/comctl32.dll.mui",
    "Windows/WinSxS/Manifests/amd64_microsoft.windows.common-controls_*.manifest",
] + [f"Windows/Fonts/{name}" for name in (
    "segoeui.ttf", "segoeuib.ttf", "arial.ttf", "tahoma.ttf", "consola.ttf", "msyh.ttc", "marlett.ttf",
    "simsun.ttc",  # SimSun and the fixed-pitch NSimSun face for GB2312
)]

# Directories the default environment points at.
DIRS = [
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


def install_image_security(wim, index, dest, wanted):
    # wimlib's POSIX extraction does not retain the NT descriptor. Keep it
    # verbatim for the guest access check, not as a Linux filesystem ACL.
    images = {name for name in wanted if name.lower().startswith('windows/system32/')
              and name.lower().endswith(('.exe', '.dll'))}
    if not images:
        return
    images.add('Windows/System32')  # ntdll opens the directory for traversal before loading DLLs.
    if 'Windows/System32/winevt/Logs' in wanted:
        images.update(('Windows/System32/winevt', 'Windows/System32/winevt/Logs'))
    if any(name.lower().startswith('windows/system32/wbem/repository/') for name in wanted):
        images.update(('Windows/System32/wbem', 'Windows/System32/wbem/Repository'))
        images.update(name for name in wanted if name.lower().startswith('windows/system32/wbem/repository/'))
    cmd = ['wimlib-imagex', 'dir', wim, str(index), '--path=/Windows/System32', '--detailed']
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, env=dict(os.environ, LC_ALL='C.UTF-8')) as proc:
        current = None
        for line in proc.stdout:
            if line.startswith('Full Path '):
                current = line.partition('=')[2].strip().strip('"').lstrip('/')
            elif current in images and line.startswith('Security Descriptor '):
                data = bytes.fromhex(line.partition('=')[2].strip())
                if len(data) < 20 or not data[3] & 0x80:
                    raise ValueError(f'invalid image security descriptor: {current}')
                os.setxattr(Path(dest) / current, 'user.ntemu.security', data, follow_symlinks=False)
                images.remove(current)
        if proc.wait():
            raise subprocess.CalledProcessError(proc.returncode, cmd)
    if images:
        raise ValueError('missing image security descriptors: ' + ', '.join(sorted(images)))


def install_control_resources(dest, wanted):
    # COMCTL32 v6 and its resource satellite can have different servicing
    # revisions. NTDLL looks next to the loaded assembly for the language DLL.
    resources = {}
    controls = []
    for name in wanted:
        path = Path(name)
        if path.parent.parent.as_posix().lower() != "windows/winsxs":
            continue
        parts = path.parent.name.lower().rsplit("_", 4)
        if len(parts) != 5 or not parts[2].startswith("6.0."):
            continue
        version, _, revision = parts[2].rpartition(".")
        family = (parts[1], version)
        if path.name.lower() == "comctl32.dll.mui" and parts[3] == "zh-cn" and revision.isdecimal():
            revision = int(revision)
            if family not in resources or revision > resources[family][0]:
                resources[family] = revision, path
        elif path.name.lower() == "comctl32.dll":
            controls.append((family, path.parent))
    for family, assembly in controls:
        if family in resources:
            folder = Path(dest) / assembly / "zh-CN"
            folder.mkdir(exist_ok=True)
            shutil.copyfile(Path(dest) / resources[family][1], folder / "comctl32.dll.mui")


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
    if CONDRV in missing:
        sys.exit(f"fatal: required driver {CONDRV} not found in {wim} image {args.index}")
    if missing:
        print("warning: not in the image:", ", ".join(missing), file=sys.stderr)

    run(["wimlib-imagex", "extract", wim, str(args.index), *wanted, f"--dest-dir={args.dest}",
         "--preserve-dir-structure", "--no-acls", "--no-attributes"])
    # The runtime opens the trusted installation path directly on Linux.
    driver = next(p for p in wanted if p.lower() == CONDRV.lower())
    if driver != CONDRV:
        target = Path(args.dest) / CONDRV
        target.parent.mkdir(parents=True, exist_ok=True)
        (Path(args.dest) / driver).replace(target)
    install_control_resources(args.dest, wanted)
    install_image_security(wim, args.index, args.dest, wanted)
    for d in DIRS:
        os.makedirs(os.path.join(args.dest, d), exist_ok=True)
    print(f"root ready at {args.dest}")


if __name__ == "__main__":
    main()
