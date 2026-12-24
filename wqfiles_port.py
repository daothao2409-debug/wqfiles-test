#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# mdm_clean_swiftstyle.py
# Mô phỏng MDMCleanerManager (Swift) bằng Python trên a-Shell.
import os, sys, ctypes, shutil, stat, plistlib, argparse

GROUP_ID_DEFAULT = "group.AsheKube.a-Shell"
FLAGS = [("std", 0x0000008000000000), ("legacy", 0x0000008100000000)]

BASE_MDM_PATH = (
    "/private/var/containers/Shared/SystemGroup/"
    "systemgroup.com.apple.configurationprofiles/Library/ConfigurationProfiles"
)
TRY_PATHS = [
    BASE_MDM_PATH,
    "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles/Library",
    "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles",
]

FILES_TO_DELETE = {
    "ClientTruth.plist",
    "ProfileTruth.plist",
    "MCProfileEvents.plist",
    "MCSettingsEvents.plist",
    "AppAccessibilityParameters.plist",
    "PayloadManifest.plist",
    "PayloadDependency.plist",
    "SharedDeviceConfiguration.plist",
    "MDM.plist",
    "MDMEvents.plist",
}

KEYS_TO_REMOVE = [
    "MDMServerUID",
    "SupervisorHostCertificates",
    "AnchorCertificates",
    "MDMProtocolVersion",
    "ConfigurationSource",
    "OrganizationName",
    "OrganizationEmail",
    "OrganizationPhone",
    "OrganizationAddress",
    "ConfigurationURL",
    "ConfigurationWebURL",
    "ProvisionalEnrollmentExpiry",
]

KEYS_TO_SET = {
    "AutoAdvanceSetup": True,
    "AllowPairing": True,
    "IsSupervised": False,
    "IsMDMUnremovable": 0,          # Swift ghi số 0
    "IsMandatory": False,
    "IsMultiUser": False,
    "IsReturnToService": False,
    "AwaitDeviceConfigured": False,
    "PostSetupProfileWasInstalled": False,
}

_cm = _xpc = _sb = _libc = None
_APPGROUP = None
_CACHES = None
_GROUP_ID = GROUP_ID_DEFAULT


def p(*a):
    print(*a, flush=True)


def _load():
    global _cm, _xpc, _sb, _libc
    if _cm is not None:
        return
    _cm = ctypes.CDLL("/usr/lib/system/libsystem_containermanager.dylib")
    _xpc = ctypes.CDLL("/usr/lib/system/libxpc.dylib")
    _sb = ctypes.CDLL("/usr/lib/system/libsystem_sandbox.dylib")
    _libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")

    _cm.container_query_create.restype = ctypes.c_void_p
    _cm.container_query_create.argtypes = []
    _cm.container_query_set_class.restype = None
    _cm.container_query_set_class.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    _cm.container_query_set_group_identifiers.restype = None
    _cm.container_query_set_group_identifiers.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _cm.container_query_operation_set_part.restype = None
    _cm.container_query_operation_set_part.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    _cm.container_query_operation_set_flags.restype = None
    _cm.container_query_operation_set_flags.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    _cm.container_query_get_single_result.restype = ctypes.c_void_p
    _cm.container_query_get_single_result.argtypes = [ctypes.c_void_p]
    _cm.container_query_free.restype = None
    _cm.container_query_free.argtypes = [ctypes.c_void_p]
    _cm.container_copy_sandbox_token.restype = ctypes.c_void_p
    _cm.container_copy_sandbox_token.argtypes = [ctypes.c_void_p]
    if hasattr(_cm, "container_copy_path"):
        _cm.container_copy_path.restype = ctypes.c_void_p
        _cm.container_copy_path.argtypes = [ctypes.c_void_p]
    _xpc.xpc_string_create.restype = ctypes.c_void_p
    _xpc.xpc_string_create.argtypes = [ctypes.c_char_p]
    _sb.sandbox_extension_consume.restype = ctypes.c_int64
    _sb.sandbox_extension_consume.argtypes = [ctypes.c_char_p]
    _sb.sandbox_extension_release.restype = ctypes.c_int
    _sb.sandbox_extension_release.argtypes = [ctypes.c_int64]
    _libc.free.restype = None
    _libc.free.argtypes = [ctypes.c_void_p]


def _copy_tok(r):
    ptr = _cm.container_copy_sandbox_token(r)
    if not ptr:
        return None
    try:
        return ctypes.string_at(ptr)
    finally:
        _libc.free(ptr)


def _copy_path(r):
    if not hasattr(_cm, "container_copy_path"):
        return None
    ptr = _cm.container_copy_path(r)
    if not ptr:
        return None
    try:
        return ctypes.string_at(ptr)
    finally:
        _libc.free(ptr)


def resolve_appname():
    global _APPGROUP, _CACHES
    if _APPGROUP is not None:
        return _APPGROUP
    _load()
    for fl in (0x0000008000000000, 0x0000008100000000, 0):
        q = _cm.container_query_create()
        if not q:
            continue
        ident = _xpc.xpc_string_create(_GROUP_ID.encode())
        if not ident:
            _cm.container_query_free(q)
            continue
        try:
            _cm.container_query_set_class(q, 7)
            _cm.container_query_set_group_identifiers(q, ident)
            _cm.container_query_operation_set_part(q, 3)
            _cm.container_query_operation_set_flags(q, fl)
            r = _cm.container_query_get_single_result(q)
            if r:
                pth = _copy_path(r)
                if pth:
                    path = pth.decode()
                    if path.startswith("/var/"):
                        path = "/private" + path
                    _APPGROUP = path
                    _CACHES = f"{_APPGROUP}/Library/Caches"
                    return _APPGROUP
        finally:
            _cm.container_query_free(q)
    return None


def _cleanup():
    if not _CACHES:
        return
    try:
        if os.path.islink(_CACHES) or os.path.isfile(_CACHES):
            os.unlink(_CACHES)
        elif os.path.isdir(_CACHES):
            shutil.rmtree(_CACHES)
    except OSError:
        pass


def grant(path):
    if resolve_appname() is None:
        return None
    _load()
    path = os.path.abspath(path)
    if path.startswith("/var/"):
        path = "/private" + path
    for _name, fl in FLAGS:
        try:
            _cleanup()
            os.makedirs(os.path.dirname(_CACHES), exist_ok=True)
            os.symlink(path, _CACHES)
        except OSError:
            continue
        q = _cm.container_query_create()
        if not q:
            _cleanup()
            continue
        ident = _xpc.xpc_string_create(_GROUP_ID.encode())
        if not ident:
            _cm.container_query_free(q)
            _cleanup()
            continue
        try:
            _cm.container_query_set_class(q, 7)
            _cm.container_query_set_group_identifiers(q, ident)
            _cm.container_query_operation_set_part(q, 3)
            _cm.container_query_operation_set_flags(q, fl)
            r = _cm.container_query_get_single_result(q)
            if not r:
                continue
            tok = _copy_tok(r)
            if not tok:
                continue
            h = _sb.sandbox_extension_consume(tok)
            if h < 0:
                continue
            try:
                fd = os.open(path, os.O_RDONLY)
                os.close(fd)
                return h
            except OSError:
                _sb.sandbox_extension_release(h)
                continue
        finally:
            _cm.container_query_free(q)
            _cleanup()
    return None


def release(h):
    if h and h >= 0:
        _sb.sandbox_extension_release(h)


def grant_first_available():
    """Giống Swift: thử lần lượt 3 path, trả (handle, base_path)."""
    for path in TRY_PATHS:
        h = grant(path)
        if h is not None:
            return h, path
    return None, None


def modify_plist(path):
    """Mô phỏng modifyPlist(at:) của Swift."""
    parent = os.path.dirname(path)
    h = grant(parent)
    if h is None:
        p(f"[!] modify: không grant được {parent}")
        return False
    try:
        if not os.path.exists(path):
            p(f"[!] modify: không tồn tại {path}")
            return False
        with open(path, "rb") as f:
            data = f.read()
        try:
            plist = plistlib.loads(data)
        except Exception as e:
            p(f"[!] parse lỗi {path}: {e}")
            return False
        if not isinstance(plist, dict):
            p(f"[!] plist không phải dict: {path}")
            return False

        before_keys = sorted(plist.keys())
        for k in KEYS_TO_REMOVE:
            plist.pop(k, None)
        for k, v in KEYS_TO_SET.items():
            plist[k] = v

        out = plistlib.dumps(plist, fmt=plistlib.FMT_BINARY)
        tmp = path + f".tmp.{os.getpid()}"
        with open(tmp, "wb") as f:
            f.write(out)
            try:
                f.flush(); os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp, path)

        with open(path, "rb") as f:
            check = plistlib.loads(f.read())
        p(f"[+] Đã sửa: {path} ({len(data)} -> {len(out)} B)")
        p(f"    removed: {[k for k in KEYS_TO_REMOVE if k in before_keys]}")
        p(f"    set: {KEYS_TO_SET}")
        p(f"    after keys: {sorted(check.keys())}")
        return True
    except Exception as e:
        p(f"[!] modify lỗi {path}: {e}")
        return False
    finally:
        release(h)


def remove_junk_and_stubs(mdm_url):
    """Mô phỏng removeJunkAndStubs(at:) - chỉ top-level như Swift."""
    h = grant(mdm_url)
    if h is None:
        p(f"[!] không grant được {mdm_url}")
        return
    try:
        try:
            items = sorted(os.listdir(mdm_url))
        except OSError as e:
            p(f"[!] listdir lỗi: {e}")
            return
        for name in items:
            fp = os.path.join(mdm_url, name)
            if (name in FILES_TO_DELETE
                    or name.endswith(".stub")
                    or name == "Payload"):
                try:
                    if os.path.isdir(fp) and not os.path.islink(fp):
                        shutil.rmtree(fp)
                    else:
                        os.unlink(fp)
                    p(f"[-] Đã xóa: {name}")
                except OSError as e:
                    p(f"[!] xóa fail {name}: {e}")
            else:
                p(f"[=] Giữ nguyên: {name}")
    finally:
        release(h)


def main():
    global _GROUP_ID
    ap = argparse.ArgumentParser(prog="mdm_clean_swiftstyle.py")
    ap.add_argument("--group-id", default=GROUP_ID_DEFAULT,
                    help="App Group ID (mặc định group.AsheKube.a-Shell)")
    ap.add_argument("--dry-run", action="store_true",
                    help="chỉ in kế hoạch, không sửa/xóa")
    ap.add_argument("--apply", action="store_true",
                    help="thực hiện sửa + xóa")
    args = ap.parse_args()
    _GROUP_ID = args.group_id

    p("=== mdm_clean_swiftstyle.py (mô phỏng MDMCleanerManager) ===")
    p(f"group-id: {_GROUP_ID}")
    p(f"AppGroup: {resolve_appname()}")

    h, base = grant_first_available()
    if h is None or base is None:
        p("[FAIL] Không grant được sandbox cho các path MDM.")
        sys.exit(1)
    p(f"[+] Grant OK: {base}")
    release(h)

    # Nếu grant được parent cao hơn, base thực tế để sửa file vẫn là BASE_MDM_PATH
    # nhưng Swift vẫn dùng baseMDMPath cho các thao tác file.
    if args.dry_run or not args.apply:
        p("\n[DRY-RUN] Kế hoạch:")
        p("  1. Sửa CloudConfigurationDetails.plist (xóa key MDM/Org, đặt AutoAdvanceSetup/AllowPairing/IsSupervised=False/IsMDMUnremovable=0/PostSetupProfileWasInstalled=False)")
        p("  2. Sửa CloudConfigurationSetAsideDetails.plist (cùng logic)")
        p("  3. Xóa top-level trong ConfigurationProfiles: ClientTruth/ProfileTruth/MCProfileEvents/MCSettingsEvents/AppAccessibilityParameters/PayloadManifest/PayloadDependency/SharedDeviceConfiguration/MDM/MDMEvents/*.stub/Payload")
        p("  4. KHÔNG đụng UserSettings.plist, PublicInfo/MCMeta.plist, PublicInfo/NamespacedUserSettings.plist, phone/HoldingTankManifest.plist")
        p("\nDùng --apply để chạy thật.")
        return

    p("\n[STEP 1] CloudConfigurationDetails.plist")
    modify_plist(os.path.join(BASE_MDM_PATH, "CloudConfigurationDetails.plist"))

    p("\n[STEP 2] CloudConfigurationSetAsideDetails.plist")
    modify_plist(os.path.join(BASE_MDM_PATH, "CloudConfigurationSetAsideDetails.plist"))

    p("\n[STEP 3] Xóa junk/stub/truth/manifest")
    remove_junk_and_stubs(BASE_MDM_PATH)

    p("\n=== done ===")


if __name__ == "__main__":
    main()
