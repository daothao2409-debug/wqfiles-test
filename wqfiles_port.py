#!/usr/bin/env python3
# wqfiles_port.py v6.1 — minimal, no symlink, no Foundation/objc, flush mọi dòng
import os, sys
print("### import os/sys ok", flush=True)
import ctypes
print("### import ctypes ok", flush=True)

def p(*a):
    print(*a, flush=True)

GROUP_UUID = "92AF9389-16DE-4834-9D32-9B32AB0F8639"

def main():
    p("=== WQFiles port v6.1 ===")
    target = sys.argv[1] if len(sys.argv) > 1 else "/private/var/mobile/Containers/Shared/SystemGroup"
    p(f"target: {target}")
    p(f"uid: {os.getuid()}, pid: {os.getpid()}")
    p(f"python: {sys.version.split()[0]}")

    p("[1] load containermanager")
    cm = ctypes.CDLL("/usr/lib/system/libsystem_containermanager.dylib")
    p("[1] cm loaded")

    p("[2] check symbols")
    for sym in ["container_copy_from_path",
                "container_copy_sandbox_token",
                "container_copy_path",
                "container_get_path"]:
        p(f"    {sym}: {hasattr(cm, sym)}")

    p("[3] set prototypes")
    cm.container_copy_from_path.restype = ctypes.c_void_p
    cm.container_copy_from_path.argtypes = [ctypes.c_char_p]
    cm.container_copy_sandbox_token.restype = ctypes.c_char_p
    cm.container_copy_sandbox_token.argtypes = [ctypes.c_void_p]
    cm.container_copy_path.restype = ctypes.c_char_p
    cm.container_copy_path.argtypes = [ctypes.c_void_p]
    p("[3] prototypes set")

    p("[4] test A: own Documents")
    own = os.path.expanduser("~/Documents")
    p(f"    own: {own}")
    p(f"    exists: {os.path.exists(own)}")
    c = cm.container_copy_from_path(own.encode())
    p(f"    container: {c}")
    if c:
        gp = cm.container_copy_path(c)
        p(f"    copy_path: {gp}")
        tok = cm.container_copy_sandbox_token(c)
        p(f"    token: {tok[:60] if tok else None}")

    p("[5] test B: group container")
    grp = f"/private/var/mobile/Containers/Shared/AppGroup/{GROUP_UUID}"
    p(f"    grp: {grp}")
    p(f"    exists: {os.path.exists(grp)}")
    c = cm.container_copy_from_path(grp.encode())
    p(f"    container: {c}")
    if c:
        gp = cm.container_copy_path(c)
        p(f"    copy_path: {gp}")
        tok = cm.container_copy_sandbox_token(c)
        p(f"    token: {tok[:60] if tok else None}")

    p("[6] test C: target (SystemGroup)")
    c = cm.container_copy_from_path(target.encode())
    p(f"    container: {c}")
    if c:
        gp = cm.container_copy_path(c)
        p(f"    copy_path: {gp}")
        tok = cm.container_copy_sandbox_token(c)
        p(f"    token: {tok[:60] if tok else None}")
        if tok:
            sb = ctypes.CDLL("/usr/lib/system/libsystem_sandbox.dylib")
            sb.sandbox_extension_consume.restype = ctypes.c_int64
            sb.sandbox_extension_consume.argtypes = [ctypes.c_char_p]
            h = sb.sandbox_extension_consume(tok)
            p(f"    handle: {h}")

    p("[7] listdir target")
    try:
        items = os.listdir(target)
        p(f"    OK: {len(items)} items")
        for it in items[:5]:
            p(f"      {it}")
    except Exception as e:
        p(f"    err: {e}")

    p("=== done ===")

if __name__ == "__main__":
    main()
