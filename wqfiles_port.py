#!/usr/bin/env python3
# wqfiles_port.py v6.2 — fix container_copy_from_path: 2 args (path, error*)
import os, sys
import ctypes
print("### imports ok", flush=True)

def p(*a):
    print(*a, flush=True)

GROUP_UUID = "92AF9389-16DE-4834-9D32-9B32AB0F8639"

def main():
    p("=== WQFiles port v6.2 ===")
    target = sys.argv[1] if len(sys.argv) > 1 else "/private/var/mobile/Containers/Shared/SystemGroup"
    p(f"target: {target}")
    p(f"uid: {os.getuid()}, pid: {os.getpid()}")

    cm = ctypes.CDLL("/usr/lib/system/libsystem_containermanager.dylib")
    p("[1] cm loaded")

    # SIGNATURE ĐÚNG: container_copy_from_path(const char *path, container_error_t *error)
    # container_error_t = uint64_t
    cm.container_copy_from_path.restype = ctypes.c_void_p
    cm.container_copy_from_path.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint64)]

    # container_copy_sandbox_token(container_object_t) -> char*
    cm.container_copy_sandbox_token.restype = ctypes.c_char_p
    cm.container_copy_sandbox_token.argtypes = [ctypes.c_void_p]

    # container_copy_path(container_object_t) -> char*
    cm.container_copy_path.restype = ctypes.c_char_p
    cm.container_copy_path.argtypes = [ctypes.c_void_p]

    p("[2] prototypes set")

    def try_copy(label, path):
        p(f"\n[*] {label}")
        p(f"    path: {path}")
        p(f"    exists: {os.path.exists(path)}")
        err = ctypes.c_uint64(0)
        c = cm.container_copy_from_path(path.encode(), ctypes.byref(err))
        p(f"    container: {c}")
        p(f"    error: {err.value}")
        if not c:
            return None, None, None
        cp = cm.container_copy_path(c)
        p(f"    copy_path: {cp}")
        tok = cm.container_copy_sandbox_token(c)
        p(f"    token: {tok[:80] if tok else None}")
        return c, cp, tok

    # Test A: Documents của chính a-Shell
    own = os.path.expanduser("~/Documents")
    try_copy("A: own Documents", own)

    # Test B: group container
    grp = f"/private/var/mobile/Containers/Shared/AppGroup/{GROUP_UUID}"
    try_copy("B: group container", grp)

    # Test C: target SystemGroup
    c, cp, tok = try_copy("C: target SystemGroup", target)

    if tok:
        sb = ctypes.CDLL("/usr/lib/system/libsystem_sandbox.dylib")
        sb.sandbox_extension_consume.restype = ctypes.c_int64
        sb.sandbox_extension_consume.argtypes = [ctypes.c_char_p]
        h = sb.sandbox_extension_consume(tok)
        p(f"\n[+] sandbox_extension_consume handle: {h}")

    p(f"\n[*] listdir target")
    try:
        items = os.listdir(target)
        p(f"[+] OK: {len(items)} items")
        for it in items[:10]:
            p(f"    {it}")
    except Exception as e:
        p(f"[!] err: {e}")

    p("=== done ===")

if __name__ == "__main__":
    main()
