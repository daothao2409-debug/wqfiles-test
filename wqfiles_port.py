#!/usr/bin/env python3
# wqfiles_port.py v7 — correct paths + token acquisition experiments
import os, sys, ctypes

def p(*a): print(*a, flush=True)

GROUP_UUID = "92AF9389-16DE-4834-9D32-9B32AB0F8639"

def main():
    p("=== v7 ===")
    p(f"uid={os.getuid()} pid={os.getpid()}")

    # 1. Kiểm tra đường dẫn nào tồn tại / listdir được
    p("\n[1] Path visibility:")
    for path in [
        "/private/var/containers",
        "/private/var/containers/Shared",
        "/private/var/containers/Shared/SystemGroup",
        "/private/var/containers/Data/System",
        "/private/var/mobile/Containers",
        "/private/var/mobile/Containers/Shared",
        "/private/var/mobile/Containers/Shared/AppGroup",
        f"/private/var/mobile/Containers/Shared/AppGroup/{GROUP_UUID}",
        "/private/var/mobile/Containers/Data/Application",
    ]:
        try:
            exists = os.path.exists(path)
            if exists and os.path.isdir(path):
                try:
                    items = os.listdir(path)
                    p(f"    {path} [{len(items)} items]")
                except PermissionError:
                    p(f"    {path} [DENIED]")
                except Exception as e:
                    p(f"    {path} [{e}]")
            else:
                p(f"    {path} [MISSING]")
        except Exception as e:
            p(f"    {path} [{e}]")

    # 2. Load library
    cm = ctypes.CDLL("/usr/lib/system/libsystem_containermanager.dylib")

    # 3. Quét thêm symbol
    p("\n[2] Symbol scan:")
    for sym in ["container_copy_sandbox_token",
                "container_copy_sandbox_extension",
                "container_copy_sandbox_token_for_part",
                "container_copy_token",
                "container_get_sandbox_token",
                "container_query_result_get_sandbox_token"]:
        p(f"    {sym}: {hasattr(cm, sym)}")

    # Quét private frameworks
    for fw in [
        "/System/Library/PrivateFrameworks/ContainerManagerCommon.framework/ContainerManagerCommon",
        "/System/Library/PrivateFrameworks/ContainerManagerUser.framework/ContainerManagerUser",
    ]:
        try:
            lib = ctypes.CDLL(fw)
            p(f"\n    fw: {os.path.basename(fw)}")
            for sym in ["container_query_set_part", "container_query_result_get_sandbox_token"]:
                p(f"      {sym}: {hasattr(lib, sym)}")
        except OSError as e:
            p(f"\n    fw fail: {os.path.basename(fw)}: {e}")

    # 4. Setup query
    cm.container_query_create.restype = ctypes.c_void_p
    cm.container_query_create.argtypes = []
    cm.container_query_set_class.restype = None
    cm.container_query_set_class.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    cm.container_query_set_group_identifiers.restype = None
    cm.container_query_set_group_identifiers.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    cm.container_query_set_transient.restype = None
    cm.container_query_set_transient.argtypes = [ctypes.c_void_p, ctypes.c_bool]
    cm.container_query_get_single_result.restype = ctypes.c_void_p
    cm.container_query_get_single_result.argtypes = [ctypes.c_void_p]
    cm.container_query_free.restype = None
    cm.container_query_free.argtypes = [ctypes.c_void_p]
    cm.container_copy_path.restype = ctypes.c_char_p
    cm.container_copy_path.argtypes = [ctypes.c_void_p]

    cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    cf.CFStringCreateWithCString.restype = ctypes.c_void_p
    cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
    cf.CFArrayCreate.restype = ctypes.c_void_p
    cf.CFArrayCreate.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_long, ctypes.c_void_p]

    kCFStringEncodingUTF8 = 0x08000100
    cfstr = cf.CFStringCreateWithCString(None, b"group.AsheKube.a-Shell", kCFStringEncodingUTF8)
    arr_elems = (ctypes.c_void_p * 1)(cfstr)
    cfarr = cf.CFArrayCreate(None, arr_elems, 1, None)
    p(f"\n[3] cfarr={cfarr}")

    q = cm.container_query_create()
    p(f"    q={q}")
    cm.container_query_set_class(q, 7)
    cm.container_query_set_group_identifiers(q, cfarr)
    r = cm.container_query_get_single_result(q)
    p(f"    r={r}")

    cp = cm.container_copy_path(r)
    p(f"    copy_path(r)={cp}")

    # 5. Thử các cách lấy token
    p("\n[4] Token attempts on query result:")
    tok_fn = cm.container_copy_sandbox_token

    # 1-arg container
    tok_fn.restype = ctypes.c_char_p
    tok_fn.argtypes = [ctypes.c_void_p]
    t = tok_fn(r)
    p(f"    1-arg container: {t}")

    # 2-arg container, part
    tok_fn.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    for part in range(0, 11):
        t = tok_fn(r, part)
        p(f"    2-arg (r, {part}): {t}")
        if t:
            p(f"    *** TOKEN! part={part} ***")
            break

    # 1-arg path
    if cp:
        tok_fn.argtypes = [ctypes.c_char_p]
        t = tok_fn(cp)
        p(f"    1-arg path: {t}")

        # 2-arg path, part
        tok_fn.argtypes = [ctypes.c_char_p, ctypes.c_uint]
        for part in [0, 1, 2, 3, 4]:
            t = tok_fn(cp, part)
            p(f"    2-arg (path, {part}): {t}")
            if t:
                p(f"    *** TOKEN via path! part={part} ***")
                break

    cm.container_query_free(q)
    p("\n=== done ===")

if __name__ == "__main__":
    main()
