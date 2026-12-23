#!/usr/bin/env python3
# wqfiles_port.py v9 — scan mở rộng, token 3-arg, own container token, class 0-30, framework scan
import os, sys, ctypes

def p(*a): print(*a, flush=True)

GROUP_CONTAINER = "/private/var/mobile/Containers/Shared/AppGroup/92AF9389-16DE-4834-9D32-9B32AB0F8639"
CACHES = f"{GROUP_CONTAINER}/Library/Caches"
GROUP_ID = "group.AsheKube.a-Shell"

def main():
    p("=== v9 ===")

    # 1. listdir qua symlink (follow -> target)
    p("\n[1] listdir qua symlink:")
    try:
        items = os.listdir(CACHES)
        p(f"    OK: {len(items)} items")
        for it in items[:5]: p(f"      {it}")
    except Exception as e:
        p(f"    err: {e}")

    cm = ctypes.CDLL("/usr/lib/system/libsystem_containermanager.dylib")

    # 2. Scan symbol mở rộng
    p("\n[2] Symbol scan:")
    candidates = [
        "container_query_set_part",
        "container_query_set_part_domain",
        "container_query_set_part_for_path",
        "container_query_set_sandbox_extension_type",
        "container_query_set_extension_type",
        "container_query_set_legacy_extension_policy",
        "container_query_set_legacy_persona_policy",
        "container_query_set_extensions_use_proxied_client",
        "container_query_set_extensions_policy_uses_proxied_client",
        "container_query_set_include_info",
        "container_query_set_include_path",
        "container_query_set_include_creator",
        "container_query_set_include_user_managed_assets_rel_path",
        "container_query_set_include_other_owners",
        "container_query_set_transient",
        "container_query_set_global",
        "container_query_set_identifier",
        "container_query_set_path",
        "container_query_result_get_sandbox_token",
        "container_query_result_get_token",
        "container_query_result_get_sandbox_extension",
        "container_query_result_get_container",
        "container_query_result_get_containers",
        "container_query_result_get_info",
        "container_query_result_copy_sandbox_token",
        "container_copy_sandbox_token",
        "container_copy_path",
        "container_get_path",
        "container_create_from_path",
        "container_copy_from_path",
        "container_get_identifier",
        "container_copy_identifier",
        "container_get_class",
    ]
    for sym in candidates:
        if hasattr(cm, sym):
            p(f"    YES {sym}")

    # 3. Setup prototypes
    cm.container_query_create.restype = ctypes.c_void_p
    cm.container_query_create.argtypes = []
    cm.container_query_set_class.restype = None
    cm.container_query_set_class.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    cm.container_query_set_group_identifiers.restype = None
    cm.container_query_set_group_identifiers.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    cm.container_query_get_single_result.restype = ctypes.c_void_p
    cm.container_query_get_single_result.argtypes = [ctypes.c_void_p]
    cm.container_query_free.restype = None
    cm.container_query_free.argtypes = [ctypes.c_void_p]
    cm.container_copy_path.restype = ctypes.c_char_p
    cm.container_copy_path.argtypes = [ctypes.c_void_p]
    cm.container_copy_sandbox_token.restype = ctypes.c_char_p

    cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    kCFStringEncodingUTF8 = 0x08000100
    cf.CFStringCreateWithCString.restype = ctypes.c_void_p
    cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
    cf.CFArrayCreate.restype = ctypes.c_void_p
    cf.CFArrayCreate.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_long, ctypes.c_void_p]

    def make_cfarr(s):
        cfstr = cf.CFStringCreateWithCString(None, s.encode(), kCFStringEncodingUTF8)
        arr = (ctypes.c_void_p * 1)(cfstr)
        return cf.CFArrayCreate(None, arr, 1, None)

    cfarr_group = make_cfarr(GROUP_ID)

    # 4. Token arg experiments trên group query result
    p("\n[3] Token args trên group query result:")
    q = cm.container_query_create()
    cm.container_query_set_class(q, 7)
    cm.container_query_set_group_identifiers(q, cfarr_group)
    r = cm.container_query_get_single_result(q)
    p(f"    r={r}")
    if r:
        cp = cm.container_copy_path(r)
        p(f"    copy_path: {cp}")

        cm.container_copy_sandbox_token.argtypes = [ctypes.c_void_p]
        p(f"    1-arg: {cm.container_copy_sandbox_token(r)}")

        cm.container_copy_sandbox_token.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        found = False
        for part in range(0, 12):
            t = cm.container_copy_sandbox_token(r, part)
            if t:
                p(f"    2-arg part={part}: {t[:60]}")
                found = True
                break
        if not found:
            p("    2-arg: all None")

        cm.container_copy_sandbox_token.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p]
        found = False
        for part in range(0, 12):
            t = cm.container_copy_sandbox_token(r, part, None)
            if t:
                p(f"    3-arg part={part}: {t[:60]}")
                found = True
                break
        if not found:
            p("    3-arg: all None")

    cm.container_query_free(q)

    # 5. Class 2 — own app container — token có hoạt động không?
    p("\n[4] Class 2 (own app) token test:")
    q = cm.container_query_create()
    cm.container_query_set_class(q, 2)
    cm.container_query_set_group_identifiers(q, cfarr_group)
    r = cm.container_query_get_single_result(q)
    p(f"    r={r}")
    if r:
        cp = cm.container_copy_path(r)
        p(f"    copy_path: {cp}")
        cm.container_copy_sandbox_token.argtypes = [ctypes.c_void_p]
        t = cm.container_copy_sandbox_token(r)
        p(f"    token: {t[:60] if t else None}")
    cm.container_query_free(q)

    # 6. Scan class 0-30 với group id
    p("\n[5] Classes 0-30 với group id:")
    for cls in range(0, 31):
        q = cm.container_query_create()
        cm.container_query_set_class(q, cls)
        cm.container_query_set_group_identifiers(q, cfarr_group)
        r = cm.container_query_get_single_result(q)
        if r:
            cp = cm.container_copy_path(r)
            p(f"    cls={cls}: path={cp}")
        cm.container_query_free(q)

    # 7. Scan private container frameworks
    p("\n[6] Scan private container frameworks:")
    for fw in ["ContainerManagerCommon", "ContainerManagerUser", "ContainerManagerSystem", "MobileContainerManager"]:
        path = f"/System/Library/PrivateFrameworks/{fw}.framework/{fw}"
        try:
            lib = ctypes.CDLL(path)
            for sym in ["container_query_set_part", "container_query_result_get_sandbox_token",
                        "container_copy_sandbox_token", "container_copy_path"]:
                if hasattr(lib, sym):
                    p(f"    {fw}: YES {sym}")
        except OSError as e:
            p(f"    {fw}: err {e}")

    p("\n=== done ===")

if __name__ == "__main__":
    main()
