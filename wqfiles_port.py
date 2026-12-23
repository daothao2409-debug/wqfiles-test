#!/usr/bin/env python3
# wqfiles_port.py v6.4 — probe từng bước
import os, sys, ctypes

def p(*a): print(*a, flush=True)

p("=== v6.4 start ===")
p(f"pid={os.getpid()}")

cm = ctypes.CDLL("/usr/lib/system/libsystem_containermanager.dylib")
p("[+] cm loaded")

# Probe 1: query create
p("[P1] container_query_create()")
cm.container_query_create.restype = ctypes.c_void_p
cm.container_query_create.argtypes = []
q = cm.container_query_create()
p(f"    q={q}")

p("[P2] container_query_free(q)")
cm.container_query_free.restype = None
cm.container_query_free.argtypes = [ctypes.c_void_p]
cm.container_query_free(q)
p("    freed OK")

# Probe 3: container_copy_path on query result từ API query
p("[P3] query -> result -> copy_path")
cm.container_query_set_class.restype = None
cm.container_query_set_class.argtypes = [ctypes.c_void_p, ctypes.c_uint]
cm.container_query_get_single_result.restype = ctypes.c_void_p
cm.container_query_get_single_result.argtypes = [ctypes.c_void_p]
cm.container_copy_path.restype = ctypes.c_char_p
cm.container_copy_path.argtypes = [ctypes.c_void_p]
cm.container_copy_sandbox_token.restype = ctypes.c_char_p
cm.container_copy_sandbox_token.argtypes = [ctypes.c_void_p]

q2 = cm.container_query_create()
p(f"    q2={q2}")
cm.container_query_set_class(q2, 7)  # appGroup
p("    set_class(7) OK")
r = cm.container_query_get_single_result(q2)
p(f"    r={r}")
if r:
    cp = cm.container_copy_path(r)
    p(f"    copy_path(r)={cp}")
    tok = cm.container_copy_sandbox_token(r)
    p(f"    copy_sandbox_token(r)={tok[:60] if tok else None}")
cm.container_query_free(q2)
p("    freed q2")

# Probe 4: container_copy_from_path 1 arg (trong process sạch)
p("[P4] container_copy_from_path(own) 1-arg")
cm.container_copy_from_path.restype = ctypes.c_void_p
cm.container_copy_from_path.argtypes = [ctypes.c_char_p]
own = os.path.expanduser("~/Documents")
p(f"    own={own}")
p("    calling...")
c = cm.container_copy_from_path(own.encode())
p(f"    c={c}")

p("=== done ===")
