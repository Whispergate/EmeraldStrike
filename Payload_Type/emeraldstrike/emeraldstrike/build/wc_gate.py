import importlib.util

def load_esbuild():
    spec = importlib.util.spec_from_file_location("esbuild", "/es/build/esbuild.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

def render(esbuild, commands):
    cfg = esbuild.Config(
        uuid="22222222-2222-2222-2222-222222222222",
        aes_key=bytes.fromhex("4142434445464748494a4b4c4d4e4f505152535455565758595a616263646566"),
        host="http://127.0.0.1", port=8080,
        interval_s=1, jitter_pct=0, transport="http",
        commands=commands,
    )
    rendered = esbuild.render_config(cfg)
    with open("/es/agent_code/include/config.h", "w") as f:
        f.write(rendered)

# pass 1: seed the registry with the new template lines (rportfwd_local)
esbuild = load_esbuild()
render(esbuild, ["shell", "getuid", "ps"])

# pass 2: fresh registry now knows rportfwd_local; render the real set
esbuild = load_esbuild()
WANT = ["shell", "getuid", "ps", "argue", "make_token", "steal_token",
        "rev2self", "getprivs", "token_store", "rportfwd", "rportfwd_local", "dllinject", "beacon_gate", "checkin", "data_store", "execute_assembly", "inline_execute"]
missing = [c for c in WANT if c not in esbuild.COMMANDS]
if missing:
    print("REGISTRY_MISSING:", missing)
    raise SystemExit(1)
render(esbuild, WANT)
print("RENDER_OK")
