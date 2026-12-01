import importlib.util
spec = importlib.util.spec_from_file_location("esbuild", "/es/build/esbuild.py")
esbuild = importlib.util.module_from_spec(spec)
spec.loader.exec_module(esbuild)

cfg = esbuild.Config(
    uuid="22222222-2222-2222-2222-222222222222",
    aes_key=bytes.fromhex("4142434445464748494a4b4c4d4e4f505152535455565758595a616263646566"),
    host="http://127.0.0.1", port=8080,
    interval_s=1, jitter_pct=0, transport="http",
    commands=["shell", "getuid", "ps", "argue", "make_token", "steal_token",
              "rev2self", "getprivs", "token_store"],
)
rendered = esbuild.render_config(cfg)
with open("/es/agent_code/include/config.h", "w") as f:
    f.write(rendered)
print("RENDER_OK")
