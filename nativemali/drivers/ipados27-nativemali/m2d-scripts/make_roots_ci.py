#!/usr/bin/env python3
"""CI helper: sign OS/SystemOS VerifiedRoot policies with the operator owner key and build VROOTB01 bundle."""
import importlib.util, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("sbs", HERE / "sign_and_build_seed.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

qpath = HERE / "qualified-inputs.json"
qualified = json.loads(qpath.read_text())["volumes"]
priv, pub = m.ensure_owner_key()
signed = m.sign_policies(qualified, priv, pub)

headers = [Path(v["header"]).read_bytes() for v in signed]
assert all(len(h) == 544 for h in headers), "unexpected policy header size"
off = 32 + 16 * len(headers)
idx = bytearray()
for h in headers:
    idx.extend(struct.pack("<QQ", off, len(h)))
    off += len(h)
bundle = struct.pack("<8sQQQ", b"VROOTB01", 1, len(headers), off) + bytes(idx) + b"".join(headers)
(HERE / "ipados27-root-policies.bin").write_bytes(bundle)
print("VROOTB01 bundle", len(bundle), "bytes; headers", len(headers))
