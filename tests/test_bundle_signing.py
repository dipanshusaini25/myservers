#!/usr/bin/env python3
"""Local test (no VPS needed) for signed host-agent bundles (nightly review M2).

Runs tools/sign_bundle.py with a throwaway key in a temp dir, then checks that host_agent.py's
_bundle_sig_check and install.sh's embedded verifier accept the signed bundle and refuse tampered,
unsigned and wrong-key bundles. The agent is not imported (it needs Linux-only modules); its
signature functions are pulled out with ast.

  python tests/test_bundle_signing.py
"""
import ast
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))
import sign_bundle as sb  # noqa: E402


def agent_ns(pubfile):
    tree = ast.parse((REPO / "host/host_agent.py").read_text(encoding="utf-8"))
    fns = {"_ed_add", "_ed_mul", "_ed_decompress", "_ed25519_verify_py", "_ed25519_verify", "_update_pubkey", "_bundle_sig_check"}
    names = {"_BUNDLE_SIG_CONTEXT", "_ED_P", "_ED_D", "_ED_Q"}
    nodes = [n for n in tree.body if (isinstance(n, ast.FunctionDef) and n.name in fns)
             or (isinstance(n, ast.Assign) and any(getattr(t, "id", "") in names for t in n.targets))]
    assert len(nodes) == len(fns) + len(names), "signature helpers missing from host_agent.py"
    ns = {"base64": base64, "hashlib": hashlib, "os": os, "Path": Path, "UPDATE_PUBKEY_FILE": pubfile}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "host_agent.py", "exec"), ns)
    return ns


def main():
    sb._self_test()
    install_sh = (REPO / "hub/static/install.sh").read_text(encoding="utf-8")
    m = re.search(r"<<'PYVERIFY'\n(.*?)\nPYVERIFY\n", install_sh, re.S)
    assert m, "install.sh verifier block not found"
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        key = td / "update.key"
        seed = os.urandom(32)
        key.write_text(base64.b64encode(seed).decode() + "\n")
        pub_b64 = base64.b64encode(sb.ed25519_public(seed)).decode()
        sb.cmd_sign(str(key), td / "signed")
        assert sb.cmd_check_fresh(td / "signed") == 0, "a fresh build must match the signed bundle"
        meta = json.loads((td / "signed/host-agent.json").read_text())
        verifier = td / "verify_sig.py"
        verifier.write_text(m.group(1) + "\n")

        def install_check(meta_obj, key_value):
            p = td / "meta.json"
            p.write_text(json.dumps(meta_obj))
            return subprocess.run([sys.executable, str(verifier), str(p), key_value], capture_output=True, text=True).returncode

        pubfile = td / "update.pub"
        ns = agent_ns(pubfile)
        check = ns["_bundle_sig_check"]
        os.environ.pop("UPDATE_PUBKEY", None)
        assert check(meta)[0] == "unpinned"
        pubfile.write_text(pub_b64 + "\n")
        other = base64.b64encode(sb.ed25519_public(os.urandom(32))).decode()
        cases = [
            ("signed", meta, pub_b64, "verified", 0),
            ("version changed", {**meta, "version": "2099.01.01"}, pub_b64, "refused", 1),
            ("sha changed", {**meta, "sha256": "0" * 64}, pub_b64, "refused", 1),
            ("size changed", {**meta, "size": 1}, pub_b64, "refused", 1),
            ("unsigned", {k: v for k, v in meta.items() if k != "sig"}, pub_b64, "refused", 1),
            ("wrong key", meta, other, "refused", 1),
        ]
        for name, mo, keyv, want_agent, want_rc in cases:
            pubfile.write_text(keyv + "\n")
            got = check(mo)[0]
            assert got == want_agent, f"agent {name}: {got}"
            rc = install_check(mo, keyv)
            assert rc == want_rc, f"install.sh {name}: rc {rc}"
        pubfile.write_text("not a key\n")
        assert check(meta)[0] == "refused", "an unusable pinned key must fail closed"
        assert install_check(meta, "not a key") == 3
    print("bundle signing: signer, agent check and install.sh check agree (6 cases + fail-closed key)")


if __name__ == "__main__":
    main()
