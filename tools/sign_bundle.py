#!/usr/bin/env python3
"""Build and sign the host-agent bundle with an OFFLINE ed25519 key (nightly review M2).

The private key never goes in this repo or on the VPS. Keep it on your own machine (ideally also on a
USB stick or in a password manager). Hosts that have the matching public key pinned in
/etc/myservers/update.pub refuse any self-update or re-install whose bundle is not signed by it.

  1. Make a key pair once (writes KEY with mode 0600 and KEY.pub; refuses paths inside the repo):
       python tools/sign_bundle.py --genkey ~/.myservers/update.key
  2. Pin the public key on each server (one line, printed by --genkey):
       echo 'PUBKEY' > /etc/myservers/update.pub && chmod 644 /etc/myservers/update.pub
     or on a fresh install:  curl -fsSL HUB/install.sh | sudo sh -s -- --pubkey PUBKEY CODE
  3. Before each hub deploy, build + sign the bundle from host/ (writes dist/signed/):
       python tools/sign_bundle.py --key ~/.myservers/update.key
     hub-deploy.sh ships dist/signed/ if it matches the current host/ code, and refuses a stale one.

Other modes:
  --check-fresh DIR          exit 0 if DIR's signed bundle is byte-identical to a fresh build of host/
  --verify DIR --pub PUBKEY  check a signed bundle against a public key (base64 or a .pub file)

The signed message binds version, sha256 and size:  b"myservers-host-agent v1\\n<version>\\n<sha256>\\n<size>\\n".
Pure-Python ed25519 (RFC 8032 reference); no third-party packages needed.
"""
import argparse
import base64
import gzip
import hashlib
import io
import json
import os
import re
import sys
import tarfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HOST_DIR = REPO / "host"
DEFAULT_OUT = REPO / "dist" / "signed"
SIG_CONTEXT = b"myservers-host-agent v1\n"

# --------------------------------------------------------------------------- ed25519 (RFC 8032 section 6)
_P = 2 ** 255 - 19
_D = -121665 * pow(121666, _P - 2, _P) % _P
_Q = 2 ** 252 + 27742317777372353535851937790883648493
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _add(a, b):
    x = (a[1] - a[0]) * (b[1] - b[0]) % _P
    y = (a[1] + a[0]) * (b[1] + b[0]) % _P
    c = 2 * a[3] * b[3] * _D % _P
    dd = 2 * a[2] * b[2] % _P
    e, f, g, h = y - x, dd - c, dd + c, y + x
    return (e * f, g * h, f * g, e * h)


def _mul(s, pt):
    acc = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            acc = _add(acc, pt)
        pt = _add(pt, pt)
        s >>= 1
    return acc


def _equal(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % _P == 0 and (a[1] * b[2] - b[1] * a[2]) % _P == 0


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_GY = 4 * pow(5, _P - 2, _P) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def _compress(pt):
    zinv = pow(pt[2], _P - 2, _P)
    x, y = pt[0] * zinv % _P, pt[1] * zinv % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(raw):
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


def _expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def _hq(data):
    return int.from_bytes(hashlib.sha512(data).digest(), "little") % _Q


def ed25519_public(seed):
    return _compress(_mul(_expand(seed)[0], _G))


def ed25519_sign(seed, msg):
    a, prefix = _expand(seed)
    pub = _compress(_mul(a, _G))
    r = _hq(prefix + msg)
    big_r = _compress(_mul(r, _G))
    s = (r + _hq(big_r + pub + msg) * a) % _Q
    return big_r + int.to_bytes(s, 32, "little")


def ed25519_verify(pub, msg, sig):
    if len(pub) != 32 or len(sig) != 64:
        return False
    a_pt = _decompress(pub)
    r_pt = _decompress(sig[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _Q:
        return False
    return _equal(_mul(s, _G), _add(r_pt, _mul(_hq(sig[:32] + pub + msg), a_pt)))


def _self_test():
    # RFC 8032 test vector 1 (empty message).
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
                        "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert ed25519_public(seed) == pub, "ed25519 self-test: public key"
    assert ed25519_sign(seed, b"") == sig, "ed25519 self-test: signature"
    assert ed25519_verify(pub, b"", sig) and not ed25519_verify(pub, b"x", sig), "ed25519 self-test: verify"


# --------------------------------------------------------------------------- bundle


def signed_message(version, sha256_hex, size):
    return SIG_CONTEXT + f"{version}\n{sha256_hex}\n{int(size)}\n".encode("utf-8")


def key_id(pub):
    return hashlib.sha256(pub).hexdigest()[:16]


def _bundle_files():
    """(archive name, path, mode) for everything hub-deploy.sh stages into hub/_host/."""
    files = [("host_agent.py", HOST_DIR / "host_agent.py", 0o755),
             ("myservers-host.service", HOST_DIR / "myservers-host.service", 0o644)]
    for p in sorted(HOST_DIR.glob("*.slice")) + sorted(HOST_DIR.glob("*.sh")):
        files.append((p.name, p, 0o755 if p.suffix == ".sh" else 0o644))
    for p in sorted((HOST_DIR / "static").rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc":
            files.append(("static/" + p.relative_to(HOST_DIR / "static").as_posix(), p, 0o644))
    return files


def build_bundle():
    """Deterministic tar.gz of host/ (sorted, uid/gid 0, mtime 0, LF line endings for text)."""
    raw = io.BytesIO()
    dirs = set()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tf:
        def add_dir(name):
            if name in dirs:
                return
            dirs.add(name)
            ti = tarfile.TarInfo("./" + name)
            ti.type, ti.mode, ti.mtime, ti.uid, ti.gid = tarfile.DIRTYPE, 0o755, 0, 0, 0
            tf.addfile(ti)
        for name, path, mode in _bundle_files():
            parts = name.split("/")[:-1]
            for i in range(1, len(parts) + 1):
                add_dir("/".join(parts[:i]))
            data = path.read_bytes()
            if path.suffix in (".py", ".service", ".sh", ".slice", ".html", ".js", ".css", ".json", ".txt", ".svg"):
                data = data.replace(b"\r\n", b"\n")
            ti = tarfile.TarInfo("./" + name)
            ti.size, ti.mode, ti.mtime, ti.uid, ti.gid = len(data), mode, 0, 0, 0
            tf.addfile(ti, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0, compresslevel=9) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def agent_version():
    m = re.search(r"""^VERSION\s*=\s*['"]([^'"]+)['"]""", (HOST_DIR / "host_agent.py").read_text(encoding="utf-8"), re.M)
    if not m:
        sys.exit("Could not find VERSION in host/host_agent.py")
    return m.group(1)


def read_seed(path):
    txt = Path(path).expanduser().read_text(encoding="utf-8").strip()
    seed = base64.b64decode(txt.split()[-1])
    if len(seed) != 32:
        sys.exit(f"{path} is not an ed25519 private key made by --genkey")
    return seed


def read_pub(value):
    p = Path(value).expanduser()
    txt = p.read_text(encoding="utf-8") if p.is_file() else value
    for tok in txt.split():
        try:
            raw = base64.b64decode(tok, validate=True)
        except ValueError:
            continue
        if len(raw) == 32:
            return raw
    sys.exit(f"No ed25519 public key found in {value}")


def _inside_repo(path):
    try:
        Path(path).expanduser().resolve().relative_to(REPO)
        return True
    except ValueError:
        return False


def cmd_genkey(path):
    path = Path(path).expanduser()
    if _inside_repo(path):
        sys.exit("Refusing to write the private key inside the repo. Use a path like ~/.myservers/update.key")
    if path.exists():
        sys.exit(f"{path} already exists; not overwriting a key.")
    path.parent.mkdir(parents=True, exist_ok=True)
    seed = os.urandom(32)
    pub = ed25519_public(seed)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(base64.b64encode(seed).decode() + "\n")
    pub_b64 = base64.b64encode(pub).decode()
    Path(str(path) + ".pub").write_text(pub_b64 + "\n", encoding="utf-8")
    print(f"Private key: {path}  (keep it offline and backed up; never copy it to the server)")
    print(f"Public key:  {path}.pub  key id {key_id(pub)}")
    print("")
    print("Pin it on each server (as root):")
    print(f"  echo '{pub_b64}' > /etc/myservers/update.pub && chmod 644 /etc/myservers/update.pub")


def cmd_sign(key_path, out_dir):
    seed = read_seed(key_path)
    pub = ed25519_public(seed)
    bundle = build_bundle()
    version = agent_version()
    sha = hashlib.sha256(bundle).hexdigest()
    sig = ed25519_sign(seed, signed_message(version, sha, len(bundle)))
    assert ed25519_verify(pub, signed_message(version, sha, len(bundle)), sig)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "host-agent.tar.gz").write_bytes(bundle)
    meta = {"version": version, "sha256": sha, "size": len(bundle), "sig_alg": "ed25519",
            "sig": base64.b64encode(sig).decode(), "key_id": key_id(pub)}
    (out / "host-agent.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(f"Signed {version}: sha256 {sha[:16]}..., {len(bundle)} bytes, key id {key_id(pub)} -> {out}")


def _load_signed(dir_):
    d = Path(dir_)
    meta = json.loads((d / "host-agent.json").read_text(encoding="utf-8"))
    bundle = (d / "host-agent.tar.gz").read_bytes()
    return meta, bundle


def cmd_check_fresh(dir_):
    try:
        meta, bundle = _load_signed(dir_)
    except (OSError, ValueError) as err:
        print(f"no signed bundle: {err}")
        return 2
    fresh = build_bundle()
    if fresh != bundle or hashlib.sha256(bundle).hexdigest() != meta.get("sha256") or meta.get("version") != agent_version():
        print(f"STALE: {dir_} was signed for {meta.get('version')} but host/ has changed since. Re-run: "
              "python tools/sign_bundle.py --key ~/.myservers/update.key")
        return 1
    print(f"fresh: {meta['version']} signed by key {meta.get('key_id')}")
    return 0


def cmd_verify(dir_, pub_value):
    meta, bundle = _load_signed(dir_)
    pub = read_pub(pub_value)
    sha = hashlib.sha256(bundle).hexdigest()
    ok = (sha == meta.get("sha256") and len(bundle) == int(meta.get("size") or 0)
          and ed25519_verify(pub, signed_message(meta["version"], sha, len(bundle)), base64.b64decode(meta.get("sig", ""))))
    print("signature OK" if ok else "signature BAD")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--genkey", metavar="KEYFILE")
    g.add_argument("--key", metavar="KEYFILE", help="build + sign host/ with this private key")
    g.add_argument("--check-fresh", metavar="DIR")
    g.add_argument("--verify", metavar="DIR")
    g.add_argument("--self-test", action="store_true")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--pub", help="public key (base64 or .pub file) for --verify")
    a = ap.parse_args()
    _self_test()
    if a.self_test:
        print("ed25519 self-test OK")
        return 0
    if a.genkey:
        cmd_genkey(a.genkey)
        return 0
    if a.key:
        cmd_sign(a.key, a.out)
        return 0
    if a.check_fresh:
        return cmd_check_fresh(a.check_fresh)
    if not a.pub:
        ap.error("--verify needs --pub")
    return cmd_verify(a.verify, a.pub)


if __name__ == "__main__":
    sys.exit(main())
