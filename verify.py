"""Checks of a VI:RP release folder with nothing but Python and openssl: signature of the feed, sizes, SHA-256.

    python3 verify.py <folder>        exit code 0 = everything matches
"""
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile


def sha(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def signed(feed: bytes, sig: bytes, key: bytes) -> bool:
    with tempfile.TemporaryDirectory() as t:
        d = pathlib.Path(t)
        (d / "k").write_bytes(bytes.fromhex("302a300506032b6570032100") + key)  # Ed25519 public key as DER
        (d / "m").write_bytes(feed)
        (d / "s").write_bytes(sig)
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", str(d / "k"), "-rawin", "-in", str(d / "m"), "-sigfile", str(d / "s")], capture_output=True)
        return r.returncode == 0


def main() -> None:
    d = pathlib.Path(sys.argv[1])
    bad = []
    keys = [line.split() for line in (d / "release.pub").read_text().splitlines() if line.strip() and not line.startswith("#")]
    feed, sig = (d / "release.json").read_bytes(), bytes.fromhex((d / "release.json.sig").read_text().strip())
    who = [k[0] for k in keys if signed(feed, sig, bytes.fromhex(k[1]))]
    if not who:
        bad.append("release.json: no key of release.pub signed it")
    m = json.loads(feed)
    for c in m["components"]:
        p = d / c["url"]
        if "/" in c["url"] or not p.is_file():
            bad.append(f"{c['url']}: not here")
        elif p.stat().st_size != c["size"] or sha(p) != c["sha256"]:
            bad.append(f"{c['url']}: size or SHA-256 differs from release.json")
    named = set()
    for line in (d / "SHA256SUMS.txt").read_text().splitlines():
        h, n = line.split()
        named.add(n)
        if not (d / n).is_file() or sha(d / n) != h:
            bad.append(f"{n}: differs from SHA256SUMS.txt")
    for need in ("VI-RP-Setup.exe", "release.json", "release.json.sig"):
        if need not in named:
            bad.append(f"{need}: not in SHA256SUMS.txt")
    if not any(n.startswith("fastermp-fork-") and n.endswith("-src.zip") for n in named):
        bad.append("the source of the client is missing (GPL-3.0)")
    for b in bad:
        print("BAD ", b)
    if bad:
        sys.exit(1)
    print(f"ok: serial {m['serial']} signed by {who[0]}, {len(named)} files")


if __name__ == "__main__":
    main()
