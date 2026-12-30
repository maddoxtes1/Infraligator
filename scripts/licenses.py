#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
"""Textes des licences de tout ce qui est compilé dans les programmes livrés.
MIT, BSD, ISC et Apache demandent de les joindre à chaque version publiée.
Usage : scripts/licenses.py > LICENCES-TIERCES.txt
Échoue si un composant n'a ni texte ni licence déclarée."""
import json, pathlib, re, subprocess, sys

root = pathlib.Path(__file__).resolve().parent.parent
run = lambda *a: subprocess.run(a, check=True, capture_output=True, text=True, cwd=root).stdout
SHIPPED = [
    ("infra-agent", "x86_64-unknown-linux-musl"), ("infra-agent", "aarch64-unknown-linux-musl"),
    ("infra-dash", "x86_64-unknown-linux-musl"), ("infra-ui", "wasm32-unknown-unknown"),
    ("infra-sign", "x86_64-unknown-linux-musl"), ("infra-sign", "x86_64-pc-windows-gnu"),
]
used = set()
for crate, target in SHIPPED:
    for line in run("cargo", "tree", "--locked", "-e", "normal", "--prefix", "none", "-p", crate, "--target", target).splitlines():
        name, version = line.split()[:2]
        used.add((name, version.lstrip("v")))
texts, missing = {}, []
for p in json.loads(run("cargo", "metadata", "--locked", "--format-version", "1"))["packages"]:
    if (p["name"], p["version"]) not in used or not p["source"]:
        continue
    who = f"{p['name']} {p['version']} ({p['license'] or 'voir le texte'})"
    here = pathlib.Path(p["manifest_path"]).parent
    files = sorted(f for f in here.iterdir() if f.is_file() and re.match(r"(?i)(licen[sc]e|copying|notice|copyright)", f.name))
    if not files:
        if not p["license"]:
            sys.exit(f"aucune licence pour {who}")
        missing.append(f"{who}, {', '.join(p['authors']) or 'auteurs'} : {p['repository'] or ''}")
    for f in files:
        texts.setdefault(f.read_text(encoding="utf-8", errors="replace").strip(), []).append(who)
vendor = root / "crates/infra-ui/static/vendor"
for who, f in (("xterm.js 6.0.0 et addon-fit 0.11.0 (MIT)", "xterm.LICENSE"), ("Nunito (OFL-1.1)", "nunito-OFL.txt")):
    texts.setdefault((vendor / f).read_text(encoding="utf-8").strip(), []).append(who)
bar = "=" * 79
print("Infraligator contient ces composants, chacun sous sa propre licence.\nInfraligator contains these components, each under its own licence.\n")
print("SQLite est dans le domaine public. Les programmes Linux contiennent aussi musl (MIT, musl-libc.org)\net la bibliothèque standard de Rust (MIT ou Apache-2.0, rust-lang.org).")
if missing:
    print("\nSans fichier de licence dans leur paquet ; la licence déclarée s'applique :\n" + "\n".join("  " + m for m in sorted(missing)))
for t, who in sorted(texts.items(), key=lambda x: sorted(x[1])[0].lower()):
    print(f"\n{bar}\n" + "\n".join(sorted(set(who))) + f"\n{bar}\n\n{t}")
