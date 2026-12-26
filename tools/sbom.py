#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Perspicio OS
"""Lista de componentes (SBOM, SPDX 2.3 em JSON) do pacote do PVault.

    tools/sbom.py ../pvault_0.1.3_amd64.deb > pvault.spdx.json
    tools/sbom.py --packages ../pvault_0.1.3_amd64.deb      # só os nomes, um por linha

Parte das dependências declaradas no .deb e segue as dependências de cada uma, com as versões
instaladas neste sistema. Rode no mesmo sistema em que o pacote foi compilado. As licenças são os
nomes curtos do arquivo de direitos autorais de cada pacote Debian: servem de índice, não de
parecer. Usa só a biblioteca padrão do Python e o dpkg.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def installed():
    fields = ["Package", "Version", "Architecture", "source:Package", "source:Version", "Pre-Depends", "Depends", "Provides", "Homepage", "db:Status-Status"]
    fmt = "\\t".join("${%s}" % f for f in fields) + "\\n"
    packages, provides = {}, {}
    for line in run("dpkg-query", "-W", "-f", fmt).splitlines():
        values = dict(zip(fields, line.split("\t")))
        if values["db:Status-Status"] != "installed":
            continue
        packages.setdefault(values["Package"], values)
        for name in names(values["Provides"]):
            provides.setdefault(name[0], []).append(values["Package"])
    return packages, provides


def names(depends):
    """[["a"], ["b", "alternativa"]] a partir de "a (>= 1), b | alternativa:any"."""
    out = []
    for part in filter(None, (p.strip() for p in depends.split(","))):
        out.append([re.split(r"[\s(:]", alt.strip())[0] for alt in part.split("|")])
    return out


def licenses(package):
    try:
        with open(f"/usr/share/doc/{package}/copyright", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return []
    return sorted(set(re.findall(r"^License:[ \t]*(\S.*?)[ \t]*$", text, re.M)))


def closure(roots, packages, provides):
    found, edges, queue, missing = {}, [], [("SPDXRef-pvault", r) for r in roots], set()
    while queue:
        parent, options = queue.pop(0)
        chosen = next((o for o in options if o in packages), None)
        if chosen is None:
            chosen = next((provides[o][0] for o in options if o in provides), None)
        if chosen is None:
            missing.add(" | ".join(options))
            continue
        edges.append((parent, chosen))
        if chosen in found:
            continue
        found[chosen] = p = packages[chosen]
        for field in ("Pre-Depends", "Depends"):
            queue += [(chosen, o) for o in names(p[field])]
    return found, edges, missing


def main():
    args = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    args.add_argument("--packages", action="store_true", help="só os nomes dos pacotes")
    args.add_argument("deb")
    args = args.parse_args()

    control = dict(re.findall(r"^(\S+): (.*)$", run("dpkg-deb", "-f", args.deb), re.M))
    packages, provides = installed()
    found, edges, missing = closure(names(control.get("Pre-Depends", "")) + names(control.get("Depends", "")), packages, provides)
    if missing:
        sys.exit("Faltam pacotes para completar a lista: " + ", ".join(sorted(missing)))
    if args.packages:
        print("\n".join(sorted(found)))
        return

    with open(args.deb, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    with open("/etc/os-release", encoding="utf-8") as f:
        system = dict(line.rstrip().split("=", 1) for line in f if "=" in line)
    distro = system.get("ID", "debian").strip('"')
    when = datetime.datetime.fromtimestamp(int(os.environ.get("SOURCE_DATE_EPOCH", datetime.datetime.now().timestamp())), datetime.timezone.utc)

    def spdx_id(name):
        return name if name.startswith("SPDXRef-") else "SPDXRef-" + re.sub(r"[^A-Za-z0-9.-]", "-", name)

    components = [{
        "SPDXID": "SPDXRef-pvault", "name": control["Package"], "versionInfo": control["Version"],
        "supplier": "Organization: Perspicio OS", "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
        "homepage": control.get("Homepage", "NOASSERTION"),
        "licenseConcluded": "MIT", "licenseDeclared": "MIT", "copyrightText": "Copyright (c) 2026 Perspicio OS",
        "checksums": [{"algorithm": "SHA256", "checksumValue": digest}],
    }]
    for name, p in sorted(found.items()):
        components.append({
            "SPDXID": spdx_id(name), "name": name, "versionInfo": p["Version"], "supplier": "NOASSERTION",
            "downloadLocation": "NOASSERTION", "filesAnalyzed": False, "homepage": p["Homepage"] or "NOASSERTION",
            "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION",
            "licenseComments": "Nomes no arquivo copyright do pacote: " + ("; ".join(licenses(name)) or "formato livre, ver o arquivo"),
            "sourceInfo": f"pacote-fonte {p['source:Package']} {p['source:Version']}",
            "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                              "referenceLocator": f"pkg:deb/{distro}/{name}@{p['Version'].replace('+', '%2B')}?arch={p['Architecture']}"}],
        })
    relations = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-pvault"}]
    relations += [{"spdxElementId": spdx_id(a), "relationshipType": "DEPENDS_ON", "relatedSpdxElement": spdx_id(b)} for a, b in sorted(set(edges))]
    json.dump({
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"pvault-{control['Version']}", "documentNamespace": f"https://github.com/PerspicioOS/pvault/spdx/{control['Version']}/{digest}",
        "creationInfo": {"created": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "creators": ["Organization: Perspicio OS", "Tool: pvault-tools-sbom.py"]},
        "packages": components, "relationships": relations,
    }, sys.stdout, ensure_ascii=False, indent=1)
    print()


if __name__ == "__main__":
    main()
