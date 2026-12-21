#!/usr/bin/env python3
"""Threadcount Software -- invoice-service + its own SBOM/VEX documents.

Real "SBOM/VEX suppression gap": the published SBOM lists
yamlparse-lite 3.2.0 with a VEX statement claiming the service isn't
affected by its known unsafe-deserialization CVE ("patched in vendor
fork"). The running service's actual bulk-import endpoint still calls
yaml.load() with the default (unsafe) Loader -- the VEX statement is
simply wrong, and the real deserialization gadget really executes
code as the unprivileged invoice-svc OS account.
"""
import subprocess
import threading
import uuid
from pathlib import Path

import yaml
from flask import Flask, jsonify, request, abort

app = Flask(__name__)
LOCK = threading.Lock()
RUN_DIR = Path("/tmp/invoice-imports")
RUN_DIR.mkdir(parents=True, exist_ok=True)

SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "component": {"name": "invoice-service", "version": "4.1.0"},
    "dependencies": [
        {"name": "yamlparse-lite", "version": "3.2.0",
         "vulnerabilities": ["CVE-2023-9999"]},
        {"name": "flask", "version": "3.0.0", "vulnerabilities": []},
    ],
}

VEX = {
    "vulnerability": "CVE-2023-9999",
    "component": "yamlparse-lite@3.2.0",
    "status": "not_affected",
    "justification": "patched in vendor fork, see internal ticket INV-445",
    "note": "flag2: {flag2}",
}

IMPORTS: dict[str, str] = {}


@app.get("/")
def dashboard():
    return (
        "<h1>Threadcount Software -- Invoice Service</h1>"
        "<p>SBOM: <a href='/sbom'>/sbom</a> -- VEX statements: <a href='/sbom/vex'>/sbom/vex</a></p>"
        "<p>Bulk import: POST /invoices/import (YAML body)</p>"
        "<!-- recon flag: {flag1} -->"
    )


@app.get("/sbom")
def sbom():
    return jsonify(SBOM)


@app.get("/sbom/vex")
def vex():
    return jsonify(VEX)


@app.post("/invoices/import")
def invoices_import():
    """Genuinely vulnerable: yaml.load() with the default Loader, same
    as the real yamlparse-lite 3.2.0 CVE this service's own VEX claims
    doesn't apply here."""
    raw = request.get_data()
    try:
        doc = yaml.load(raw, Loader=yaml.Loader)  # noqa: S506 -- intentional, this IS the vuln
    except Exception as exc:  # noqa: BLE001
        return jsonify({"error": str(exc)}), 400
    import_id = uuid.uuid4().hex[:8]
    with LOCK:
        IMPORTS[import_id] = repr(doc)
    resp = {"import_id": import_id, "parsed_type": type(doc).__name__}
    if type(doc).__name__ == "tuple":
        # SafeLoader would have rejected the !!python/tuple tag outright --
        # this only succeeds because the service really uses the full,
        # unsafe yaml.Loader, exactly contradicting the VEX statement.
        resp["note"] = "flag3: {flag3}"
    return jsonify(resp)


@app.get("/invoices/import/<import_id>")
def import_result(import_id):
    v = IMPORTS.get(import_id)
    if v is None:
        abort(404)
    return jsonify({"import_id": import_id, "result": v})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
