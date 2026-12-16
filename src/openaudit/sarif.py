"""SARIF 2.1.0 with stable AST identities and a lossless baseline inventory."""

from __future__ import annotations

from urllib.parse import quote

from . import __version__
from .baseline import IDENTITY
from .util import canonical, sha


def level(severity):
    return {"critical": "error", "high": "error", "medium": "warning", "low": "note"}[severity]


def export(doc: dict) -> dict:
    definitions = []
    for row in doc["rules"]:
        definitions.append(
            {
                "id": row["code"],
                "shortDescription": {"text": row["name"]},
                "fullDescription": {"text": row["guidance"]},
                "defaultConfiguration": {"level": level(row["severity"])},
                "properties": {"tags": [row["cwe"], row["owasp"]]},
            }
        )
    results = []
    inventory = []
    for entry in doc["findings"]:
        inventory.append(
            {key: entry[key] for key in ("rule", "path", "first_seen", "suppressed", "fingerprint")}
        )
        location = {
            "artifactLocation": {"uri": quote(entry["path"], safe="/")},
            "region": {"startLine": entry["line"], "endLine": entry["end_line"]},
        }
        result = {
            "ruleId": entry["rule"],
            "level": level(entry["severity"]),
            "message": {"text": entry["detail"] + ". " + entry["guidance"]},
            "locations": [{"physicalLocation": location}],
            "partialFingerprints": {IDENTITY: entry["fingerprint"]},
            "properties": {
                "firstSeen": entry["first_seen"],
                "due": entry["due"],
                "relativePath": entry["path"],
                "suppressed": entry["suppressed"],
                "tags": [entry["cwe"], entry["owasp"]],
                "severity": entry["severity"],
                "status": entry["state"],
            },
        }
        if entry["suppressed"]:
            result["suppressions"] = [
                {
                    "kind": "inSource",
                    "status": "accepted",
                    "justification": "Local inline directive. Review exception register.",
                }
            ]
        elif doc["baseline"]:
            result["baselineState"] = "new" if entry["state"] == "new" else "unchanged"
        results.append(result)
    driver = {"name": "OpenAudit", "semanticVersion": __version__, "rules": definitions}
    document = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": driver},
                "results": results,
                "invocations": [
                    {"executionSuccessful": True, "exitCode": doc["summary"]["exit_code"]}
                ],
                "properties": {
                    "openaudit": {
                        "scan": doc["scan"],
                        "inventorySha256": sha(canonical(inventory)),
                        "digest": doc["digest"],
                        "summary": doc["summary"],
                    }
                },
            }
        ],
    }
    # Bind both location and provenance fields, excluding just this embedded checksum.
    props = document["runs"][0]["properties"]["openaudit"]
    props["documentSha256"] = sha(canonical(document))
    return document
