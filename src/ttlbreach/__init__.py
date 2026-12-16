"""ttlbreach - data retention TTL policy breach verifier.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("TB001", 'pii retained forever', "critical", 'PII field has no TTL and no deletion path'),
    Rule("TB002", 'ttl exceeds policy cap', "high", 'field ttl_days is above the policy maximum'),
    Rule("TB003", 'no deletion path', "high", 'field has a TTL but no deletion job'),
    Rule("TB004", 'unmarked pii by name', "medium", 'field name looks like PII but flag is false'),
)
RULE_BY_ID = {r.id: r for r in RULES}


_PII_NAME = ("phone", "email", "address", "idcard", "ssn", "mobile", "姓名", "手机")


def audit_text(text: str, source: str = "manifest.json") -> Report:
    try:
        data = json.loads(text)
    except (ValueError, TypeError) as exc:
        r = Report()
        r.errors.append(str(exc))
        return r
    cap = data.get("policy_max_ttl_days") or 0
    findings = []
    for i, f in enumerate(data.get("fields", []), 1):
        name = str(f.get("name", ""))
        pii = bool(f.get("pii", False))
        ttl = f.get("ttl_days")
        delete = f.get("delete_path")
        looks_pii = any(h in name.lower() for h in _PII_NAME)
        if pii and ttl is None and not delete:
            findings.append(make(RULE_BY_ID, source, i, "TB001", f"field={name} ttl=null delete=null"))
        if isinstance(ttl, (int, float)) and ttl > cap:
            findings.append(make(RULE_BY_ID, source, i, "TB002", f"field={name} ttl={ttl} cap={cap}"))
        if ttl is not None and not delete:
            findings.append(make(RULE_BY_ID, source, i, "TB003", f"field={name} delete=none"))
        if looks_pii and not pii:
            findings.append(make(RULE_BY_ID, source, i, "TB004", f"field={name} pii=false by name"))
    return build_report(findings, scanned=len(data.get("fields", [])))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
