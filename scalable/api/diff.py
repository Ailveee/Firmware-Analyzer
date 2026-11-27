"""Compare two finished analyses. Pure functions over the stored job detail."""

HARDENING_KEYS = ("executables", "no_canary", "no_nx", "no_pie", "relro_none", "relro_full")
RANK = {"high": 0, "medium": 1, "low": 2}


def _data(detail, agent):
    for f in detail["findings"]:
        if f["agent"] == agent:
            return f["data"] or {}
    return None


def _set_diff(old, new):
    o, n = set(old), set(new)
    return {"added": sorted(n - o), "removed": sorted(o - n)}


def _components(detail):
    return (_data(detail, "cve") or {}).get("software_versions", {}) or {}


def _services(detail):
    sv = _data(detail, "services")
    if not sv or "error" in sv:
        return None
    return {s["service"]: s.get("startup_evidence", "none") for s in sv.get("services", [])}


def _hardening(detail):
    hd = _data(detail, "hardening")
    if not hd or "error" in hd or not hd.get("summary"):
        return None
    return {k: hd["summary"].get(k, 0) for k in HARDENING_KEYS}


def _secrets(detail):
    fs = _data(detail, "filesystem") or {}
    return {
        "credentials": [c["file"] for c in fs.get("hardcoded_creds", [])],
        "private_keys": list(fs.get("private_keys_found", [])),
        "weak_accounts": [f"{a['user']} in {a['file']}" for a in fs.get("weak_accounts", [])],
        "debug_services": list(fs.get("debug_services", [])),
    }


def _chains(detail):
    return {(c["severity"], c["statement"]) for c in detail["exploit_chains"]}


def _chain_list(items):
    return [{"severity": s, "statement": t} for s, t in sorted(items, key=lambda x: (RANK.get(x[0], 9), x[1]))]


def _summary(detail):
    job = detail["job"]
    return {"id": str(job["id"]), "filename": job["firmware_filename"],
            "sha256": job["firmware_sha256"], "submitted_at": job["submitted_at"]}


def compare(old, new):
    oc, nc = _components(old), _components(new)
    components = {
        "added": [{"name": k, "version": nc[k]} for k in sorted(set(nc) - set(oc))],
        "removed": [{"name": k, "version": oc[k]} for k in sorted(set(oc) - set(nc))],
        "changed": [{"name": k, "from": oc[k], "to": nc[k]} for k in sorted(set(oc) & set(nc)) if oc[k] != nc[k]],
    }

    osv, nsv = _services(old), _services(new)
    services = None
    if osv is not None and nsv is not None:
        services = {
            "added": sorted(set(nsv) - set(osv)),
            "removed": sorted(set(osv) - set(nsv)),
            "status_changed": [{"service": k, "from": osv[k], "to": nsv[k]}
                               for k in sorted(set(osv) & set(nsv)) if osv[k] != nsv[k]],
        }

    oh, nh = _hardening(old), _hardening(new)
    hardening = {"old": oh, "new": nh} if oh and nh else None

    osec, nsec = _secrets(old), _secrets(new)
    secrets = {k: _set_diff(osec[k], nsec[k]) for k in osec}

    ochains, nchains = _chains(old), _chains(new)
    chains = {"added": _chain_list(nchains - ochains), "removed": _chain_list(ochains - nchains)}

    total = len(components["added"]) + len(components["removed"]) + len(components["changed"])
    if services:
        total += len(services["added"]) + len(services["removed"]) + len(services["status_changed"])
    if hardening:
        total += sum(1 for k in HARDENING_KEYS if oh[k] != nh[k])
    total += sum(len(v["added"]) + len(v["removed"]) for v in secrets.values())
    total += len(chains["added"]) + len(chains["removed"])

    o, n = _summary(old), _summary(new)
    return {
        "old": o, "new": n,
        "identical_image": bool(o["sha256"]) and o["sha256"] == n["sha256"],
        "components": components, "services": services, "hardening": hardening,
        "secrets": secrets, "chains": chains, "total_changes": total,
    }
