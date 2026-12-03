from __future__ import annotations


def normalize_atlas(payload: dict) -> dict:
    """Normalize MITRE ATLAS STIX or the public AdversaryGraph web data shape."""
    field = "objects" if payload.get("type") == "bundle" else "techniques"
    rows = payload.get(field, [])
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError(f"{field} must be an array of objects")
    if field == "objects":
        for row in rows:
            refs = row.get("external_references", [])
            if not isinstance(refs, list) or any(not isinstance(ref, dict) for ref in refs):
                raise ValueError("external_references must be an array of objects")
    if payload.get("type") == "bundle":
        techniques = [
            {
                "id": next((ref.get("external_id") for ref in obj.get("external_references", []) if ref.get("external_id")), obj.get("id")),
                "name": obj.get("name", ""),
                "description": obj.get("description", ""),
            }
            for obj in payload.get("objects", [])
            if obj.get("type") == "attack-pattern" and not obj.get("revoked")
        ]
    else:
        techniques = [
            {"id": item.get("id"), "name": item.get("name", ""), "description": item.get("description", "")}
            for item in payload.get("techniques", [])
        ]
    return {"framework": "MITRE ATLAS", "techniques": techniques, "technique_count": len(techniques)}
