from collections import defaultdict
from typing import Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.api.deps import get_current_user
from app.db.base import get_db
from app.db.models import Incident, User
from app.services.mitre import MITRE_TACTICS, get_technique, list_all_techniques

router = APIRouter(prefix="/mitre", tags=["MITRE ATT&CK"])


@router.get("/tactics")
def list_tactics(_user: User = Depends(get_current_user)):
    return {"tactics": MITRE_TACTICS}


@router.get("/techniques")
def list_techniques(
    tactic: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    incidents = db.query(Incident).all()
    hit_map: Dict[str, List[Dict]] = defaultdict(list)
    for inc in incidents:
        for m in inc.mitre_mappings or []:
            tid = str(m.get("technique_id", "")).upper()
            if tid:
                hit_map[tid].append(
                    {
                        "incident_id": inc.id,
                        "incident_code": inc.incident_code,
                        "title": inc.title,
                        "severity": inc.severity,
                    }
                )

    items = []
    for tech in list_all_techniques():
        if tactic and tech["tactic"].lower() != tactic.lower():
            continue
        if search:
            term = search.lower()
            if term not in tech["technique_id"].lower() and term not in tech["name"].lower() and term not in tech["description"].lower():
                continue
        observed = hit_map.get(tech["technique_id"], [])
        items.append(
            {
                **tech,
                "incident_count": len(observed),
                "observed_incidents": observed[:5],
            }
        )
    return {"techniques": items, "total": len(items), "tactics": MITRE_TACTICS}


@router.get("/techniques/{technique_id}")
def get_technique_detail(
    technique_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    tech = get_technique(technique_id)
    if not tech:
        raise HTTPException(status_code=404, detail="MITRE ATT&CK technique not found in verified catalog.")
    incidents = db.query(Incident).all()
    linked = []
    for inc in incidents:
        if any(str(m.get("technique_id", "")).upper() == tech["technique_id"] for m in (inc.mitre_mappings or [])):
            linked.append(
                {
                    "id": inc.id,
                    "incident_code": inc.incident_code,
                    "title": inc.title,
                    "severity": inc.severity,
                    "status": inc.status,
                    "risk_score": inc.risk_score,
                }
            )
    return {**tech, "linked_incidents": linked}
