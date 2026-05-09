from pydantic import BaseModel, Field, validator
from typing import List, Optional, Dict, Any
from datetime import datetime

class EvidenceItem(BaseModel):
    id: int
    timestamp: str
    source: str
    description: str
    risk_score: float = Field(default=0.0, ge=0, le=100)
    severity: str = "low"
    tags: List[str] = []
    raw_log: Optional[str] = None
    parsed_fields: Dict[str, Any] = {}
    mitre_technique: Optional[str] = None
    mitre_name: Optional[str] = None

class AttackStep(BaseModel):
    step: int
    time: str
    event: str
    severity: str
    evidence_id: Optional[int] = None

class MitreTechnique(BaseModel):
    id: str
    name: str
    tactic: str

class Incident(BaseModel):
    id: int
    incident_id: str
    title: str
    summary: str
    affected_host: str
    affected_user: str = "System"
    status: str = "Open"
    severity: str
    risk_score: float
    attack_timeline: List[AttackStep] = []
    mitre_techniques: List[MitreTechnique] = []
    correlated_evidence: List[str] = []
    notes: Optional[str] = ""
    created_at: float

class TimelineEvent(BaseModel):
    id: int
    timestamp: str
    event: str
    description: str
    process: Optional[str] = None
    related_ip: Optional[str] = "N/A"
    host: str
    type: str
    severity: str
    risk_score: float
    created_at: float

class GraphNode(BaseModel):
    id: str
    label: str
    group: str
    severity: str = "low"
    data: Optional[Dict[str, Any]] = None

class GraphEdge(BaseModel):
    from_node: str = Field(alias="from")
    to_node: str = Field(alias="to")
    label: Optional[str] = None
    arrows: str = "to"

class AttackGraph(BaseModel):
    nodes: List[GraphNode]
    edges: List[GraphEdge]

class FusionReport(BaseModel):
    generated_at: str
    summary: Dict[str, Any]
    details: Dict[str, Any]
    attack_graph: Optional[AttackGraph] = None
