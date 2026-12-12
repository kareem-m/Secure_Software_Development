from dataclasses import dataclass, asdict
from typing import Optional


@dataclass
class Finding:
    id: str
    scanner: str
    rule_id: str
    title: str
    file: str
    line: Optional[int]
    severity: str
    confidence: str
    description: str
    evidence: str
    cwe: Optional[str] = None
    stride_category: Optional[str] = None
    validated: bool = False
    human_review_required: bool = True

    def to_dict(self):
        return asdict(self)
