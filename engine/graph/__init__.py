"""Asset graph APIs: legacy analytics and typed provenance model."""

from engine.evidence_correlation import EvidenceCorrelationEngine

from .core import AssetGraph
from .model import (
    Asset,
    AssetType,
    Evidence,
    Relationship,
    RelationshipType,
    TypedAssetGraph,
)

__all__ = [
    "Asset",
    "AssetGraph",
    "AssetType",
    "Evidence",
    "EvidenceCorrelationEngine",
    "Relationship",
    "RelationshipType",
    "TypedAssetGraph",
]
