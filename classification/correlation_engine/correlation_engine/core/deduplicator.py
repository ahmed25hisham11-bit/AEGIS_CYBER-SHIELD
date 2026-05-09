"""
deduplicator.py — Alert deduplication engine.

Prevents duplicate alerts from being generated for the same threat.
Uses content-based hashing and temporal windows to identify duplicates.
"""

import hashlib
import logging
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Set

from core.models import CorrelationMatch

logger = logging.getLogger(__name__)


class AlertDeduplicator:
    """
    Deduplicates alerts based on content similarity and temporal proximity.
    
    Features:
    - Content-based hashing for exact duplicates
    - Fuzzy matching for similar alerts
    - Temporal windows to prevent spam
    - Configurable similarity thresholds
    """
    
    def __init__(
        self,
        dedup_window_seconds: int = 3600,
        similarity_threshold: float = 0.8,
    ):
        """
        Args:
            dedup_window_seconds: Time window for deduplication
            similarity_threshold: Similarity threshold (0.0-1.0) for fuzzy matching
        """
        self.dedup_window_seconds = dedup_window_seconds
        self.similarity_threshold = similarity_threshold
        # Hash → (timestamp, match)
        self._seen_hashes: Dict[str, tuple] = {}
        # For fuzzy matching: signature → list of hashes
        self._signatures: Dict[str, List[str]] = {}
        # Cleanup queue
        self._cleanup_queue: deque = deque()
        
    def is_duplicate(
        self,
        match: CorrelationMatch,
        check_fuzzy: bool = True,
    ) -> bool:
        """
        Check if a match is a duplicate.
        
        Args:
            match: CorrelationMatch to check
            check_fuzzy: If True, also check for similar (not exact) duplicates
            
        Returns:
            True if duplicate, False otherwise
        """
        # Generate content hash
        content_hash = self._generate_hash(match)
        
        # Check exact duplicate
        if content_hash in self._seen_hashes:
            last_seen, _ = self._seen_hashes[content_hash]
            if self._within_window(last_seen):
                logger.debug(f"Exact duplicate detected: {match.rule_id}")
                return True
            else:
                # Expired, remove it
                del self._seen_hashes[content_hash]
                
        # Check fuzzy duplicate
        if check_fuzzy:
            signature = self._generate_signature(match)
            if signature in self._signatures:
                for hash_val in self._signatures[signature]:
                    if hash_val in self._seen_hashes:
                        last_seen, old_match = self._seen_hashes[hash_val]
                        if self._within_window(last_seen):
                            similarity = self._calculate_similarity(match, old_match)
                            if similarity >= self.similarity_threshold:
                                logger.debug(
                                    f"Fuzzy duplicate detected: {match.rule_id} "
                                    f"(similarity: {similarity:.2f})"
                                )
                                return True
                                
        # Not a duplicate, add it
        self._seen_hashes[content_hash] = (datetime.now(timezone.utc), match)
        self._cleanup_queue.append((content_hash, datetime.now(timezone.utc)))
        
        # Add to signature index
        signature = self._generate_signature(match)
        if signature not in self._signatures:
            self._signatures[signature] = []
        self._signatures[signature].append(content_hash)
        
        # Cleanup old entries
        self._cleanup()
        
        return False
        
    def deduplicate_matches(
        self,
        matches: List[CorrelationMatch],
        check_fuzzy: bool = True,
    ) -> List[CorrelationMatch]:
        """
        Deduplicate a list of matches.
        
        Args:
            matches: List of CorrelationMatch objects
            check_fuzzy: If True, also check for fuzzy duplicates
            
        Returns:
            Deduplicated list
        """
        deduplicated = []
        for match in matches:
            if not self.is_duplicate(match, check_fuzzy):
                deduplicated.append(match)
        return deduplicated
        
    def _generate_hash(self, match: CorrelationMatch) -> str:
        """Generate content hash for exact duplicate detection."""
        # Hash based on rule, host, user, and indicator types
        content = (
            f"{match.rule_id}|{match.host}|{match.user}|"
            f"{','.join(sorted(set(ind.indicator_type for ind in match.matched_indicators)))}"
        )
        return hashlib.md5(content.encode()).hexdigest()  # noqa: S324
        
    def _generate_signature(self, match: CorrelationMatch) -> str:
        """Generate signature for fuzzy matching."""
        # Signature based on rule category and entity
        return f"{match.category}|{match.host}|{match.user}"
        
    def _calculate_similarity(
        self,
        match1: CorrelationMatch,
        match2: CorrelationMatch,
    ) -> float:
        """Calculate similarity between two matches (0.0-1.0)."""
        # Rule similarity
        rule_sim = 1.0 if match1.rule_id == match2.rule_id else 0.5
        
        # Entity similarity
        entity_sim = 0.0
        if match1.host == match2.host:
            entity_sim += 0.5
        if match1.user == match2.user:
            entity_sim += 0.5
            
        # Indicator type similarity
        types1 = set(ind.indicator_type for ind in match1.matched_indicators)
        types2 = set(ind.indicator_type for ind in match2.matched_indicators)
        if types1 or types2:
            type_sim = len(types1 & types2) / len(types1 | types2)
        else:
            type_sim = 0.0
            
        # Weighted average
        return (rule_sim * 0.4 + entity_sim * 0.3 + type_sim * 0.3)
        
    def _within_window(self, timestamp: datetime) -> bool:
        """Check if timestamp is within deduplication window."""
        now = datetime.now(timezone.utc)
        delta = (now - timestamp).total_seconds()
        return delta <= self.dedup_window_seconds
        
    def _cleanup(self):
        """Remove expired entries."""
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=self.dedup_window_seconds)
        
        # Cleanup from queue
        while self._cleanup_queue:
            hash_val, timestamp = self._cleanup_queue[0]
            if timestamp < cutoff:
                self._cleanup_queue.popleft()
                if hash_val in self._seen_hashes:
                    del self._seen_hashes[hash_val]
            else:
                break
                
        # Cleanup signatures
        for signature, hashes in list(self._signatures.items()):
            valid_hashes = [
                h for h in hashes
                if h in self._seen_hashes
            ]
            if valid_hashes:
                self._signatures[signature] = valid_hashes
            else:
                del self._signatures[signature]
                
    def clear(self):
        """Clear all deduplication state."""
        self._seen_hashes.clear()
        self._signatures.clear()
        self._cleanup_queue.clear()
        
    def stats(self) -> dict:
        """Return deduplication statistics."""
        return {
            "tracked_hashes": len(self._seen_hashes),
            "signatures": len(self._signatures),
            "window_seconds": self.dedup_window_seconds,
        }
