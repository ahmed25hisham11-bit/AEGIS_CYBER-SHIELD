"""
graph_correlation.py — Graph-based correlation engine.

Builds relationship graphs between entities (User → Host → Process → Network)
to detect complex attack patterns that span multiple entities.
"""

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

from core.indicator_engine import Indicator

logger = logging.getLogger(__name__)


@dataclass
class GraphNode:
    """A node in the correlation graph."""
    node_id: str
    node_type: str  # "user", "host", "process", "ip", "domain"
    attributes: dict = field(default_factory=dict)
    indicators: List[Indicator] = field(default_factory=list)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None


@dataclass
class GraphEdge:
    """An edge connecting two nodes in the graph."""
    source_id: str
    target_id: str
    edge_type: str  # "accesses", "executes", "connects_to", "runs_on"
    indicators: List[Indicator] = field(default_factory=list)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    weight: float = 1.0  # Edge weight based on frequency/severity


class CorrelationGraph:
    """
    Graph-based correlation engine that models relationships between entities.
    
    Detects patterns like:
    - User → Host → Process → Network (lateral movement)
    - Process → Network → External Domain (exfiltration)
    - User → Process → Privilege Escalation (privilege abuse)
    """
    
    def __init__(self):
        self.nodes: Dict[str, GraphNode] = {}
        self.edges: Dict[Tuple[str, str], GraphEdge] = {}
        self._node_indicators: Dict[str, List[Indicator]] = defaultdict(list)
        
    def add_indicator(self, indicator: Indicator):
        """Add an indicator and update the graph."""
        # Create/update nodes
        user_node_id = f"user:{indicator.user}"
        host_node_id = f"host:{indicator.host}"
        ip_node_id = f"ip:{indicator.source_ip}" if indicator.source_ip else None
        
        # User node
        if user_node_id not in self.nodes:
            self.nodes[user_node_id] = GraphNode(
                node_id=user_node_id,
                node_type="user",
                attributes={"username": indicator.user},
                first_seen=indicator.timestamp,
                last_seen=indicator.timestamp,
            )
        else:
            node = self.nodes[user_node_id]
            node.indicators.append(indicator)
            if indicator.timestamp < node.first_seen or node.first_seen is None:
                node.first_seen = indicator.timestamp
            if indicator.timestamp > node.last_seen or node.last_seen is None:
                node.last_seen = indicator.timestamp
                
        # Host node
        if host_node_id not in self.nodes:
            self.nodes[host_node_id] = GraphNode(
                node_id=host_node_id,
                node_type="host",
                attributes={"hostname": indicator.host},
                first_seen=indicator.timestamp,
                last_seen=indicator.timestamp,
            )
        else:
            node = self.nodes[host_node_id]
            node.indicators.append(indicator)
            if indicator.timestamp < node.first_seen or node.first_seen is None:
                node.first_seen = indicator.timestamp
            if indicator.timestamp > node.last_seen or node.last_seen is None:
                node.last_seen = indicator.timestamp
                
        # IP node
        if ip_node_id and ip_node_id not in self.nodes:
            self.nodes[ip_node_id] = GraphNode(
                node_id=ip_node_id,
                node_type="ip",
                attributes={"ip_address": indicator.source_ip},
                first_seen=indicator.timestamp,
                last_seen=indicator.timestamp,
            )
        elif ip_node_id:
            node = self.nodes[ip_node_id]
            node.indicators.append(indicator)
            if indicator.timestamp < node.first_seen or node.first_seen is None:
                node.first_seen = indicator.timestamp
            if indicator.timestamp > node.last_seen or node.last_seen is None:
                node.last_seen = indicator.timestamp
                
        # Create edges based on indicator type
        self._create_edges(indicator, user_node_id, host_node_id, ip_node_id)
        
    def _create_edges(
        self,
        indicator: Indicator,
        user_id: str,
        host_id: str,
        ip_id: Optional[str],
    ):
        """Create edges based on indicator relationships."""
        ind_type = indicator.indicator_type
        
        # User → Host (accesses)
        edge_key = (user_id, host_id)
        if edge_key not in self.edges:
            self.edges[edge_key] = GraphEdge(
                source_id=user_id,
                target_id=host_id,
                edge_type="accesses",
                first_seen=indicator.timestamp,
                last_seen=indicator.timestamp,
            )
        else:
            edge = self.edges[edge_key]
            edge.indicators.append(indicator)
            edge.weight += 1.0
            if indicator.timestamp < edge.first_seen or edge.first_seen is None:
                edge.first_seen = indicator.timestamp
            if indicator.timestamp > edge.last_seen or edge.last_seen is None:
                edge.last_seen = indicator.timestamp
                
        # IP → Host (connects_to)
        if ip_id:
            edge_key = (ip_id, host_id)
            if edge_key not in self.edges:
                self.edges[edge_key] = GraphEdge(
                    source_id=ip_id,
                    target_id=host_id,
                    edge_type="connects_to",
                    first_seen=indicator.timestamp,
                    last_seen=indicator.timestamp,
                )
            else:
                edge = self.edges[edge_key]
                edge.indicators.append(indicator)
                edge.weight += 1.0
                if indicator.timestamp < edge.first_seen or edge.first_seen is None:
                    edge.first_seen = indicator.timestamp
                if indicator.timestamp > edge.last_seen or edge.last_seen is None:
                    edge.last_seen = indicator.timestamp
                    
        # Process-related edges
        if "process" in ind_type.lower():
            process_name = indicator.metadata.get("process", "unknown")
            process_id = f"process:{process_name}"
            
            if process_id not in self.nodes:
                self.nodes[process_id] = GraphNode(
                    node_id=process_id,
                    node_type="process",
                    attributes={"process_name": process_name},
                    first_seen=indicator.timestamp,
                    last_seen=indicator.timestamp,
                )
            else:
                node = self.nodes[process_id]
                node.indicators.append(indicator)
                if indicator.timestamp < node.first_seen or node.first_seen is None:
                    node.first_seen = indicator.timestamp
                if indicator.timestamp > node.last_seen or node.last_seen is None:
                    node.last_seen = indicator.timestamp
                    
            # User → Process (executes)
            edge_key = (user_id, process_id)
            if edge_key not in self.edges:
                self.edges[edge_key] = GraphEdge(
                    source_id=user_id,
                    target_id=process_id,
                    edge_type="executes",
                    first_seen=indicator.timestamp,
                    last_seen=indicator.timestamp,
                )
            else:
                edge = self.edges[edge_key]
                edge.indicators.append(indicator)
                edge.weight += 1.0
                
            # Process → Host (runs_on)
            edge_key = (process_id, host_id)
            if edge_key not in self.edges:
                self.edges[edge_key] = GraphEdge(
                    source_id=process_id,
                    target_id=host_id,
                    edge_type="runs_on",
                    first_seen=indicator.timestamp,
                    last_seen=indicator.timestamp,
                )
            else:
                edge = self.edges[edge_key]
                edge.indicators.append(indicator)
                edge.weight += 1.0
                
        # Network-related edges
        if indicator.dest_ip and indicator.dest_ip != "unknown":
            dest_ip_id = f"ip:{indicator.dest_ip}"
            if dest_ip_id not in self.nodes:
                self.nodes[dest_ip_id] = GraphNode(
                    node_id=dest_ip_id,
                    node_type="ip",
                    attributes={"ip_address": indicator.dest_ip},
                    first_seen=indicator.timestamp,
                    last_seen=indicator.timestamp,
                )
            else:
                node = self.nodes[dest_ip_id]
                node.indicators.append(indicator)
                
            # Host → Dest IP (connects_to)
            edge_key = (host_id, dest_ip_id)
            if edge_key not in self.edges:
                self.edges[edge_key] = GraphEdge(
                    source_id=host_id,
                    target_id=dest_ip_id,
                    edge_type="connects_to",
                    first_seen=indicator.timestamp,
                    last_seen=indicator.timestamp,
                )
            else:
                edge = self.edges[edge_key]
                edge.indicators.append(indicator)
                edge.weight += 1.0
                
    def detect_attack_chains(self) -> List[Dict]:
        """
        Detect attack chains by traversing the graph.
        
        Returns:
            List of detected attack chain patterns
        """
        chains = []
        
        # Pattern 1: Lateral Movement
        # User → Host1 → Host2 (via SMB/RDP)
        lateral_patterns = self._find_paths(
            start_type="user",
            end_type="host",
            min_length=2,
            edge_types=["accesses", "connects_to"],
        )
        for path in lateral_patterns:
            if self._is_suspicious_path(path, ["smb_connection", "rdp_connection"]):
                chains.append({
                    "type": "lateral_movement",
                    "path": path,
                    "indicators": self._get_path_indicators(path),
                })
                
        # Pattern 2: Exfiltration Chain
        # Process → Network → External IP
        exfil_patterns = self._find_paths(
            start_type="process",
            end_type="ip",
            min_length=2,
            edge_types=["connects_to"],
        )
        for path in exfil_patterns:
            if self._is_external_connection(path):
                chains.append({
                    "type": "exfiltration",
                    "path": path,
                    "indicators": self._get_path_indicators(path),
                })
                
        # Pattern 3: Privilege Escalation
        # User → Process (privilege escalation) → Admin Activity
        priv_patterns = self._find_paths(
            start_type="user",
            end_type="process",
            min_length=1,
            edge_types=["executes"],
        )
        for path in priv_patterns:
            if self._has_privilege_indicators(path):
                chains.append({
                    "type": "privilege_escalation",
                    "path": path,
                    "indicators": self._get_path_indicators(path),
                })
                
        return chains
        
    def _find_paths(
        self,
        start_type: str,
        end_type: str,
        min_length: int,
        edge_types: List[str],
    ) -> List[List[str]]:
        """Find paths in the graph matching criteria."""
        paths = []
        start_nodes = [nid for nid, node in self.nodes.items() if node.node_type == start_type]
        
        for start in start_nodes:
            visited = set()
            self._dfs_paths(start, end_type, edge_types, visited, [start], paths, min_length)
            
        return paths
        
    def _dfs_paths(
        self,
        current: str,
        end_type: str,
        edge_types: List[str],
        visited: Set[str],
        path: List[str],
        paths: List[List[str]],
        min_length: int,
    ):
        """Depth-first search for paths."""
        if len(path) >= min_length:
            current_node = self.nodes.get(current)
            if current_node and current_node.node_type == end_type:
                paths.append(path.copy())
                
        if len(path) >= 5:  # Max depth
            return
            
        visited.add(current)
        
        for (source, target), edge in self.edges.items():
            if source == current and edge.edge_type in edge_types and target not in visited:
                path.append(target)
                self._dfs_paths(target, end_type, edge_types, visited, path, paths, min_length)
                path.pop()
                
        visited.remove(current)
        
    def _is_suspicious_path(self, path: List[str], indicator_types: List[str]) -> bool:
        """Check if path contains suspicious indicators."""
        for node_id in path:
            node = self.nodes.get(node_id)
            if node:
                for ind in node.indicators:
                    if ind.indicator_type in indicator_types:
                        return True
        return False
        
    def _is_external_connection(self, path: List[str]) -> bool:
        """Check if path ends with external IP."""
        if not path:
            return False
        last_node = self.nodes.get(path[-1])
        if last_node and last_node.node_type == "ip":
            ip = last_node.attributes.get("ip_address", "")
            # Check if external (not RFC-1918)
            parts = ip.split(".")
            if len(parts) == 4:
                try:
                    a, b = int(parts[0]), int(parts[1])
                    if not (a == 10 or a == 127 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)):
                        return True
                except ValueError:
                    pass
        return False
        
    def _has_privilege_indicators(self, path: List[str]) -> bool:
        """Check if path contains privilege escalation indicators."""
        for node_id in path:
            node = self.nodes.get(node_id)
            if node:
                for ind in node.indicators:
                    if "privilege" in ind.indicator_type.lower() or \
                       "admin" in ind.indicator_type.lower():
                        return True
        return False
        
    def _get_path_indicators(self, path: List[str]) -> List[Indicator]:
        """Get all indicators along a path."""
        indicators = []
        for node_id in path:
            node = self.nodes.get(node_id)
            if node:
                indicators.extend(node.indicators)
        return indicators
        
    def get_stats(self) -> dict:
        """Return graph statistics."""
        return {
            "nodes": len(self.nodes),
            "edges": len(self.edges),
            "node_types": {
                ntype: sum(1 for n in self.nodes.values() if n.node_type == ntype)
                for ntype in ["user", "host", "process", "ip", "domain"]
            },
        }
