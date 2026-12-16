"""Host-activity graph for correlating entities during a hunt.

Nodes are entities (hosts, users, processes, IPs); edges are observed
interactions. Anomaly correlation uses graph centrality so that a host
bridging many suspicious entities is prioritized — no authority, just
ranking for the hunter.
"""

from __future__ import annotations

import networkx as nx


class HuntGraph:
    def __init__(self) -> None:
        self._g = nx.DiGraph()

    def observe(self, src: str, dst: str, relation: str, risk: float = 0.0) -> None:
        self._g.add_edge(src, dst, relation=relation, risk=risk)
        for node in (src, dst):
            cur = self._g.nodes[node].get("risk", 0.0)
            self._g.nodes[node]["risk"] = max(cur, risk)

    def risk_ranking(self, limit: int = 10) -> list[tuple[str, float]]:
        """Return (node, risk) pairs sorted by combined anomaly + centrality."""
        if self._g.number_of_nodes() == 0:
            return []
        centrality = nx.degree_centrality(self._g)
        scores = {
            n: 0.6 * float(self._g.nodes[n].get("risk", 0.0)) + 0.4 * centrality[n]
            for n in self._g.nodes
        }
        return sorted(scores.items(), key=lambda kv: kv[1], reverse=True)[:limit]
