"""NetworkX metrics and communities on traversable accepted graphs."""

from dataclasses import dataclass

import networkx as nx


@dataclass(frozen=True)
class GraphAnalytics:
    node_metrics: dict[str, dict[str, float]]
    weak_components: list[list[str]]
    strong_components: list[list[str]]
    isolates: list[str]
    communities: list[list[str]] | None
    betweenness_method: str
    betweenness_samples: int | None


def _ordered_partition(parts):
    return sorted((sorted(group) for group in parts), key=lambda part: (-len(part), part))


def _communities(graph, seed):
    # Louvain runs on an undirected projection of accepted observations. Sum the
    # weights of reciprocal edges and exclude self-loops from this projection.
    projection = nx.Graph()
    for src, dst, data in graph.edges(data=True):
        if src == dst:
            continue
        previous = projection.get_edge_data(src, dst, default={}).get("weight", 0)
        projection.add_edge(src, dst, weight=previous + data["event_count"])
    if not projection.number_of_edges():
        return None
    groups = nx.community.louvain_communities(projection, weight="weight", seed=seed)
    groups.extend({node} for node in graph if node not in projection)
    return _ordered_partition(groups)


def analyze_graph(graph: nx.DiGraph, *, betweenness_samples: int | None = 128,
                  communities: bool = True, seed: int = 0) -> GraphAnalytics:
    """Compute directed metrics. Use None for exact betweenness at any size."""
    if not graph.is_directed() or graph.is_multigraph():
        raise ValueError("expected a directed simple NetworkX graph")
    if any(attributes.get("traffic_class") != "accepted"
           for _, _, attributes in graph.edges(data=True)):
        raise ValueError("graph analytics require accepted-traffic edges")
    if betweenness_samples is not None and (
        type(betweenness_samples) is not int or betweenness_samples < 1
    ):
        raise ValueError("betweenness_samples must be a positive integer or None")
    size = len(graph)
    sample = betweenness_samples if betweenness_samples is not None and betweenness_samples < size else None
    # NetworkX uses 1.0 for singleton degree centrality. Its neighbor-normalized
    # degree has no denominator here, so use zero for a singleton.
    degree = nx.degree_centrality(graph) if size > 1 else dict.fromkeys(graph, 0.0)
    in_degree = nx.in_degree_centrality(graph) if size > 1 else dict.fromkeys(graph, 0.0)
    out_degree = nx.out_degree_centrality(graph) if size > 1 else dict.fromkeys(graph, 0.0)
    if graph.number_of_edges():
        pagerank = nx.pagerank(graph, weight="event_count", max_iter=250, tol=1e-10)
        betweenness = nx.betweenness_centrality(graph, k=sample, weight=None, seed=seed)
    else:
        pagerank = {node: 1 / size for node in graph}
        betweenness = dict.fromkeys(graph, 0.0)
        sample = None
    node_metrics = {
        node: {
            "degree_centrality": degree[node],
            "in_degree_centrality": in_degree[node],
            "out_degree_centrality": out_degree[node],
            "pagerank": pagerank[node],
            "betweenness_centrality": betweenness[node],
        }
        for node in graph
    }
    return GraphAnalytics(
        node_metrics=node_metrics,
        weak_components=_ordered_partition(nx.weakly_connected_components(graph)),
        strong_components=_ordered_partition(nx.strongly_connected_components(graph)),
        isolates=sorted(nx.isolates(graph)),
        communities=_communities(graph, seed) if communities else None,
        betweenness_method="sampled" if sample is not None else "exact",
        betweenness_samples=sample,
    )
