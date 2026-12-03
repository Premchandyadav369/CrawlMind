from crawlmind_api.graph.extractor import EntityTriple
from crawlmind_api.graph.store import KnowledgeGraphStore


def test_knowledge_graph_export():
    store = KnowledgeGraphStore()
    store.add_triples(
        [
            EntityTriple("CrawlMind", "uses", "FastAPI"),
            EntityTriple("FastAPI", "is_a", "Framework"),
        ]
    )

    d3 = store.export_d3_json()
    assert d3["summary"]["total_nodes"] == 3
    assert d3["summary"]["total_edges"] == 2
