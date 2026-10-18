"""Provenance-tracked application model (knowledge graph).

Represents the *relationships* an attacker reasons over — not just a flat list
of endpoints. Nodes are endpoints, REST resources, and parameters; edges carry
PROVENANCE (which observation supports the inference), so nothing is asserted
without evidence. The model is rebuilt/updated from the attack surface as it
grows.

Its payoff is multi-step scenario detection: when a resource has both a
*creation* workflow (POST/PUT) and an *object read* endpoint (GET …/{id}), the
model proposes a chained authorization test — "create an object as identity A,
then try to read it as identity B" — which single-endpoint reasoning misses.
Such state-changing workflows are only *planned* here; executing them requires
two authorized identities, explicit opt-in, and safe test data.

This is separate from agent.attack_graph.AttackGraph (a display tree for the
dashboard); this module is the reasoning model.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse

from agent.endpoint_inventory import build_inventory, QUERY, FORM, JSON, PATH


_URL_PARAMS = {"url", "to", "redirect", "redirect_uri", "next", "return",
               "returnurl", "dest", "destination", "continue", "callback", "u"}
_ID_HINTS = {"id", "uid", "user_id", "userid", "order_id", "orderid", "pid",
             "oid", "account_id", "object_id", "doc_id", "item_id"}
_CRUD = {"GET": "reads", "POST": "creates", "PUT": "updates",
         "PATCH": "updates", "DELETE": "deletes"}


@dataclass
class Edge:
    src: str
    kind: str
    dst: str
    provenance: list = field(default_factory=list)  # list[{source, detail}]

    def key(self):
        return (self.src, self.kind, self.dst)


@dataclass
class Node:
    id: str
    kind: str          # endpoint | resource | parameter
    label: str
    attrs: dict = field(default_factory=dict)


def _is_id_segment(seg: str) -> bool:
    return seg.isdigit() or (len(seg) >= 8 and "-" in seg) or seg.lower() in _ID_HINTS


def _resource_of(path: str):
    """Infer (resource_name, has_object_id) from a REST-ish path, else (None, False)."""
    segs = [s for s in (path or "").split("/") if s]
    if not segs:
        return None, False
    # Walk from the end: an id segment means the preceding segment is the resource.
    for i in range(len(segs) - 1, -1, -1):
        if _is_id_segment(segs[i]) and i >= 1:
            return segs[i - 1].lower(), True
    # No id segment — the last non-api/version segment is the resource.
    skip = {"api", "rest", "v1", "v2", "v3", "v4"}
    for seg in reversed(segs):
        if seg.lower() not in skip and not _is_id_segment(seg):
            return seg.lower(), False
    return None, False


class ApplicationModel:
    def __init__(self, target: str):
        self.target = target
        self.nodes: dict[str, Node] = {}
        self.edges: dict[tuple, Edge] = {}

    # ---------------------------------------------------------------- building
    def _node(self, nid, kind, label, **attrs):
        if nid not in self.nodes:
            self.nodes[nid] = Node(nid, kind, label, dict(attrs))
        return self.nodes[nid]

    def _edge(self, src, kind, dst, source, detail):
        """Add/augment an edge with a provenance record (never evidence-free)."""
        e = self.edges.get((src, kind, dst))
        if e is None:
            e = Edge(src, kind, dst)
            self.edges[(src, kind, dst)] = e
        if not any(p["detail"] == detail and p["source"] == source for p in e.provenance):
            e.provenance.append({"source": source, "detail": detail})
        return e

    def build_from_surface(self, surface: dict):
        """(Re)build the model from the attack-surface summary. Idempotent."""
        for ep in build_inventory(surface, self.target):
            path = ep.path or urlparse(ep.url).path or "/"
            ep_id = f"endpoint:{ep.method}:{path}"
            self._node(ep_id, "endpoint", f"{ep.method} {path}",
                       url=ep.url, method=ep.method)

            # endpoint --has_param--> parameter (with location provenance)
            for p in ep.params:
                pid = f"param:{p.name}:{p.location}"
                self._node(pid, "parameter", p.name, location=p.location)
                self._edge(ep_id, "has_param", pid, "inventory",
                           f"{p.name} observed in {p.location}")

            # endpoint --<crud>--> resource (inferred from method + path)
            resource, has_id = _resource_of(path)
            if resource:
                rid = f"resource:{resource}"
                self._node(rid, "resource", resource)
                crud = _CRUD.get(ep.method, "touches")
                self._edge(ep_id, crud, rid, "inference",
                           f"method {ep.method} on path with resource segment "
                           f"'{resource}'" + (" and object id" if has_id else ""))
                if has_id:
                    self.nodes[ep_id].attrs["object_read"] = ep.method == "GET"
                    self.nodes[ep_id].attrs["has_object_id"] = True

            # endpoint --may_redirect--> external (URL-valued parameter)
            for p in ep.params:
                if p.name.lower() in _URL_PARAMS and p.location in (QUERY, FORM, JSON):
                    self._edge(ep_id, "may_redirect", "external",
                               "inference", f"URL-valued parameter '{p.name}'")
        return self

    # --------------------------------------------------------------- queries
    def resources(self) -> list:
        return [n for n in self.nodes.values() if n.kind == "resource"]

    def _endpoints_for_resource(self, resource_id: str, kinds) -> list:
        out = []
        for e in self.edges.values():
            if e.dst == resource_id and e.kind in kinds:
                out.append((e, self.nodes[e.src]))
        return out

    def provenance_of(self, src, kind, dst) -> list:
        e = self.edges.get((src, kind, dst))
        return list(e.provenance) if e else []

    def scenarios(self) -> list:
        """Detect multi-step authorization scenarios from the relationships.

        A resource with BOTH a creation workflow (creates/updates) and an
        object-read endpoint (reads + object id) yields a chained BOLA test.
        """
        out = []
        for res in self.resources():
            creators = self._endpoints_for_resource(res.id, ("creates", "updates"))
            readers = [(e, n) for (e, n) in self._endpoints_for_resource(res.id, ("reads",))
                       if n.attrs.get("has_object_id")]
            if creators and readers:
                create_e, create_n = creators[0]
                read_e, read_n = readers[0]
                out.append({
                    "type": "workflow_bola",
                    "resource": res.label,
                    "create_endpoint": create_n.label,
                    "read_endpoint": read_n.label,
                    "create_url": create_n.attrs.get("url"),
                    "create_method": create_n.attrs.get("method", "POST"),
                    "read_url": read_n.attrs.get("url"),
                    "steps": [
                        f"Create a {res.label} object as identity A via {create_n.label}",
                        f"Capture the new object id from the response",
                        f"Attempt to read it as identity B via {read_n.label}",
                        "Expect denial (403/404); cross-identity read ⇒ BOLA",
                    ],
                    "preconditions": [
                        "two authorized identities (CYBRIENT_ID1_*/ID2_*)",
                        "explicit opt-in for the state-changing create",
                        "safe, disposable test data",
                    ],
                    "provenance": (create_e.provenance + read_e.provenance),
                })
        return out

    # --------------------------------------------------------------- reports
    def summary(self) -> dict:
        kinds = {}
        for n in self.nodes.values():
            kinds[n.kind] = kinds.get(n.kind, 0) + 1
        edge_kinds = {}
        for e in self.edges.values():
            edge_kinds[e.kind] = edge_kinds.get(e.kind, 0) + 1
        return {"nodes": kinds, "edges": edge_kinds,
                "resources": [r.label for r in self.resources()],
                "scenarios": len(self.scenarios())}

    def describe(self) -> str:
        s = self.summary()
        lines = [f"APPLICATION MODEL — {self.target}",
                 f"  nodes: {s['nodes']}  edges: {s['edges']}",
                 f"  resources: {', '.join(s['resources']) or '—'}"]
        scen = self.scenarios()
        lines.append(f"  multi-step scenarios detected: {len(scen)}")
        for sc in scen:
            lines.append(f"\n  ▸ {sc['type']} on '{sc['resource']}'")
            for i, step in enumerate(sc["steps"], 1):
                lines.append(f"      {i}. {step}")
            lines.append(f"      preconditions: {'; '.join(sc['preconditions'])}")
            lines.append(f"      evidence: " +
                         "; ".join(p["detail"] for p in sc["provenance"][:3]))
        return "\n".join(lines)


def build_application_model(surface: dict, target: str) -> ApplicationModel:
    return ApplicationModel(target).build_from_surface(surface)
