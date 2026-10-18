from typing import Dict, List, Any, Optional

class GraphNode:
    def __init__(self, node_id: str, node_type: str, label: str, data: Optional[Dict[str, Any]] = None):
        self.id = node_id
        self.type = node_type  # 'host' | 'endpoint' | 'parameter' | 'vulnerability'
        self.label = label
        self.data = data or {}
        self.status = "unexplored"  # 'unexplored' | 'auditing' | 'safe' | 'vulnerable'
        self.children = []

    def add_child(self, child_node: 'GraphNode'):
        if child_node.id not in [c.id for c in self.children]:
            self.children.append(child_node)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "label": self.label,
            "status": self.status,
            "data": self.data,
            "children": [c.to_dict() for c in self.children]
        }


class AttackGraph:
    """Hierarchical graph modeling host -> endpoint -> parameter -> vulnerability node tree."""

    def __init__(self, target_host: str):
        self.root = GraphNode(node_id=target_host, node_type="host", label=target_host)
        self.nodes_map: Dict[str, GraphNode] = {target_host: self.root}

    def add_endpoint(self, endpoint_path: str) -> GraphNode:
        node_id = f"endpoint:{endpoint_path}"
        if node_id not in self.nodes_map:
            node = GraphNode(node_id=node_id, node_type="endpoint", label=endpoint_path)
            self.root.add_child(node)
            self.nodes_map[node_id] = node
        return self.nodes_map[node_id]

    def add_parameter(self, endpoint_path: str, param_name: str) -> GraphNode:
        ep_node = self.add_endpoint(endpoint_path)
        node_id = f"param:{endpoint_path}:{param_name}"
        if node_id not in self.nodes_map:
            node = GraphNode(node_id=node_id, node_type="parameter", label=param_name)
            ep_node.add_child(node)
            self.nodes_map[node_id] = node
        return self.nodes_map[node_id]

    def set_vulnerability(self, category: str, endpoint_path: str, param_name: Optional[str] = None, severity: str = "medium"):
        if param_name:
            parent = self.add_parameter(endpoint_path, param_name)
        else:
            parent = self.add_endpoint(endpoint_path)

        vuln_id = f"vuln:{category}:{endpoint_path}:{param_name or 'root'}"
        if vuln_id not in self.nodes_map:
            vuln_node = GraphNode(
                node_id=vuln_id,
                node_type="vulnerability",
                label=f"❌ {category.upper()}",
                data={"category": category, "severity": severity}
            )
            vuln_node.status = "vulnerable"
            parent.add_child(vuln_node)
            parent.status = "vulnerable"
            self.nodes_map[vuln_id] = vuln_node

    def update_node_status(self, node_id: str, status: str):
        if node_id in self.nodes_map:
            self.nodes_map[node_id].status = status

    def to_dict(self) -> Dict[str, Any]:
        return self.root.to_dict()
