import asyncio
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List


class NodeStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


@dataclass
class AgentNode:
    """A node in the agent execution graph."""
    name: str
    agent_fn: Callable  # async function taking ExecutionContext
    dependencies: List[str] = field(default_factory=list)
    status: NodeStatus = NodeStatus.PENDING
    result: Any = None


@dataclass
class ExecutionContext:
    """Shared context passed between agents."""
    target: str
    scope: Any
    tool_registry: Any
    config: Any
    llm_provider: Any
    findings: list = field(default_factory=list)
    attack_surface: dict = field(default_factory=dict)
    messages: asyncio.Queue = field(default_factory=asyncio.Queue)
    budget_remaining: float = 0.0
    events: list = field(default_factory=list)


class ExecutionEngine:
    """Executes a graph of agent nodes respecting dependencies."""

    def __init__(self, context: ExecutionContext):
        self.context = context
        self.nodes: Dict[str, AgentNode] = {}

    def add_node(self, node: AgentNode) -> None:
        """Add a new node to the execution graph."""
        self.nodes[node.name] = node

    def _get_ready_nodes(self) -> List[AgentNode]:
        """Nodes whose dependencies are satisfied."""
        ready = []
        for node in self.nodes.values():
            if node.status == NodeStatus.PENDING:
                deps_satisfied = True
                for dep_name in node.dependencies:
                    dep_node = self.nodes.get(dep_name)
                    if not dep_node or dep_node.status != NodeStatus.DONE:
                        deps_satisfied = False
                        break
                
                if deps_satisfied:
                    ready.append(node)
        return ready

    async def _run_node(self, node: AgentNode) -> None:
        """Runs a single node's agent_fn asynchronously."""
        try:
            self.context.events.append(f"Starting node: {node.name}")
            node.result = await node.agent_fn(self.context)
            node.status = NodeStatus.DONE
            self.context.events.append(f"Completed node: {node.name}")
        except Exception as e:
            node.result = e
            node.status = NodeStatus.FAILED
            self.context.events.append(f"Failed node {node.name}: {str(e)}")

    async def run(self) -> Dict[str, Any]:
        """Executes all nodes in topological order based on dependencies."""
        running_tasks: List[asyncio.Task] = []
        
        while True:
            ready_nodes = self._get_ready_nodes()
            
            # Dispatch all ready nodes
            for node in ready_nodes:
                node.status = NodeStatus.RUNNING
                task = asyncio.create_task(self._run_node(node))
                running_tasks.append(task)
                
            if not running_tasks:
                # No more nodes to run, or we're deadlocked
                break
                
            # Wait for at least one task to complete
            done, pending = await asyncio.wait(
                running_tasks, 
                return_when=asyncio.FIRST_COMPLETED
            )
            running_tasks = list(pending)
            
        return {name: node.result for name, node in self.nodes.items()}
