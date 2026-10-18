from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from .execution import AgentNode, ExecutionContext, ExecutionEngine


@dataclass
class ScanResult:
    """Result of a completed scan pipeline."""
    target: str
    findings: List[Any]
    node_results: Dict[str, Any]


class ScanRunner:
    """Orchestrates the scan by building the graph and running the engine."""

    def __init__(self, targets: List[str], config: Any, llm_provider: Optional[Any] = None):
        self.targets = targets
        self.config = config
        self.llm_provider = llm_provider

    def _build_graph(self, target: str) -> ExecutionEngine:
        """Construct the DAG for a particular target."""
        context = ExecutionContext(
            target=target,
            scope=self.config.get("scope", {}),
            tool_registry=None,  # Placeholder for tool registry
            config=self.config,
            llm_provider=self.llm_provider,
            budget_remaining=self.config.get("budget", 100.0)
        )
        
        engine = ExecutionEngine(context)
        
        # Stub async functions for our default pipeline
        async def mock_recon(ctx: ExecutionContext):
            ctx.events.append("Recon module triggered")
            return {"status": "recon_completed"}
            
        async def mock_exploit(ctx: ExecutionContext):
            ctx.events.append("Exploit module triggered")
            return {"status": "exploit_completed"}
            
        async def mock_validate(ctx: ExecutionContext):
            ctx.events.append("Validate module triggered")
            return {"status": "validate_completed"}

        # Build pipeline: recon -> exploit -> validate
        engine.add_node(AgentNode("recon", mock_recon))
        engine.add_node(AgentNode("exploit", mock_exploit, dependencies=["recon"]))
        engine.add_node(AgentNode("validate", mock_validate, dependencies=["exploit"]))
        
        return engine

    async def run(self) -> List[ScanResult]:
        """Execute scans concurrently (or sequentially) for all targets."""
        results = []
        for target in self.targets:
            engine = self._build_graph(target)
            
            # Run the DAG
            node_results = await engine.run()
            
            results.append(ScanResult(
                target=target,
                findings=engine.context.findings,
                node_results=node_results
            ))
            
        return results
