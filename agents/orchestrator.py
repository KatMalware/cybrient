"""Upgraded Agent Orchestrator — Multi-phase security assessment coordinator.

Manages the Graph of Agents pipeline:
  Recon → Exploit → Validate

Compatible with both standalone mode and ExecutionEngine integration.
"""

import time
import asyncio
from typing import Any, Optional

from agents.recon_agent import ReconAgent
from agents.exploit_agent import ExploitAgent
from agents.validation_agent import ValidationAgent


class AgentOrchestrator:
    """Multi-Agent Orchestrator managing Graph of Agents
    (Recon -> Exploit -> Validation)."""

    def __init__(
        self,
        target: str,
        scope,
        tool_registry,
        config=None,
        llm_provider=None,
        context=None,
        spec_source=None,
    ):
        self.target = target
        self.scope = scope
        self.tool_registry = tool_registry
        self.config = config
        self.llm_provider = llm_provider
        self.context = context
        self.spec_source = spec_source

        # Event log for real-time viewer
        self._events: list[dict] = []

    # ------------------------------------------------------------------
    # Event bus
    # ------------------------------------------------------------------

    def _emit(self, event_type: str, data: dict | None = None):
        """Emit an event for real-time viewers / WebSocket clients."""
        entry = {
            "type": event_type,
            "timestamp": time.time(),
            **(data or {}),
        }
        self._events.append(entry)

        # Forward to execution context if available
        if self.context and hasattr(self.context, "events"):
            self.context.events.append(entry)

        print(f"[event] {event_type}: {data or ''}")

    # ------------------------------------------------------------------
    # Main pipeline
    # ------------------------------------------------------------------

    async def run(self) -> dict:
        """Execute the full Recon → Exploit → Validate pipeline."""

        start_time = time.monotonic()
        self._emit("scanning_started", {"target": self.target})
        print(f"[*] AgentOrchestrator pipeline starting for {self.target}")

        # Resolve budget
        budget = getattr(self.config, "max_budget", 20.0) if self.config else 20.0

        # ==========================================================
        # Phase 1: Reconnaissance
        # ==========================================================

        self._emit("phase_started", {"phase": "recon"})

        recon = ReconAgent(
            target=self.target,
            scope=self.scope,
            tool_registry=self.tool_registry,
            llm_provider=self.llm_provider,
            context=self.context,
            spec_source=self.spec_source,
        )

        try:
            recon_data = await asyncio.wait_for(
                recon.run(),
                timeout=120,
            )
        except asyncio.TimeoutError:
            print("[!] Recon phase timed out after 120s")
            recon_data = {}

        self._emit("phase_complete", {
            "phase": "recon",
            "pages": len(recon_data.get("pages", [])),
            "parameters": len(recon_data.get("parameters", [])),
        })

        # Budget check
        if self.llm_provider and hasattr(self.llm_provider, "total_cost"):
            if self.llm_provider.total_cost >= budget:
                print(f"[!] Budget exhausted (${self.llm_provider.total_cost:.2f})")
                return self._build_result(start_time, recon_data, [], [])

        # ==========================================================
        # Phase 2: Exploitation / Discovery
        # ==========================================================

        self._emit("phase_started", {"phase": "exploit"})

        exploit = ExploitAgent(
            target=self.target,
            scope=self.scope,
            tool_registry=self.tool_registry,
            attack_surface=recon_data,
            llm_provider=self.llm_provider,
            context=self.context,
        )

        try:
            raw_findings = await asyncio.wait_for(
                exploit.run(),
                timeout=300,
            )
        except asyncio.TimeoutError:
            print("[!] Exploit phase timed out after 300s")
            raw_findings = []

        self._emit("phase_complete", {
            "phase": "exploit",
            "raw_findings": len(raw_findings),
        })

        # Budget check
        if self.llm_provider and hasattr(self.llm_provider, "total_cost"):
            if self.llm_provider.total_cost >= budget:
                print(f"[!] Budget exhausted (${self.llm_provider.total_cost:.2f})")
                return self._build_result(start_time, recon_data, raw_findings, raw_findings)

        # ==========================================================
        # Phase 3: Validation & Deduplication
        # ==========================================================

        self._emit("phase_started", {"phase": "validate"})

        validation = ValidationAgent(
            target=self.target,
            scope=self.scope,
            tool_registry=self.tool_registry,
            raw_findings=raw_findings,
            llm_provider=self.llm_provider,
            context=self.context,
        )

        try:
            validated_findings = await asyncio.wait_for(
                validation.run(),
                timeout=120,
            )
        except asyncio.TimeoutError:
            print("[!] Validation phase timed out after 120s")
            validated_findings = raw_findings

        self._emit("phase_complete", {
            "phase": "validate",
            "validated_findings": len(validated_findings),
        })

        result = self._build_result(
            start_time, recon_data, raw_findings, validated_findings,
        )

        self._emit("scan_complete", {
            "duration": result["duration"],
            "findings_count": result["findings_count"],
        })

        return result

    # ------------------------------------------------------------------
    # Result builder
    # ------------------------------------------------------------------

    def _build_result(
        self,
        start_time: float,
        recon_data: dict,
        raw_findings: list,
        validated_findings: list,
    ) -> dict:
        duration = time.monotonic() - start_time

        serialized = []
        for f in validated_findings:
            if hasattr(f, "to_dict"):
                serialized.append(f.to_dict())
            elif isinstance(f, dict):
                serialized.append(f)

        return {
            "target": self.target,
            "duration": round(duration, 2),
            "recon_summary": recon_data,
            "raw_findings_count": len(raw_findings),
            "findings_count": len(serialized),
            "findings": serialized,
            "events": self._events,
        }
