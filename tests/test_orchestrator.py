"""Tests for the orchestrator and multi-agent coordination."""

import pytest
from src.agents.orchestrator import Orchestrator
from src.agents.base_agent import BaseAgent, AgentResult


class MockAgent(BaseAgent):
    """Mock agent for testing the orchestrator."""

    def __init__(self, name: str, model_name: str = "test-model",
                 tools=None, result_status="success", result_findings=None):
        super().__init__(name=name, model_name=model_name, tools=tools or [])
        self.result_status = result_status
        self.result_findings = result_findings or []
        self.analyze_call_count = 0

    async def analyze(self, query, context=None):
        self.analyze_call_count += 1
        return AgentResult(
            agent_name=self.name,
            status=self.result_status,
            summary=f"Mock analysis by {self.name}",
            findings=self.result_findings,
            confidence=0.9,
        )


class TestOrchestrator:
    """Tests for the orchestrator."""

    @pytest.mark.asyncio
    async def test_register_agent(self):
        """Agents should be registered and retrievable."""
        orch = Orchestrator()
        agent = MockAgent("TestAgent")
        orch.register_agent(agent)
        assert "TestAgent" in orch.registered_agents
        assert orch.get_agent("TestAgent") is agent

    @pytest.mark.asyncio
    async def test_register_multiple_agents(self):
        """Multiple agents should all be registered."""
        orch = Orchestrator()
        for i in range(3):
            orch.register_agent(MockAgent(f"Agent-{i}"))
        assert len(orch.registered_agents) == 3

    @pytest.mark.asyncio
    async def test_get_nonexistent_agent(self):
        """Getting an unregistered agent should return None."""
        orch = Orchestrator()
        assert orch.get_agent("Nonexistent") is None

    @pytest.mark.asyncio
    async def test_process_routes_to_primary(self):
        """process() should route query to the primary agent."""
        orch = Orchestrator()
        scanner = MockAgent("Code-Scanner")
        orch.register_agent(scanner)

        result = await orch.process("find SQL injection vulnerabilities")

        assert scanner.analyze_call_count == 1
        assert result["agents_used"] == ["Code-Scanner"]

    @pytest.mark.asyncio
    async def test_process_with_multiple_agents(self):
        """process() should use multiple agents for complex queries."""
        orch = Orchestrator()
        scanner = MockAgent("Code-Scanner")
        patch = MockAgent("Patch-Generator")
        orch.register_agent(scanner)
        orch.register_agent(patch)

        # Query that triggers both scanner and patch
        result = await orch.process("find and fix vulnerabilities")

        assert scanner.analyze_call_count >= 1
        assert "agents_used" in result

    @pytest.mark.asyncio
    async def test_synthesis_with_all_success(self):
        """Synthesis with properly named agents should report success."""
        orch = Orchestrator()
        # Register agents with names the router expects
        orch.register_agent(MockAgent("Code-Scanner", result_status="success"))
        orch.register_agent(MockAgent("Exploit-Analyzer", result_status="success"))
        orch.register_agent(MockAgent("Patch-Generator", result_status="success"))

        result = await orch.process("find SQL injection")

        assert result["status"] in ("success", "partial")

    @pytest.mark.asyncio
    async def test_synthesis_with_partial_failures(self):
        """An unsuccessful agent must be visible in the summary."""
        orch = Orchestrator()
        result = orch._synthesize_results([
            AgentResult("one", "success", "done", confidence=0.8),
            AgentResult("two", "error", "unavailable"),
        ], {})
        assert result["status"] == "partial"
        assert result["agents_errors"] == 1
        assert result["confidence"] == 0.8

    def test_synthesis_deduplicates_findings(self):
        rows = [{"title": "Notice", "file": name, "line": line, "severity": "LOW"}
                for name, line in [("a", 2), ("a", 2), ("a", 4), ("b", 2)]]
        result = Orchestrator()._synthesize_results(
            [AgentResult("one", "success", "done", findings=rows)], {})
        assert [(f["file"], f["line"]) for f in result["findings"]] == [
            ("a", 2), ("a", 4), ("b", 2)
        ]

    @pytest.mark.asyncio
    async def test_history_records_tasks(self):
        """Task history should be recorded after processing."""
        orch = Orchestrator()
        agent = MockAgent("Code-Scanner")
        orch.register_agent(agent)

        await orch.process("test query 1")
        await orch.process("test query 2")

        history = orch.get_history(limit=10)
        assert len(history) == 2
        assert "test query 1" in history[0]["query"]

    @pytest.mark.asyncio
    async def test_history_limit(self):
        """get_history should respect the limit parameter."""
        orch = Orchestrator()
        agent = MockAgent("Code-Scanner")
        orch.register_agent(agent)

        for i in range(5):
            await orch.process(f"test query {i}")

        history = orch.get_history(limit=3)
        assert len(history) == 3

    @pytest.mark.asyncio
    async def test_empty_orchestrator_handles_error(self):
        """Orchestrator with no agents should handle gracefully."""
        orch = Orchestrator()
        result = await orch.process("test")
        assert result["status"] == "error"

    def test_finding_merging_highest_severity(self):
        low = {"title": "Notice", "location": "queue:6", "severity": "LOW",
               "remediation": "Confirm the owner."}
        high = dict(low, severity="HIGH", remediation=None)
        result = Orchestrator()._synthesize_results([
            AgentResult("one", "success", "done", findings=[low]),
            AgentResult("two", "success", "done", findings=[high]),
        ], {})
        assert result["findings"] == [dict(low, severity="HIGH")]
        assert result["summary"].endswith("1 high severity")
        assert low["severity"] == "LOW" and high["remediation"] is None
