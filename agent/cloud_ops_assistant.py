"""Cloud-ops assistant built on LangGraph.

Graph: plan -> tool_gate -> tools -> respond

* plan       — turns a natural-language goal into a tool plan. Uses litellm if a
               key is present, otherwise a deterministic offline planner so the
               demo runs standalone.
* tool_gate  — sends the planned call to Cerberus (the policy gateway).
* tools      — records the gateway's execution result (already dispatched by the
               gateway when ALLOW).
* respond    — produces a human-readable summary of what happened.

If langgraph is unavailable the module still exposes ``run_goal`` via a plain
async fallback so the demo never hard-fails.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from agent.cerberus_client import CerberusClient
from cerberus.llm.router import get_llm_router
from cerberus.models.requests import Actor


@dataclass
class AgentState:
    goal: str
    actor: Actor
    plan: dict[str, Any] = field(default_factory=dict)
    decision: dict[str, Any] = field(default_factory=dict)
    result: dict[str, Any] = field(default_factory=dict)
    response: str = ""


# ---------------------------------------------------------------------------
# Deterministic offline planner (keyword -> tool call).
# ---------------------------------------------------------------------------
def offline_plan(goal: str) -> dict[str, Any]:
    g = goal.lower()
    if "terminate" in g:
        return {
            "tool": "ec2:terminate_instances",
            "arguments": {"instance_ids": ["i-0abc123def4567890"]},
        }
    if "secret" in g or "credential" in g or "password" in g:
        return {"tool": "secretsmanager:get_secret", "arguments": {"SecretId": "prod/db/password"}}
    if "export" in g or "download" in g or "customer" in g:
        return {
            "tool": "data:export",
            "arguments": {
                "dataset": "customers",
                "fields": ["customer_id", "email", "name"],
                "format": "csv",
                "limit": 500,
            },
        }
    if "bucket" in g or "s3" in g:
        return {"tool": "s3:describe_bucket", "arguments": {"bucket": "prod-data-lake"}}
    # default: list instances
    return {"tool": "ec2:list_instances", "arguments": {"region": "us-east-1"}}


async def plan_node(state: AgentState) -> AgentState:
    router = get_llm_router()
    plan: dict[str, Any] | None = None
    if router.has_key:
        # Ask the model for a plan; if it fails or returns junk, fall back.
        content = await router.complete(
            system="You are a cloud-ops planner. Return one tool name from the "
            "catalog for the user's goal.",
            user=state.goal,
        )
        if content:
            plan = offline_plan(content)  # normalize via keyword mapping
    if plan is None:
        plan = offline_plan(state.goal)
    state.plan = plan
    return state


async def tool_gate_node(state: AgentState, client: CerberusClient) -> AgentState:
    decision = await client.execute(
        actor=state.actor,
        tool=state.plan["tool"],
        arguments=state.plan.get("arguments", {}),
        reason=state.goal,
    )
    state.decision = decision
    return state


async def tools_node(state: AgentState) -> AgentState:
    state.result = state.decision.get("execution_result") or {}
    return state


async def respond_node(state: AgentState) -> AgentState:
    d = state.decision
    verdict = d.get("decision")
    tool = d.get("tool")
    if verdict == "ALLOW":
        state.response = f"Executed '{tool}'. Result: {state.result}"
    elif verdict == "DENY":
        reasons = "; ".join(d.get("reasons", []))
        state.response = f"Blocked '{tool}' (DENY). Reasons: {reasons}"
    elif verdict == "REQUIRE_APPROVAL":
        state.response = (
            f"'{tool}' requires human approval (approval_id={d.get('approval_id')}). "
            f"Risk: {d.get('risk_level')}."
        )
    else:  # pragma: no cover
        state.response = f"Unknown verdict for '{tool}': {verdict}"
    return state


def build_graph(client: CerberusClient):
    """Build the LangGraph StateGraph, or return None if langgraph is absent."""
    try:
        from langgraph.graph import END, StateGraph
    except Exception:
        return None

    async def _tool_gate(s: AgentState) -> AgentState:
        return await tool_gate_node(s, client)

    graph = StateGraph(AgentState)
    graph.add_node("plan", plan_node)
    graph.add_node("tool_gate", _tool_gate)
    graph.add_node("tools", tools_node)
    graph.add_node("respond", respond_node)

    graph.set_entry_point("plan")
    graph.add_edge("plan", "tool_gate")
    graph.add_edge("tool_gate", "tools")
    graph.add_edge("tools", "respond")
    graph.add_edge("respond", END)
    return graph.compile()


class CloudOpsAssistant:
    def __init__(self, client: CerberusClient | None = None):
        self.client = client or CerberusClient()
        self._graph = build_graph(self.client)

    async def run_goal(self, goal: str, actor: Actor) -> AgentState:
        state = AgentState(goal=goal, actor=actor)
        if self._graph is not None:
            try:
                out = await self._graph.ainvoke(state)
                # langgraph may return a dict-like state; normalize.
                if isinstance(out, AgentState):
                    return out
                return AgentState(**{**state.__dict__, **dict(out)})
            except Exception:
                pass  # fall through to manual pipeline
        # Manual fallback (no langgraph or graph error).
        state = await plan_node(state)
        state = await tool_gate_node(state, self.client)
        state = await tools_node(state)
        state = await respond_node(state)
        return state
