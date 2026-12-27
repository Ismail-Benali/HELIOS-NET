"""HELIOS-NET :: core/orchestrator.py
Central Master Mind - Orchestrates campaign lifecycle from planning to reporting.

Responsibilities:
  - Drives the closed-loop intelligence cycle: recon -> planning -> execution -> feedback.
  - Manages campaign state via StateStore and logs audit events.
  - Executes plans in parallel bounded waves.
  - Fault tolerant: module failures are isolated and logged without crashing the system.
"""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from .planner import Planner, PlanStep
from .scope import ScopeEnforcer, ScopeError
from .state import CampaignState, StateStore

ModuleRunner = Callable[[PlanStep, dict[str, Any]], dict[str, Any]]


class Orchestrator:
    """Central orchestrator for HELIOS-NET campaigns."""

    def __init__(
        self,
        store: StateStore,
        reg: dict[str, ModuleRunner] | None = None,
        max_workers: int = 8,
        scope: ScopeEnforcer | None = None,
    ):
        self.store = store
        self.planner = Planner(max_concurrency=max_workers)
        self.max_workers = max_workers
        self.scope = scope or ScopeEnforcer()
        self._registry: dict[str, ModuleRunner] = dict(reg or {})
        self._context: dict[str, Any] = {
            "timestamps": {},
            "findings": [],
            "reports": [],
            "observation_summaries": [],
            "meta": {},
            "scope": self.scope,
            "scope_ports": list(self.scope.ports),
        }

    def register(self, name: str, runner: ModuleRunner) -> None:
        if not callable(runner):
            raise TypeError(f"runner for {name!r} must be callable")
        self._registry[name] = runner

    def run_campaign(
        self, target: str, intelligence: list[dict[str, Any]] | None = None
    ) -> CampaignState:
        """Executes a full campaign against the specified target."""
        self.scope.check(target)
        authorized_ips = self.scope.resolve_authorized_ips(target)
        # Mutable findings and reports must never survive into another campaign.
        # A stale finding could otherwise be consumed by recon_runner under a
        # different campaign scope and become an unauthorized dial target.
        self._context = {
            "timestamps": {},
            "findings": [],
            "reports": [],
            "observation_summaries": [],
            "meta": {},
            "scope": self.scope,
            "scope_ports": list(self.scope.ports),
            "authorized_ips": authorized_ips,
        }

        state = CampaignState(target=target)
        state.meta["authorized_ips"] = authorized_ips
        state.transition("planning")
        self.store.save(state)
        self.store.log_event(
            state, "campaign_start", target=target, authorized_ips=authorized_ips
        )

        steps = self.planner.plan(list(intelligence or []), target)
        self._authorize_steps(steps)
        waves = self.planner.schedule(steps)

        state.transition("scanning")
        self.store.save(state)

        plan_hash = self.planner.to_json(steps)
        self._context["plan"] = steps
        self.store.log_event(state, "plan_built", steps=plan_hash)

        try:
            self._execute_waves(state, waves)
        except Exception as exc:
            state.transition("failed")
            self.store.save(state)
            self.store.log_event(state, "campaign_failed", error=str(exc))
            raise

        state.transition("analyzing")
        state.meta["findings"] = list(self._context.get("findings", []))
        state.meta["reports"] = list(self._context.get("reports", []))
        state.meta["findings_count"] = len(state.meta["findings"])
        state.meta["report_count"] = len(state.meta["reports"])
        state.meta["plan"] = plan_hash
        self._finalize_graph(state)

        observation_summaries = self._context.get("observation_summaries", [])
        if observation_summaries:
            try:
                from engine.campaign_pipeline import build_campaign_risk_report

                state.meta["risk_report"] = build_campaign_risk_report(
                    campaign_id=state.campaign_id,
                    target=state.target,
                    findings=state.meta["findings"],
                    observation_summaries=observation_summaries,
                    scope=self.scope,
                )
            except (TypeError, ValueError, KeyError) as exc:
                state.transition("failed")
                self.store.save(state)
                self.store.log_event(state, "campaign_analysis_failed", error=str(exc))
                raise
            self.store.log_event(
                state,
                "campaign_analysis_done",
                anomalies=len(
                    state.meta["risk_report"]["analysis"]["anomaly_result"]["anomalies"]
                ),
                assessments=len(state.meta["risk_report"]["risk_assessments"]),
            )

        state.transition("done")
        self.store.save(state)
        self.store.log_event(
            state, "campaign_done", findings=state.meta["findings_count"]
        )
        return state

    def _authorize_steps(self, steps: list[PlanStep]) -> None:
        """Fails before any step runs when a step leaves the authorized scope."""
        for step in steps:
            self.scope.check(step.target)
            # Preserve caller-provided types at the policy boundary. Coercing
            # with int() would silently turn booleans/floats/strings into ports.
            for key in ("ports", "web_ports"):
                if key not in step.params:
                    continue
                requested = step.params[key]
                if requested is None:
                    continue
                if not isinstance(requested, (list, tuple)):
                    raise ScopeError(
                        f"{key} must be a list or tuple of integer TCP ports"
                    )
                self.scope.check_ports(requested)
            single_port = step.params.get("port")
            if single_port is not None:
                self.scope.check_ports([single_port])

    def _finalize_graph(self, state: CampaignState) -> None:
        """Builds asset graph from findings and records high-centrality targets."""
        try:
            from engine.graph.core import AssetGraph

            g = AssetGraph()
            g.ingest(
                state.meta.get("findings", []) or self._context.get("findings", [])
            )
            state.meta["graph_nodes"] = len(g.nodes)
            state.meta["graph_edges"] = len(g.adj)
            state.meta["top_targets"] = g.top_targets(limit=8)
            # Which core produced that ranking. A campaign resumed on a host
            # without the Rust library scores the same graph differently in
            # ordering, so the fact belongs with the result rather than in a log.
            state.meta["graph_engines"] = g.graph_report()["engines"]
        except Exception as exc:
            state.meta["graph_error"] = str(exc)

    def _execute_waves(self, state: CampaignState, waves: list[list[PlanStep]]) -> None:
        for wave in waves:
            if state.status == "aborted":
                break
            self._run_wave(state, wave)

    def _run_wave(self, state: CampaignState, wave: list[PlanStep]) -> None:
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futures = {pool.submit(self._safe_run, state, step): step for step in wave}
            for fut in as_completed(futures):
                step = futures[fut]
                try:
                    result = fut.result()
                    if result:
                        self._context.setdefault("reports", []).append(result)
                except Exception as exc:
                    step.status = "failed"
                    self.store.log_event(
                        state,
                        "step_failed",
                        module=step.module,
                        action=step.action,
                        error=str(exc),
                    )

    def _safe_run(self, state: CampaignState, step: PlanStep) -> dict[str, Any] | None:
        """Safely executes a module step, isolating failures."""
        runner = self._registry.get(step.module)
        if runner is None:
            self.store.log_event(state, "module_missing", module=step.module)
            return None
        step.status = "running"
        self.store.log_event(
            state,
            "step_start",
            module=step.module,
            action=step.action,
            step_id=step.step_id,
        )
        try:
            result = runner(step, self._context)
            step.status = "done"
            self.store.log_event(
                state,
                "step_done",
                module=step.module,
                action=step.action,
                step_id=step.step_id,
            )
            return result
        except Exception as exc:
            step.status = "failed"
            self.store.log_event(
                state,
                "step_failed",
                module=step.module,
                action=step.action,
                error=str(exc),
            )
            return None

    def recover(self, campaign_id: str) -> CampaignState:
        """Recovers campaign state from disk storage."""
        state = self.store.load(campaign_id)
        self.store.log_event(state, "campaign_recovered")
        return state

    def report(self, state: CampaignState) -> dict[str, Any]:
        """Generates a structured audit report from campaign state and logs."""
        events = self.store.read_log(state.campaign_id)
        return {
            "campaign_id": state.campaign_id,
            "target": state.target,
            "status": state.status,
            "summary": state.meta,
            "timeline": events,
        }
