"""HELIOS-NET :: core/daemon.py
Continuous Autonomous Mission Daemon.

Operates as a silent background agent executing the full Helios loop:
Recon -> Pathfinding -> Mutation/Self-Healing -> Executive Briefing.
Zero human intervention required.
"""

from __future__ import annotations

__all__ = ["AutonomousDaemon"]

import asyncio
import logging
import time
from pathlib import Path
from typing import Any

from core.async_engine import enterprise_adaptive_recon
from core.scope import ScopeEnforcer, ScopeError
from core.wal import TransactionalWAL
from engine.graph.core import AssetGraph
from engine.killchain.pathfinder import KillChainEngine
from modules.stealth.pacer import Pacer

log = logging.getLogger(__name__)


class AutonomousDaemon:
    """Autonomous background security intelligence daemon."""

    DEFAULT_PORTS = (80, 443, 22, 3306)

    def __init__(
        self,
        target: str,
        state_dir: str | Path,
        scope: ScopeEnforcer,
        interval_seconds: float = 30.0,
    ):
        if not isinstance(scope, ScopeEnforcer):
            raise TypeError("AutonomousDaemon requires an explicit ScopeEnforcer")
        scope.check(target)
        self.target = target
        self.scope = scope
        self.ports = tuple(
            port
            for port in self.DEFAULT_PORTS
            if not scope.ports or port in scope.ports
        )
        if not self.ports:
            raise ScopeError(
                "none of the daemon's default ports are authorized by the scope"
            )
        scope.check_ports(list(self.ports))
        self.state_dir = Path(state_dir)
        self.interval = interval_seconds
        self.wal = TransactionalWAL(self.state_dir / "daemon_missions.wal")
        self.pacer = Pacer(mean_dwell=self.interval, jitter=self.interval * 0.35)
        self._running = False

    async def run_mission_cycle(self) -> None:
        """Executes a single autonomous mission cycle."""
        log.info(
            f"[DAEMON] Initiating autonomous mission cycle against target: {self.target}"
        )

        try:
            # Begin inside the guarded cycle: a fail-closed WAL can reject a
            # damaged/incomplete tail before the mission starts, and that must
            # be reported as a failed cycle rather than escaping the daemon loop.
            self.wal.begin()

            # Resolve each cycle and connect only to addresses authorized by
            # the same scope. The returned IPs are passed to the dialer directly,
            # so a second DNS lookup cannot move the connection out of scope.
            authorized_ips = self.scope.resolve_authorized_ips(self.target)
            self.wal.append(
                "MISSION_START",
                {
                    "target": self.target,
                    "authorized_ips": authorized_ips,
                    "ports": list(self.ports),
                    "timestamp": time.time(),
                },
            )

            # 2. Async recon probe
            active_services: list[dict[str, Any]] = []
            for address in authorized_ips:
                services = await enterprise_adaptive_recon(
                    address, list(self.ports), scope=self.scope
                )
                for service in services:
                    service["ip"] = address
                    service["host"] = self.target
                active_services.extend(services)

            # 3. Graph & Kill-Chain analysis
            g = AssetGraph()
            host_node = f"host:{self.target}"
            g.add_node(host_node, "host", ip=self.target)

            for svc in active_services:
                p = svc["port"]
                svc_node = f"svc:{self.target}:{p}/tcp"
                g.add_node(svc_node, "service", port=p)
                g.add_edge(host_node, svc_node, "runs")

            engine = KillChainEngine(g)
            top_targets = g.top_targets(limit=3)

            # 4. Record mission outcome
            if not active_services:
                self.wal.append(
                    "MISSION_WARNING", {"message": "No active services observed."}
                )
            else:
                self.wal.append(
                    "MISSION_SUCCESS",
                    {
                        "active_services": len(active_services),
                        "top_targets": top_targets,
                    },
                )

            self.wal.commit()
            log.info(
                f"[DAEMON] Mission cycle completed successfully. Top targets: {top_targets}"
            )

        except Exception as exc:
            self.wal.rollback()
            log.error(f"[DAEMON] Mission cycle failed: {exc}")

    async def start(self) -> None:
        """Starts the infinite autonomous daemon loop with probabilistic behavioral jitter."""
        self._running = True
        log.info(
            "[DAEMON] Autonomous Helios Daemon activated in background with stealth jitter."
        )
        while self._running:
            await self.run_mission_cycle()
            dwell_time = self.pacer.dwell("exponential")
            await asyncio.sleep(dwell_time)

    def stop(self) -> None:
        self._running = False
        log.info("[DAEMON] Autonomous Helios Daemon deactivated.")
