"""Offline write-contention benchmark using the real MonitoringStore API."""
from __future__ import annotations
import argparse, json, statistics, tempfile, time, sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.scope import ScopeEnforcer  # noqa: E402
from engine.graph.model import TypedAssetGraph  # noqa: E402
from engine.monitoring import build_snapshot, compare_snapshots  # noqa: E402
from engine.monitoring_store import MonitoringStore  # noqa: E402

def _scope():
    return ScopeEnforcer(allowed_cidrs=["10.0.0.0/8"], allowed_domains=["example.test"], ports=[443])

def _snapshot(identity, sequence, scope):
    graph=TypedAssetGraph()
    host=graph.add_asset("host",f"node-{sequence}.example.test")
    ip=graph.add_asset("ip","10.2.3.4")
    service=graph.add_asset("service","tcp/443/https")
    graph.add_relationship(host,ip,"resolves_to")
    graph.add_relationship(host,service,"hosts_service")
    stamp=(datetime(2026,1,1,tzinfo=UTC)+timedelta(minutes=sequence)).isoformat(timespec="seconds").replace("+00:00","Z")
    return build_snapshot(monitoring_id=identity,sequence=sequence,observed_at=stamp,target="app.example.test",graph=graph,scope=scope)

def _summary(values):
    ordered=sorted(values)
    p95=ordered[min(len(ordered)-1,max(0,int(.95*len(ordered)+.999999)-1))]
    return {"samples":len(values),"median_ms":statistics.median(values),"p95_ms":p95,"mean_ms":statistics.fmean(values)}

def _scenario(root, workers, cycles, timeout):
    scope,store=_scope(),MonitoringStore(root,busy_timeout_ms=timeout)
    identities=[f"contention-worker-{i}" for i in range(workers)]
    for identity in identities:
        store.create_baseline(_snapshot(identity,1,scope),scope=scope)
    def write(identity):
        previous=_snapshot(identity,1,scope); samples=[]
        for sequence in range(2,cycles+2):
            current=_snapshot(identity,sequence,scope)
            diff=compare_snapshots(previous,current,scope=scope)
            started=time.perf_counter_ns()
            store.commit_cycle(current,diff,scope=scope)
            samples.append((time.perf_counter_ns()-started)/1_000_000)
            previous=current
        return samples
    started=time.perf_counter_ns()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        samples=[v for group in pool.map(write,identities) for v in group]
    elapsed=(time.perf_counter_ns()-started)/1_000_000
    with store._session() as con:
        rows=con.execute("SELECT COUNT(*) FROM cycles").fetchone()[0]
        journal=con.execute("PRAGMA journal_mode").fetchone()[0]
        synchronous=con.execute("PRAGMA synchronous").fetchone()[0]
        actual_timeout=con.execute("PRAGMA busy_timeout").fetchone()[0]
    expected=workers*cycles
    if rows!=expected: raise AssertionError(f"expected {expected} cycles, got {rows}")
    wal=Path(f"{store.db_path}-wal")
    return {"workers":workers,"cycles_per_worker":cycles,"expected_committed_cycles":expected,
        "actual_committed_cycles":rows,"elapsed_ms":elapsed,"throughput_cycles_per_second":expected/(elapsed/1000),
        "commit_latency":_summary(samples),"storage":{"database_bytes":store.database_size_bytes(),
        "wal_bytes_after_close":wal.stat().st_size if wal.exists() else 0,"journal_mode":journal,
        "synchronous":synchronous,"busy_timeout_ms":actual_timeout},"failures":0}

def run_benchmark(data_dir,*,workers=(1,2,4,8),cycles=10,busy_timeout_ms=5000):
    if not workers or any(isinstance(n,bool) or not isinstance(n,int) or not 1<=n<=32 for n in workers): raise ValueError("workers must be integers between 1 and 32")
    if isinstance(cycles,bool) or not isinstance(cycles,int) or not 1<=cycles<=1000: raise ValueError("cycles must be between 1 and 1000")
    if isinstance(busy_timeout_ms,bool) or not isinstance(busy_timeout_ms,int) or not 1<=busy_timeout_ms<=120000: raise ValueError("busy_timeout_ms must be between 1 and 120000")
    root=Path(data_dir); root.mkdir(parents=True,exist_ok=True)
    scenarios=[_scenario(root/f"workers-{n}",n,cycles,busy_timeout_ms) for n in workers]
    return {"schema_version":1,"workload":{"synthetic":True,"network_access":False,"workers":list(workers),
        "cycles_per_worker":cycles,"busy_timeout_ms":busy_timeout_ms,"independent_monitoring_ids":True},
        "scenarios":scenarios,"limitations":["Synthetic local-filesystem workload, not a production guarantee.",
        "Each worker count uses a fresh database and independent monitoring identities.",
        "Latency includes validation, serialization, transaction and synchronous commit.",
        "Does not model multiple processes, network filesystems or long-running external readers."]}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers",default="1,2,4,8"); parser.add_argument("--cycles",type=int,default=10)
    parser.add_argument("--busy-timeout-ms",type=int,default=5000); parser.add_argument("--data-dir",type=Path); parser.add_argument("--output",type=Path)
    args=parser.parse_args(); workers=tuple(int(x) for x in args.workers.split(",") if x)
    if args.data_dir is None:
        with tempfile.TemporaryDirectory(prefix="helios-sqlite-contention-") as temp:
            result=run_benchmark(temp,workers=workers,cycles=args.cycles,busy_timeout_ms=args.busy_timeout_ms)
    else: result=run_benchmark(args.data_dir,workers=workers,cycles=args.cycles,busy_timeout_ms=args.busy_timeout_ms)
    rendered=json.dumps(result,indent=2,sort_keys=True)+"\n"
    if args.output: args.output.parent.mkdir(parents=True,exist_ok=True); args.output.write_text(rendered,encoding="utf-8")
    print(rendered,end=""); return 0
if __name__=="__main__": raise SystemExit(main())
