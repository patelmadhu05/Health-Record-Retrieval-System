#!/usr/bin/env python3
import asyncio
import sys
import os

# Prefer the active Python environment's installed packages, and only fall back
# to the bundled local dependency folder when needed.
project_root = os.path.dirname(__file__)
local_deps = os.path.join(project_root, "deps")
if os.path.isdir(local_deps):
    sys.path.append(local_deps)

# Add project directory to path
sys.path.insert(0, project_root)

from antigravity_health_gatekeeper import HealthOrchestrator, EndToEndSimulation

async def main():
    orchestrator = HealthOrchestrator()
    sim = EndToEndSimulation(orchestrator)
    await orchestrator.run_with_policy(sim.simulate_traffic)

if __name__ == "__main__":
    asyncio.run(main())
