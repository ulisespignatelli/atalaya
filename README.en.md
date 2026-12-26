# Atalaya 🗼

> 🇪🇸 [Leer en español](README.md)

**One plant model for OT security.** Atalaya merges what you *declare* (architecture, inventory, firewall rules) with what you *observe* (network captures) into a single model, and every engine works on that model. Today it answers three questions: **does the segmentation respect the zones and conduits?**, **does what happens on the wire match what is on paper?** and **what happens to the power supply if someone takes over a device?**

![Report](docs/img/informe.png)

## Why

Most OT tools solve one slice: see traffic, match CVEs, review a design, simulate. Each has its own data model, so none can answer questions that cut across slices. Atalaya starts the other way around: **model first, engines second**. A shared model lets every new engine build on the previous ones and enables questions no standalone tool can answer, such as *"which paths to high-consequence equipment are not covered by any detection?"*

## Quick start

```bash
git clone https://github.com/ulisespignatelli/atalaya && cd atalaya
python3 -m atalaya demo --lang en     # fictional utility, synthetic traffic
# open atalaya-demo/incident/report.html
```

```bash
python3 -m atalaya import architecture architecture.json
python3 -m atalaya import capture plant.pcap
python3 -m atalaya run -o out/ --lang en
```

Python 3.9+, zero dependencies in the core (`pip install "atalaya[consequence]"` adds `pandapower` for the consequence engine). Read-only: it analyzes evidence you already have and never sends traffic.

## Stages 1 and 2 (today)

Plant model (zones, assets, conduits, flows, with provenance) · importers (architecture JSON, CSV assets and firewall rules, OTScope JSON, PCAP/PCAPNG) · `segmentation` engine (missing conduits, IT-to-plant Purdue jumps, public IPs, unzoned assets) · `drift` engine (unknown assets, undeclared flows, silent rules) · `consequence` engine (opens the grid elements each device operates, solves the power flow with `pandapower`, and reports MW unserved, overloads and voltage violations, per device and from every exposed entry point) · self-contained HTML report.

![Consequences](docs/img/consecuencias.png)

Atalaya never opens pandapower files (their JSON format can instantiate arbitrary classes). The grid is either a built-in test network or a plain-data JSON description (`atalaya.grid/1`). Reach from an exposed device assumes frictionless lateral movement, so results are a ceiling, not a forecast. Power flow only (steady state).

Roadmap: isolation and recovery rehearsal, detection-as-code for OT, process-aware detection, coverage-gap analysis, remote-access broker. See the Spanish README for details and [docs/ARQUITECTURA.md](docs/ARQUITECTURA.md) for the model specification.

## License

MIT
