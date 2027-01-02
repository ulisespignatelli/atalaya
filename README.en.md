# Atalaya 🗼

> 🇪🇸 [Leer en español](README.md)

**One plant model for OT security.** Atalaya merges what you *declare* (architecture, inventory, firewall rules) with what you *observe* (network captures) into a single model, and every engine works on that model. Today it answers four questions: **does the segmentation respect the zones and conduits?**, **does what happens on the wire match what is on paper?** **what happens to the power supply if someone takes over a device?** and **what keeps running if I isolate a zone, and how long to recover?**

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

## Stages 1 to 6 (today)

Plant model (zones, assets, conduits, flows, with provenance) · importers (architecture JSON, CSV assets and firewall rules, OTScope JSON, PCAP/PCAPNG) · `segmentation` engine (missing conduits, IT-to-plant Purdue jumps, public IPs, unzoned assets) · `drift` engine (unknown assets, undeclared flows, silent rules) · `consequence` engine (opens the grid elements each device operates, solves the power flow with `pandapower`, and reports MW unserved, overloads and voltage violations, per device and from every exposed entry point) · self-contained HTML report.

![Consequences](docs/img/consecuencias.png)

Atalaya never opens pandapower files (their JSON format can instantiate arbitrary classes). The grid is either a built-in test network or a plain-data JSON description (`atalaya.grid/1`). Reach from an exposed device assumes frictionless lateral movement, so results are a ceiling, not a forecast. Power flow only (steady state).

`isolation` engine (declare what the plant does and what each function needs; simulate isolating IT and third parties, a zone or a suspect device; see which functions keep running, run degraded on manual operation, or are lost; recovery order, critical path and RTO check) · `atalaya runbook` (containment runbook in Markdown; text only, executes nothing).

![Isolation](docs/img/aislamiento.png)

`detection` engine (detection as code: rules are plain JSON data, no regex, no code, no YAML; each rule ships tests against PCAPs with at least one positive and one negative case; thresholds, selectors by asset, zone, CIDR, unknown or public IP; 7 built-in rules) · `atalaya detect capture.pcap -m model.json` · `atalaya rules validate|test`. See [docs/REGLAS.md](docs/REGLAS.md) (Spanish).

`physics` engine (physical-process detection: invariants as plain JSON data over CSV time series: range, rate of change, frozen sensor, relation between signals, implication, balance; `atalaya physics learn` proposes invariants from normal data for you to review; `atalaya physics detect --label` measures attacks detected and time to detect). The demo feeder has 5 injected attacks, all detected with 0 false episodes. See [docs/PROCESO-FISICO.md](docs/PROCESO-FISICO.md) (Spanish).

`coverage` engine (which possible damage has no detection watching it: crosses assets, MITRE ATT&CK for ICS techniques, network rules and physical invariants, observed traffic, consequence and exposure; `atalaya coverage` ranks the gaps and `--write-rules` writes valid rule skeletons to close them; it is an estimate, not proof). See [docs/COBERTURA.md](docs/COBERTURA.md) (Spanish).

Security: every file is untrusted input. JSON, types, ports and sizes are validated, nothing is deserialized with code, runbook text is escaped, and the code is checked with `bandit` and fuzzing in CI.

Roadmap (stages 7, 7b, 8 and 9 done; 9 = explainable OT risk index with possible loss, trend, reduction plan and executive report, see docs/RIESGO.md; 8 = incidents: alerts clustered with ATT&CK chain, possible impact, timeline, next steps and a case with audit, see docs/INCIDENTES.md; 7b = action framework with per-zone autonomy, cost simulation, approval, rollback and audit, lab mode only, see docs/ACCIONES.md): coverage-gap analysis, remote-access broker (control plane: requests, dual approval, one-time credentials, hash-chained audit; see docs/ACCESO-REMOTO.md). See the Spanish README for details and [docs/ARQUITECTURA.md](docs/ARQUITECTURA.md) for the model specification.

## License

MIT
