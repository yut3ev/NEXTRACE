<div align="center">
  <img src="apps/desktop/public/nextrace-mark.svg" alt="NEXTRACE" width="76" />
  <h1>NEXTRACE</h1>
  <p><strong>A focused desktop workspace for authorized web security research.</strong></p>
  <p>Define scope · review assets · document evidence · produce clear reports</p>
</div>

<p align="center">
  <img src="docs/assets/nextrace-readme.gif" alt="NEXTRACE workflow overview" width="100%" />
</p>

<p align="center"><strong>Meet the new wolf mark — sprinting through the scope-to-report workflow.</strong></p>

<p align="center">
  <img src="docs/assets/nextrace-dashboard.png" alt="NEXTRACE dashboard with the updated wolf identity and red accent theme" width="100%" />
</p>

<p align="center"><sub>Dashboard preview · local workspace · the empty state is intentional; no sample findings or fabricated metrics are shown.</sub></p>

The updated identity pack is available in [`brand-assets/`](brand-assets/), including light/dark lockups, the wolf mark, SVGs, and app icons. The interface uses **signal red `#FF3B30`** for brand emphasis against a dark workspace. The animated README hero is generated from the supplied wolf mark by [`scripts/generate_readme_animation.py`](scripts/generate_readme_animation.py).

<p align="center">
  <a href="https://github.com/yut3ev/NEXTRACE/actions/workflows/ci.yml"><img src="https://github.com/yut3ev/NEXTRACE/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-FF3B30.svg" alt="MIT license" /></a>
  <img src="https://img.shields.io/badge/Python-3.12%2B-brightgreen.svg" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/Tauri-v2-orange.svg" alt="Tauri v2" />
  <img src="https://img.shields.io/badge/TypeScript-5.6-blue.svg" alt="TypeScript 5.6" />
</p>

NEXTRACE keeps an authorized assessment in one local workspace. It is designed for careful research, not for indiscriminate scanning or automatic exploitation.

## What it is for

- Record a program and its allowed scope before doing active work.
- Organize assets, imported HAR/OpenAPI data, jobs, findings, and evidence.
- Keep planning separate from execution and require review at important boundaries.
- Export reports from records that actually exist in the workspace.
- Optionally use consent-gated, redacted AI assistance for analyst support.

## Start in a few minutes

### Requirements

- Python 3.12+
- Node.js 20+ and npm
- Rust and Tauri system dependencies only if you need a native desktop build

### Local Full Mode (real frontend + Python engine)

Local Full Mode builds the frontend, starts the real Python engine, and opens a browser URL served from your own computer. It does not require an external server; the service listens on `127.0.0.1` and is not exposed to your network. Install Python 3.12+ and Node.js 20+ with npm first.

The first-time setup below installs the engine and frontend dependencies. Run it from the repository root.

#### Linux / macOS

```bash
cd engine
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
cd ../apps/desktop
npm ci
cd ../..
./scripts/run-local-web.sh
```

#### Windows PowerShell

```powershell
cd engine
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
cd ..\apps\desktop
npm ci
cd ..\..
.\scripts\run-local-web.ps1
```

Open the `http://127.0.0.1:1420/?token=...` URL printed in the terminal. Keep that terminal open while using NEXTRACE; press `Ctrl+C` there to stop it. The `.sh` and `.ps1` launchers build the UI and connect it to the local engine and database. They do not require Tauri or Rust.

### Run only the frontend preview

```bash
cd apps/desktop
npm ci
npm run dev
```

Open the local URL printed by Vite. This is a UI-only preview with browser-local demo storage; it does not start the real engine.

### Prepare and test the engine

```bash
cd engine
python3 -m venv .venv
source .venv/bin/activate       # Windows: .venv\\Scripts\\Activate.ps1
pip install -e ".[dev]"
pytest tests/ -q
```

For the separate root Python package, use the same pattern from the repository root and run `pytest tests/ -q`.

## How to use NEXTRACE

1. **Create a program** and write down the authorization context.
2. **Define scope** with inclusions and exclusions. Review representative in-scope and out-of-scope examples.
3. **Review assets** imported from local files or produced by configured adapters.
4. **Plan and approve tests** before starting a supported operation.
5. **Attach evidence** and review findings manually.
6. **Export a report** only after checking its contents.

The safest first walkthrough is [the Arabic quick start](docs/QUICKSTART_AR.md) or the [user guide](docs/user_guide.md).

## Standards, Coverage & Headless Recon

The **Standards & Recon** workbench provides a persistent, evidence-linked starter checklist for OWASP WSTG 4.2 and ASVS 5.0.0, with separate `untested`, `tested-but-uncovered`, and evidence-backed `covered` states. Finding reports include cautious CWE and OWASP Top 10 mappings; ATT&CK is left unmapped unless adversary behavior is evidenced. Offline AWS/Azure/GCP name candidates are explicitly unverified, and local JS/URL text can be used to build a bounded custom wordlist without fetching URLs. A JSON-output CLI supports local programs/assets/findings/coverage queries plus scoped cloud candidates and local-file wordlists:

```bash
nextrace-cli coverage --program-id PROGRAM_ID --db /path/to/nextrace.db
nextrace-cli cloud-candidates --program-id PROGRAM_ID --domain example.org --db /path/to/nextrace.db
nextrace-cli wordlist --program-id PROGRAM_ID --domain example.org --files ./app.js ./urls.txt --db /path/to/nextrace.db
```

The standards catalog is curated (10 controls), not the complete OWASP standards. Cloud output is pattern-based and does not establish that a resource exists. See [standards, coverage, recon, and CLI details](docs/STANDARDS_AND_RECON.md) for boundaries and full usage.

## Important boundaries

- Use NEXTRACE only on systems and programs you are explicitly authorized to assess.
- Importing HAR, OpenAPI, CSV, or JSON data does not replay requests or contact the represented hosts.
- Scope checks are application controls, not a replacement for OS-level egress controls.
- An adapter, plan, or AI suggestion is not proof that a vulnerability exists.
- AI is optional, disabled unless configured, consent-gated, and requires human verification.

## For contributors

The desktop shell is React + TypeScript + Vite inside Tauri v2. The local engine is Python and communicates through a bounded NDJSON sidecar protocol. The detailed engineering material stays in `docs/` for contributors who need it:

- [Recon engine audit and rebuild roadmap](docs/RECON_ENGINE_AUDIT.md)
  - [Architecture](docs/architecture.md)
- [Security boundaries](docs/SECURITY_BOUNDARIES.md)
- [Integrations](docs/INTEGRATIONS.md)
- [Packaging](docs/packaging.md)
- [Testing plan](docs/TEST_PLAN.md)
- [Transformation report](docs/TRANSFORMATION_REPORT.md)
- [Animated technical workflows](docs/ANIMATED_WORKFLOWS.md)
- [Local Web Mode preview](docs/LOCAL_WEB_PREVIEW.md)

Run the main checks before opening a change:

```bash
python3 -m pytest engine/tests -q
python3 -m pytest tests -q
cd apps/desktop && npm run build
```

## License

NEXTRACE is released under the [MIT License](LICENSE). Preserve the authorization, scope, redaction, and evidence controls when changing behavior.
