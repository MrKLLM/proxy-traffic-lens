# Proxy Traffic Lens

[中文](./README.md)

An ultra-lightweight local traffic analytics dashboard for **sing-box** and **Mihomo (Clash Meta)**. No Docker, no heavy frontend bundler, ~**15–25 MB RAM** in the background, storing daily traffic breakdowns per rule, policy group, outbound node, direct share, and fallback traffic in SQLite.

## Highlights

- **Tiny footprint**: Pure Python + SQLite WAL + single-file offline HTML/SVG.
- **Dual-core support**: Works with both **sing-box** (including multi-ruleset `rule_set=[...]`) and **Mihomo / Clash Meta** Clash API (`/connections`).
- **Flexible config**:
  - Auto-probes common local controller ports (`20123`, `9090`, `9097`)
  - Read-only reference to an external `sing-box` JSON or `Mihomo` YAML config
  - In-app Settings drawer for manual controller & secret entry with live connection test
- **Editorial Gallery Liquid Glass UI**:
  - Warm pearl-ivory gallery canvas with diffused botanical jade, ultramarine, and ochre washes refracting behind translucent glass (Light default + Obsidian Dark toggle)
  - **Serif display numerals** paired with clean sans `tabular-nums` data UI, instant Chinese / English switch
  - Rock-steady 3-column floating header: **`Day / 7D / 30D / Month` pill stays dead-center with zero horizontal shift**, paired with an always-mounted date capsule & calendar popover
  - **Unboxed hero + interactive Flow Prism stage**: background **spring-physics dot-matrix particle `01`/code data stream** (repels smoothly on mouse glide and snaps back elastically); foreground massive serif total figure, spectrum flow bar, and half-screen **3-column Flow Sankey** with hover path spotlight and click-to-drilldown rules
  - **In-app Windows autostart & silent mode toggles** inside the Settings sheet (headless `pythonw.exe` by default, no admin required)
  - **Floating bottom frosted Dock** switching smoothly across `Flow Lens`, `Rules`, `Trends`, and `Domains`
- **Rule Optimization & Export**:
  - Click any rule row to drill down into top domains, processes, and raw matching rule
  - One-click copy helpers for `Host`, `sing-box` JSON rule snippet, and `Mihomo` rule snippet
  - One-click **CSV / JSON** export
- **CLI quick view**: Run `report.py` anytime from your terminal.

## Quick Start

```powershell
pip install -r requirements.txt
powershell -ExecutionPolicy Bypass -File scripts\start-background.ps1
```

Open `http://127.0.0.1:20129` in your browser. Click the Settings icon in the top right to point to your read-only `config.json` / `config.yaml` or enter your Clash API address and secret.

### CLI Examples

```powershell
python report.py             # Today's summary and top rules
python report.py --days 7    # Last 7 days daily totals
python report.py --fallback  # Top fallback domains and processes
python report.py --rule AI   # Drill down into matching rules
```

### Windows Autostart

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-autostart.ps1
powershell -ExecutionPolicy Bypass -File scripts\uninstall-autostart.ps1
```

## Privacy & Security

- Dashboard binds strictly to `127.0.0.1` with `Host`/`Origin` validation on mutating API endpoints.
- `data/`, `config.local.json`, and `rule_aliases.json` are gitignored.
- Secrets are never returned by `/api/settings` or written to logs.

## License

[MIT](./LICENSE)
