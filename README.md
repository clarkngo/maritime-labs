# Maritime Labs

Interactive simulators of ship systems and maritime OT security, published with GitHub Pages at
**https://clarkngo.github.io/maritime-labs/**. This repo is part of the [Maritime hub](https://clarkngo.github.io/maritime/).

| Lab | Page | Status |
| --- | --- | --- |
| Ballast Water Control | [`ballast.html`](ballast.html) | Available |
| Fish Processing Line | [`fish.html`](fish.html) | Available |
| Engine Cooling Systems | [`cooling.html`](cooling.html) | Available |
| Steering Gear | [`steering.html`](steering.html) | Available |
| Power Management & Generator Sync | [`power.html`](power.html) | Available |
| Reefer Container Monitoring | [`reefer.html`](reefer.html) | Available |
| Bridge Navigation Network | [`nav.html`](nav.html) | Available |

## Animated prototype

[Seawater Pump P-101A](https://clarkngo.github.io/animation-styles/pump-blueprint/) builds the cooling lab's duty seawater pump in 3D from 195 parts, with a cutaway showing the flow through the impeller and volute, an exploded view and a blueprint mode.

## How each lab is built

Each lab is one static page. There is no build step and no framework.

- `index.html`: the catalog page, with search and a subject filter. Add new labs to the `LABS` array in it.
- `<lab>.html`: the lab page (Learn, Simulator, Labs, Knowledge check, Glossary, My record).
- `assets/labs.css`, `assets/labs.js`: theme, dark mode, tabs, glossary flip cards, quiz and the progress record. Every lab shares these.
- `assets/console.css`: the control-console styles that every simulator shares (readouts, operator station, ladder, alarms, trends, fault and attack lab).
- `assets/console.js`: the shared simulator engine used by Labs 03–07: clock, alarms (ISA-18.2), event and traffic logs, ladder view, I/O table, trends, the fault, mystery and attack lab with defenses, checkpoints and the record. Each lab passes it a config with its own model.
- `assets/<lab>.js` (and `assets/<lab>.css` for the first two labs): the lab's own drawing, process model, control logic and UI.

Progress is stored in the browser's `localStorage`. Students can download or print their record.

## Run locally

```bash
python3 -m http.server 8000
```

Then open http://localhost:8000/.
