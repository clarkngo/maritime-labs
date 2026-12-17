# Maritime Labs

Interactive simulators of ship systems and maritime OT security, published with GitHub Pages at
**https://clarkngo.github.io/maritime-labs/**. This repo is part of the [Maritime hub](https://clarkngo.github.io/maritime/).

| Lab | Page | Status |
| --- | --- | --- |
| Ballast Water Control | [`ballast.html`](ballast.html) | Available |
| Fish Processing Line | [`fish.html`](fish.html) | Available |
| Engine Cooling Systems | — | Coming soon |
| Steering Gear, Power Management, Reefer, Bridge Navigation Network | — | Planned |

## How each lab is built

Each lab is one static page. There is no build step and no framework.

- `index.html`: the catalog page, with search and a subject filter. Add new labs to the `LABS` array in it.
- `<lab>.html`: the lab page (Learn, Simulator, Labs, Knowledge check, Glossary, My record).
- `assets/labs.css`, `assets/labs.js`: theme, dark mode, tabs, glossary flip cards, quiz and the progress record. Every lab shares these.
- `assets/console.css`: the control-console styles that every simulator shares (readouts, operator station, ladder, alarms, trends, fault and attack lab).
- `assets/<lab>.css`, `assets/<lab>.js`: the lab's own drawing, process model, PLC logic and UI.

Progress is stored in the browser's `localStorage`. Students can download or print their record.

## Run locally

```bash
python3 -m http.server 8000
```

Then open http://localhost:8000/.
