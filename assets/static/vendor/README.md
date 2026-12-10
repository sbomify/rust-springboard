# Vendored scripts

Served from `/static/vendor/` so the dashboard loads nothing from a CDN. Taken from the npm registry tarballs, checked against the registry's `dist.integrity`.

| File | Package | Licence |
|---|---|---|
| `chart.umd.min.js` | [chart.js](https://www.chartjs.org) 4.6.2 (`dist/chart.umd.min.js`) | MIT (`LICENSE-chart.js.md`) |
| `chartjs-adapter-date-fns.bundle.min.js` | [chartjs-adapter-date-fns](https://github.com/chartjs/chartjs-adapter-date-fns) 3.0.0 (`dist/…bundle.min.js`), which bundles [date-fns](https://date-fns.org) | MIT (`LICENSE-chartjs-adapter-date-fns.md`); date-fns is MIT too |
