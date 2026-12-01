# Architecture
- Keep this deliverable a standalone Python/Streamlit application; the requested local inference and SQLite architecture must remain intact.
- Centralize visual tokens in assets/style.css and chart tokens in frontend/theme.py; all pages must share one design system.
- Route navigation through session state callbacks before widget creation; this prevents stale navigation and widget-state mutation errors.
- Store optional rich analysis JSON beside existing result columns; old SQLite records and save_scan callers must remain compatible.
- Display component readiness only after a real load/inference, OCR or database probe; file existence alone does not establish availability.
- Escape all submitted input before HTML rendering and never navigate to scanned links; suspicious content is data, not markup.
- Run tests against temporary databases; demonstration/test scans must never pollute the supplied history.
