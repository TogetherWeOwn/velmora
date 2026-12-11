---
title: UI Consistency
include:
  - "apps/console/public/**"
---

# UI consistency review

Review only the changed lines of the console.

- Colours and sizes come from the variables in `apps/console/public/app.css`; no hard-coded colours.
- No new libraries, frameworks or other origins; the page is plain HTML, CSS and JS.
- Controls are native elements with visible focus and labels that match the visible text.
- Long actions (upload, delete, move) show progress and can be cancelled where they already could.
