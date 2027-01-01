---
name: yads-page
description: Build or change a screen in ui/ with YADS. Use for pages, dialogs, tables, charts and wording.
---

# A YADS page

Before you start: open the wireframe for the screen and read its design notes. Read https://yet-ds.com/llms.txt and the docs page of every component you will use.

1. Get components with `npx shadcn@latest add @yads/<name>`. They stay unchanged. Your own compositions go in `ui/src/parts/`.
2. Build the page from `AppShell`, `TopBar`, `Table`, `Field`, `Dialog`, `Banner`, `Toast`.
3. Cover every state: loading, empty, failed, site offline, needs setup, not supported, no permission.
4. Test what the person sees: roles and names, not class names. Example: `examples/ui/src/pages/AllowlistPage.test.tsx`.
5. Look at it in light and dark, at 1440, 768 and 360 pixels.

Rules the hook enforces: semantic tokens only, no `dark:` colours, no raw radius, weights normal, semibold and bold, sentence case, no gradients.

Rules it cannot see
- One primary button per page.
- Prefer Undo over "Are you sure?". Ask first only when it cannot be undone, and then use `AlertDialog`.
- Rows are one line, 40px tall. Hide less important columns on phones; never cut one off.
- Colour is never the only sign. Add a word or icon.
- `surface-background-emphasized` is the inverse surface, nearly black in light mode. For a selected row use the neutral tokens.
- Maps are the one exception to "use a YADS component", because YADS has none. Colours still come from tokens.
- Charts load only when opened. Mind the page budget.

Wording: say what happened and what to do. "This site did not answer. Try again." Not "Error 502".
