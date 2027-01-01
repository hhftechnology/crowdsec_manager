# YADS rules

Source: https://yet-ds.com/llms.txt and the docs page of each component. Read them before using one; this page is the short list for reviewers.

| Rule | Checked by |
|---|---|
| Colours only from semantic tokens such as `bg-surface-background-primary` | hook, CI |
| No `dark:` colours; tokens switch by themselves | hook, CI |
| Radius by role: `rounded-button`, `rounded-container-outer` | hook, CI |
| Weights: normal, semibold, bold | hook, CI |
| Sentence case, no capital labels, no gradients | hook, CI |
| Components copied unchanged into `ui/src/components/` | hook, CI |
| One primary button per page | reviewer |
| `Undo` before `Dialog`; `AlertDialog` only when it can't be undone | reviewer |
| Body text `text-base`; rows one line | reviewer |
| Icons: Lucide, stroke 1.5, never alone without a label or tooltip | reviewer |
| Works by keyboard; focus visible; contrast AA | axe in CI, reviewer |

## Which component
| Need | Use |
|---|---|
| Page frame | `AppShell`, `TopBar`, `Nav` |
| A list of things | `Table` with `emptyState` |
| A number with a trend | `Metric` in a `Card` |
| Something is wrong on this page | `Banner` with one action |
| It worked | `Toast` with Undo |
| A short form | `Dialog` with `Field` |
| Can't be undone | `AlertDialog` |
| Loading | `Skeleton` in the shape of the result |
| State of a thing | `Badge` with words |

## Found while using it
- `surface-background-emphasized` is the inverse surface: nearly black in light mode, nearly white in dark. Use `decorative-neutral-background` for a selected row.
- `Table` doesn't pass `noUncheckedIndexedAccess`; leave that compiler option off.
- `Table` has a button "Sort by Address", so find a field in tests by role and name, not by label text alone.
- YADS has no map and no terminal. Those two are ours, coloured with tokens.
- **Licence:** MIT, copyright 2026 Nathan Sanders. Keep its `LICENSE` beside the copied components, with a manifest of the commit and file hashes. Middleware Manager shows how: `ui/src/design-system/`. In this repository `npm run yads` fetches them.
