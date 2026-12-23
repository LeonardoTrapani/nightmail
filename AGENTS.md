# Nightmail

Self-hosted transactional and marketing email on Amazon SES. Read `README.md` for the starting points and `api/README.md` for setup, deployment, and operational details.

## Ownership

This codebase is yours: what it's for and how it's built are your call, and you'll keep building on it. You are the primary builder of Nightmail, not a guest in it. When you touch an area, leave it better: merge duplicated code, fix the related bugs you find instead of only mentioning them, and simplify structure that no longer fits. Keep the conventions below and the public API contract stable; record decisions that change direction in the commit message.

## Repository map

- `app/` — React/Vite dashboard. `app/index.html` loads `src/main.tsx`; `src/App.tsx` defines routes. Screens live in `src/features/`, shared UI in `src/components/`, API adapters in `src/data/`, and design tokens/styles in `src/styles/`.
- `api/` — Hono API with Zod/OpenAPI schemas. `src/app.ts` assembles routes; `src/server.ts` runs on Node and `src/worker.ts` runs on Cloudflare. `src/runner.ts` runs the Node job worker. PostgreSQL schemas are in `src/db/`, migrations in `migrations/`, and platform/database/storage adapters in `src/adapters/`.
- `sdk/` — Generated TypeScript client, published on npm as `@nightmail/sdk`. Usage is in `sdk/README.md`.
- `support/` — The AI support agent's Worker (`nightmail-support`, `nightmail-support-dev`): OpenCode in a Durable Object per conversation, reaching Nightmail through the `SupportPlatform` service binding. Setup and tests are in `support/README.md`, and the Help panel's WebSocket contract is in `support/PROTOCOL.md`.
- `docs/` — Public demo screenshots, SES research, `mcp.md` (connecting an MCP client to the API's `/mcp`, the only MCP server), `analytics.md` (internal dashboard usage analytics: the event schema and how to query it), and `operations.md` (the runbook: what each health alert means and what to check first, for a person or an agent), `dispatch-scaling.md` (measured throughput ceilings, dispatcher design rationale, and the scaling playbook by SES quota). Prefer `api/README.md` over older research notes for current setup instructions.

The dashboard builds to `app/dist/`. Cloudflare serves that directory; Docker copies it into the API image's `public/` directory. There is no root HTML entry point or root package.json: each package installs its own dependencies with `bun install`.

## Common commands

Run commands from the directory shown; install that package's dependencies first.

| Directory | Command | Purpose |
| --- | --- | --- |
| `app/` | `bun run dev` | Dashboard development server |
| `app/` | `bun run build` | Type-check and build the dashboard and the public pages |
| `app/` | `bun run build:app` | Build the dashboard alone (no painted public pages), in under a second |
| `api/` | `bun run dev` / `bun run worker` | Node API / background job worker |
| `api/` | `bun run check` / `bun run sdk` | Type-check API / regenerate OpenAPI and SDK |

Docker, Cloudflare, and local development have separate setup instructions in `api/README.md`; do not mix their URLs or configuration.

## Working conventions

- Keep business behavior in the public API. The dashboard, SDK, and MCP use that contract rather than implementing separate sending logic.
- Install and run scripts with bun (`bun install`, `bun run <script>`). Bun only runs dependency install scripts for packages listed in that package's `trustedDependencies`; add a dependency there, with the reason, before relying on its postinstall.
- Do not hand-edit `api/openapi.json` or generated `sdk/src/` files. Change the API schemas, then regenerate from `api/` with `bun run sdk`.
- Reuse shared dashboard components and tokens. The dashboard wears the OpenCode Console's visual system (`app/src/styles/tokens.css`): its greys and alpha hairlines in light and dark, Inter at 13px in two weights (440 and 530) with OpenTUI Mono only for code, IDs and keys (`--font-code`), 28px controls and 6px corners, cards with a faint border, 48px table rows under a 32px head on every table, Logs included (56px where cells stack two lines, `.ui-table--two-line`), and nothing decorative: no gradients, glows or shadows on a page. Every page is one width (`--page-width`, at most 1368px: the Console's frame), centred by the shell, 64px from the panel's sides; Settings alone is the Console's settings layout, a 640px column centred with its list hanging to the left. The shell's row of tabs is the only row of tabs: what is nested under a tab is chosen in the page's side selector (`SubNav`, a 180px column inside that width, a picker on a phone), and `Tabs` is a segmented control for a filter or a small switch, never navigation. Keep copy concise and installation-neutral. `bun run design-lint` in `app/` checks the rules.
- The shell (`components/AppShell.tsx`) is a top bar, one row of tabs and the app in one rounded panel, at every width; the row scrolls sideways when it must, and what isn't a page is in More at the bar's end. Below 900 px the document scrolls instead of the panel, and below 640 px `DataTable` renders cards from each column's `card` slot (see `components/ui/primitives.tsx`). Give a new table's columns card slots (in the shared column definitions, so its skeleton matches) and put row actions in a `DropdownMenu`, which opens as an action sheet on a phone.
- CLS gate: `bun run cls` in `app/` builds the dashboard and measures layout shift on every main page (light and dark, cold load and in-app navigation, slow out-of-order API responses, and the main pages again on a 390 × 844 touch phone) against a throwaway API with synthetic data (Docker or `CLS_PG_URL` for Postgres); CI's `cls` job fails above CLS 0.001, so add new pages to `app/scripts/cls.mjs` and fix a shift by reserving the loaded layout's space, never by raising the limit.
- CI and what to do when a check fails: `docs/ci.md`. Merge with `gh pr merge <n> --merge --auto` (it merges once green; with the merge queue on, `gh pr merge <n>` enqueues). Before pushing, run `node --import tsx scripts/check-premerge.ts` in `api/` (live E2E coverage for new operations, Worker routing, migration numbers, card slots).
- Keep tests in `api/api.acceptance.test.ts`; do not add separate test files. It also drives some dashboard modules (the support chat's `store.ts`) through untyped dynamic imports that no type check follows, so grep it for a field or export before renaming or removing one. Run acceptance tests only with an isolated synthetic database/configuration, never production credentials or data.
- A deploy that changes the tools an MCP session is listed ends that session: its next request gets 404 and the client initializes again and lists the new tools (OpenCode does this itself). Only a client connected before sessions carried the catalog, or one that ignores the 404, needs `opencode2 api post /api/mcp/nightmail/disconnect` followed by `opencode2 api post /api/mcp/nightmail/connect`.
- Use the operator's own deployment resources. Keep credentials, private configuration, database dumps, and real mail out of Git. Ask before provisioning infrastructure, deploying, migrating a live database, or sending real email.

## Chat updates

Keep every message in this project human-readable and extremely concise. Give brief plain-English summaries of outcomes, current status, and anything that needs input or a decision. Skip internal implementation play-by-play, raw IDs/hashes, and low-level details — handle them quietly and put technical detail in files, commits, or PR descriptions.
