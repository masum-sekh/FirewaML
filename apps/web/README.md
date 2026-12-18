# FirewaML Web Console

The FirewaML frontend is a React and TypeScript dashboard built with Vite. It
connects to the FirewaML FastAPI gateway through a development-server proxy.
The dashboard includes prompt inspection, overview metrics, threat
intelligence, audit logs, policies, authorization, provider status, analytics,
and application settings.

For complete repository setup—including the backend, environment variables,
and testing—see the [Getting Started Guide](../../docs/GETTING_STARTED.md).

## Prerequisites

- Node.js
- Bun (the frontend lockfile is `bun.lock`)
- A running FirewaML gateway on `http://127.0.0.1:8765`

## Install and run

From this directory (`apps/web`):

```powershell
bun install --frozen-lockfile
```

If the gateway requires developer authentication, create `.env.local` in
`apps/web` with the same development key configured for the backend:

```dotenv
FIREWAML_DEV_API_KEY=your-temporary-development-key
```

This key is read by Vite and attached server-side to proxied API requests. Do
not add it to frontend code or commit it. Restart the Vite server after
changing this file.

Start the development server:

```powershell
bun run dev
```

Open [http://localhost:3000](http://localhost:3000). Requests under
`/api/firewaml` are proxied to `http://127.0.0.1:8765`.

The root [Getting Started Guide](../../docs/GETTING_STARTED.md) has the
instructions for installing and starting the gateway.

## Available scripts

| Command | Description |
| --- | --- |
| `bun run dev` | Start the Vite development server on port 3000 |
| `bun run lint` | Run the TypeScript check |
| `bun run build` | Create a production build in `dist/` |
| `bun run preview` | Preview the production build locally |

Use the corresponding `npm run <script>` command if dependencies were
installed with npm instead.
