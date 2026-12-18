# FirewaML — Installation, Cloning & Testing Guide

This guide explains how to clone, install, configure, run, and test FirewaML on
a Windows computer. No previous FirewaML development experience is required.

## 1. Project overview

FirewaML is a policy-driven security gateway designed to sit between client
applications or AI agents and Large Language Models (LLMs). It provides:

- Prompt and input inspection
- Risk assessment and policy enforcement
- Allow, Review, and Block decisions
- Developer API-key authentication
- Rate limiting
- Provenance and context validation
- Authorization workflows
- Privacy-conscious audit logging
- Optional integration with local LLM providers such as LM Studio

> **Important:** FirewaML is a defense-in-depth security layer, not a guarantee
> that all prompt injection or other attacks will be detected.

## 2. Prerequisites

Install the following software before starting:

| Software | Purpose |
| --- | --- |
| Git | Clone the repository |
| Python 3.11+ | Run the backend |
| Node.js and npm | Run the frontend |
| PowerShell | Execute Windows commands |

Verify the installations in PowerShell:

```powershell
git --version
python --version
node --version
npm --version
```

## 3. Clone the repository

Open PowerShell and execute:

```powershell
git clone https://github.com/masum-sekh/FirewaML.git
```

Navigate into the project and check the repository:

```powershell
cd FirewaML
git status
```

## 4. Backend installation

### 4.1 Create a Python virtual environment

From the repository root:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, allow it for the current terminal session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### 4.2 Install Python dependencies

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4.3 Configure backend environment variables

Set temporary development secrets in this PowerShell terminal:

```powershell
$env:FIREWAML_DEVELOPER_API_KEY = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
$env:FIREWAML_AUTHORIZATION_SECRET = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
```

These are temporary local development values. Do not publish them or commit
them to Git. Keep this PowerShell terminal open; the backend uses these
environment variables.

## 5. Configure the backend port

The frontend proxy targets `http://127.0.0.1:8765`, while
`scripts/start_gateway.ps1` currently starts the backend on port `8000`. Make
the ports consistent before starting the backend:

1. Open `scripts/start_gateway.ps1`.
2. Find `--port 8000` and change it to `--port 8765`.
3. Save the file.

The development addresses will then be:

| Component | Address |
| --- | --- |
| Backend | `http://127.0.0.1:8765` |
| Backend API documentation | `http://127.0.0.1:8765/docs` |
| Frontend | `http://localhost:3000` |
| LM Studio (optional) | `http://localhost:1234` |

## 6. Start the backend

In the activated Python environment, with the backend environment variables
configured, run:

```powershell
.\scripts\start_gateway.ps1
```

Keep this terminal running. Open another PowerShell terminal and verify the
backend:

```powershell
Invoke-RestMethod http://127.0.0.1:8765/health
```

A successful response indicates that the backend health endpoint is reachable.
You can also open the API documentation at
`http://127.0.0.1:8765/docs`.

## 7. Frontend installation

Open a second PowerShell terminal and navigate to the frontend directory. If
the terminal starts in the repository's parent directory, run:

```powershell
cd FirewaML\apps\web
```

If it starts in the repository root, run:

```powershell
cd apps\web
```

Install dependencies from the committed lockfile:

```powershell
npm ci
```

### 7.1 Configure the frontend development proxy

Create or edit `apps/web/.env.local` and add:

```dotenv
FIREWAML_DEV_API_KEY=YOUR_TEMPORARY_DEVELOPER_API_KEY
```

Replace the placeholder with the same temporary developer API key configured
for the backend. The key is used by the Vite development server to authenticate
its proxy requests. Do not put it in frontend application code, commit it to
Git, or expose it as a browser-side environment variable.

### 7.2 Start the frontend

From `apps/web`, run:

```powershell
npm run dev
```

Open `http://localhost:3000`. The frontend communicates with the backend
through the configured Vite proxy at `/api/firewaml`.

## 8. Test the application

Once both servers are running, check the following:

- [ ] Frontend opens successfully.
- [ ] Backend health endpoint responds.
- [ ] Dashboard loads.
- [ ] API requests reach the backend.
- [ ] Developer authentication is enforced where required.
- [ ] Prompt inspection returns a result.
- [ ] Risk assessment is displayed.
- [ ] Enforcement decisions are displayed.
- [ ] Audit events are available.
- [ ] No unexpected browser-console errors appear.

Some dashboard features may depend on backend endpoints or integrations that
are still under development. Do not assume every page is fully operational
simply because the dashboard loads.

## 9. Test the API

Open the interactive API documentation at
`http://127.0.0.1:8765/docs`. Explore the available endpoints, including:

| Endpoint | Purpose |
| --- | --- |
| `GET /health` | Backend health check |
| `POST /v1/analyze` | Analyze submitted content |
| `POST /v1/inspect` | Structured inspection workflow |
| `POST /v1/chat/completions` | Authenticated chat gateway |
| `POST /v1/policy` | Evaluate policy |
| `GET /v1/metrics` | Gateway metrics |
| `GET /v1/audit/events` | Audit events |
| `POST /v1/authorization/issue` | Issue an authorization grant |
| `POST /v1/authorization/verify` | Verify an authorization grant |
| `POST /v1/authorization/revoke` | Revoke an authorization grant |

Some endpoints require authentication or specific request schemas. Use the
schemas displayed in the API documentation.

### Important security checks

Verify that:

- Requests without valid developer authentication are rejected where
  authentication is required.
- Invalid credentials do not reach the upstream model provider.
- Review or Block decisions do not result in unauthorized forwarding.
- Authorization requirements are enforced.
- Audit records do not unnecessarily expose sensitive request content.

## 10. Run automated backend tests

From the repository root, activate the virtual environment if necessary:

```powershell
.\.venv\Scripts\Activate.ps1
```

Run the complete test suite:

```powershell
python -m pytest -q
```

For detailed output:

```powershell
python -m pytest -v
```

To run integration tests:

```powershell
python -m pytest -v tests/integration
```

Some integration tests depend on external services. For example, LM Studio
integration tests require a running, accessible LM Studio server and a loaded
model. A skipped optional integration test does not necessarily indicate a
failure.

## 11. Run frontend checks

Navigate to the frontend directory:

```powershell
cd apps\web
```

Run linting/type checking:

```powershell
npm run lint
```

Run the production build:

```powershell
npm run build
```

A successful build confirms that the frontend can be compiled for production.

## 12. Optional: Connect LM Studio

FirewaML can integrate with a locally running LM Studio instance.

1. Install and launch LM Studio separately.
2. Start its local server and verify the API is accessible at
   `http://localhost:1234/v1`.
3. Configure the backend environment as appropriate:

   ```powershell
   $env:LM_STUDIO_BASE_URL = "http://localhost:1234/v1"
   ```

An optional API key can be configured through `LM_STUDIO_API_KEY` if required
by the provider setup.

Run the LM Studio integration tests:

```powershell
python -m pytest -v tests/integration/test_lm_studio.py
```

These tests require the LM Studio server to be running and a compatible model
to be available.

## 13. Troubleshooting

### Frontend cannot communicate with backend

Check that:

- The backend is running on port `8765`.
- The Vite proxy targets `http://127.0.0.1:8765`.
- `FIREWAML_DEV_API_KEY` matches the backend's
  `FIREWAML_DEVELOPER_API_KEY`.
- The frontend development server was restarted after editing `.env.local`.

### Backend authentication fails

Check that:

- The developer API key is configured.
- The key is at least 16 characters long.
- The backend was started after setting its environment variables.
- The frontend proxy uses the same development key.

Never paste actual secrets into public issue reports.

### Port already in use

Check the listening processes:

```powershell
Get-NetTCPConnection -State Listen |
    Where-Object { $_.LocalPort -in 3000, 8000, 8765, 1234 } |
    Select-Object LocalAddress, LocalPort, OwningProcess
```

Identify a process using its PID:

```powershell
Get-Process -Id <PID>
```

### Python dependency errors

Confirm that the virtual environment is active:

```powershell
python -c "import sys; print(sys.executable)"
```

It should point to the repository's `.venv` directory.

### Frontend dependency errors

From `apps/web`, run:

```powershell
npm ci
```

This reinstalls dependencies using the committed lockfile.

## 14. Security and development notes

- Never commit `.env`, `.env.local`, API keys, or authorization secrets.
- Use temporary development credentials when testing.
- Do not expose the development gateway directly to the public internet.
- Do not configure arbitrary client-controlled upstream URLs.
- ML classification is evidence, not an authorization decision.
- Tool execution must remain subject to enforcement at the execution boundary.
- Treat FirewaML as one layer of a broader security architecture.

## 15. Project status

FirewaML is an actively developed project. Some features, integrations, and
dashboard workflows may change between commits. Check the latest repository
documentation and test results before relying on a particular capability.

For issues, bug reports, or suggestions, use the repository's GitHub Issues
section: <https://github.com/masum-sekh/FirewaML/issues>.

Repository: <https://github.com/masum-sekh/FirewaML>

Thank you for testing FirewaML!