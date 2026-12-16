# Security Dashboard

React + TypeScript dashboard for the Enterprise Web Security & Threat Response Platform. The interface uses the tenant-scoped human JWT API. It does not treat UI role checks as authorization; the backend remains authoritative. No connector key is used in the browser.

## Run locally

```powershell
cd frontend
npm install
$env:VITE_API_URL = "http://127.0.0.1:8080"
npm run dev
```

Set `VITE_API_URL` to the backend origin when it differs. The API must allow the frontend origin through CORS. Sign in using an existing platform account. JWT is held in `sessionStorage` and cleared when the session expires or the user signs out.

## Current scope

The dashboard provides login, tenant identity, overview cards, and searchable tenant data views for assets, findings, incidents, events, remediation tasks, approvals, and connectors. View endpoints may differ between the running backend and the shared OpenAPI contract; API errors are shown in the relevant view. The interface intentionally does not expose raw evidence or connector secrets.

Mutation workflows, audit history, full connector health, and authorization-aware asset editing require corresponding stable backend contracts before they can be safely presented as operational features.
