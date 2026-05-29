# Deployment

Infrastructure-as-code and container definitions for the pilot cloud stack.

## Included assets

- `render.yaml` — managed deployment for API + Streamlit.
- `Dockerfile.api` — FastAPI runtime image.
- `Dockerfile.streamlit` — Streamlit runtime image.
- `Dockerfile.collector` — on-prem collector image.

## Pilot setup (Render)

1. Create two Render web services from `render.yaml`.
2. Set secrets in Render dashboard:
   - `SUPABASE_URL`
   - `SUPABASE_ANON_KEY`
   - `SUPABASE_SERVICE_ROLE_KEY` (API service only)
3. Confirm API readiness probe: `/health/ready`.
4. Confirm Streamlit can reach API via `VISINET_API_BASE_URL`.

## Collector image build

```powershell
docker build -f deploy/Dockerfile.collector -t visinet/collector:pilot .
```

Run the collector with tenant-scoped API key and discovery credentials via
environment variables (see `collector/README.md`).
