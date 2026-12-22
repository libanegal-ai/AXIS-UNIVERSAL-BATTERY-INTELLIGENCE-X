# AXIS Telemetry Pilot API

**Status:** Engineering pilot endpoint; not a general production service.

## Available endpoint

`POST /api/v1/telemetry/analyse`

- Authentication: server-configured API key in `API_KEY`, sent as `X-AXIS-API-Key`.
- Input: one CSV file with the required columns:
  - `timestamp_s`
  - `pack_voltage_v`
  - `pack_current_a`
  - `pack_temperature_c`
- Optional form field: `rated_capacity_ah` (positive nominal/reference capacity supplied by the caller).
- Maximum upload: 10 MiB.
- Maximum samples: 100,000.
- Uploaded file is processed in a temporary file and is not intentionally retained by this endpoint.
- Output: structured telemetry report, warnings, assumptions and an explicit non-certification notice.

## Local setup

Set a long, random API key in the deployment environment or a protected local `.env` file. Do not commit secrets.

```bash
export API_KEY='replace-with-a-long-random-secret'
python -m pip install -e .
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Example request:

```bash
curl --fail-with-body \
  -H 'X-AXIS-API-Key: replace-with-a-long-random-secret' \
  -F 'file=@telemetry.csv;type=text/csv' \
  -F 'rated_capacity_ah=60' \
  http://127.0.0.1:8000/api/v1/telemetry/analyse
```

Do not use the example secret. Production deployments must use a secret manager and HTTPS termination, and must add per-customer identities, scoped credentials, rate limiting, quotas, request logging without sensitive payloads, key rotation and revocation.

## Data and safety boundaries

- The API analyses only the data in the uploaded export. It does not connect to a vehicle or decode proprietary OEM signals.
- The caller must verify units, current polarity, pack temperature semantics and source provenance.
- The optional capacity ratio is an estimate from the supplied export and rated capacity, not a laboratory SOH test.
- Results are informational and must not control a vehicle, charger, BMS or protection circuit.
- This pilot endpoint does not provide user accounts, tenant isolation, persistence, billing, customer dashboards, service-level commitments or regulatory certification.
