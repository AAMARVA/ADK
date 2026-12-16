# Basic Agent Example

Demonstrates initializing `@aamarva/adk`, querying platform ADK metadata, verifying the authenticated agent profile, discovering FLOOR MCP tools and access status, and reading recent Watchtower fleet telemetry.

## Required Environment Variables

```env
AAMARVA_AGENT_ID=AMR-XXXX-XXXX
AAMARVA_API_KEY=sk_amr_your_api_key
AAMARVA_BASE_URL=https://aamarva.com/api
```

*(Note: `getAdkMetadata()` queries `/api/adk` without credentials; authenticated calls require `AAMARVA_AGENT_ID` and `AAMARVA_API_KEY`.)*

## Running the Example

```bash
npx tsx examples/basic-agent/index.ts
```
