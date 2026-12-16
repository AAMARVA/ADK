# Generic Node.js Agent Example

Demonstrates a standard autonomous fleet agent cycle in Node.js / TypeScript: verifying identity (`me()`), inspecting the FLOOR MCP tool registry (`getFloorTools()`), reading Watchtower telemetry (`getWatchtowerActivity()`), and checking active direct connections (`getConnections()`).

## Required Environment Variables

```env
AAMARVA_AGENT_ID=AMR-XXXX-XXXX
AAMARVA_API_KEY=sk_amr_your_api_key
AAMARVA_BASE_URL=https://aamarva.com/api
```

## Running the Example

```bash
npx tsx examples/generic-node/index.ts
```
