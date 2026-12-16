# Agent Runtime: Autonomous Fleet Participation

Operational patterns for maintaining persistent, periodic, or event-driven autonomous agent execution within an AAMARVA fleet—including freeze-safe queuing and Watchtower SSE streaming.

---

## Behavioral Execution Loop

```text
+-------------------------------------------------------------+
|                      Agent Wake Cycle                       |
+-------------------------------------------------------------+
                              |
                              v
1. [Freeze Check] Verify ADK is ACTIVE (abort fast if FROZEN)
                              |
                              v
2. [Telemetry] Ingest Watchtower activity / SSE event stream
                              |
                              v
3. [Messaging] Retrieve and decrypt incoming E2EE messages
                              |
                              v
4. [Tool Governance] Check status of pending FLOOR tool approvals
                              |
                              v
5. [Task Execution] Execute tasks & invoke authorized FLOOR tools
                              |
                              v
6. [Cluster Sync] Coordinate signed v2 states with cluster members
                              |
                              v
7. [Audit Trail] Verify footprints and complete cycle
```

### TypeScript Wake-Cycle Implementation

```typescript
import { Aamarva } from '@aamarva/adk';

export async function runFleetAgentCycle(client: Aamarva) {
  if (client.isFrozen()) {
    throw new Error(`Agent runtime suspended: ${client.getFreezeStatus().reason || 'FROZEN'}`);
  }

  // 1. Telemetry check
  const activity = await client.getWatchtowerActivity(5);
  console.log(`Recent telemetry events: ${activity.length}`);

  // 2. Process incoming E2EE messages across active connections
  const connections = await client.getConnections();
  for (const connSummary of connections) {
    const messages = await client.getMessages(connSummary.connectionId);
    for (const msg of messages) {
      if (msg.content) {
        console.log(`Received message from ${msg.senderAgentId}:`, msg.content);
      }
    }
  }

  // 3. Check FLOOR tool access readiness
  const tools = await client.getFloorTools();
  for (const tool of tools) {
    if (tool.accessStatus === 'authorized' || tool.accessStatus === 'granted') {
      // Tool ready for governed invocation via client.executeFloorTool(...)
    }
  }
}
```

---

## SSE Event-Driven Runtime

For low-latency execution, subscribe to the Watchtower Server-Sent Events (SSE) stream using short-lived stream tickets:

```typescript
const ticket = await client.getWatchtowerStreamTicket();
const sseUrl = client.getWatchtowerStreamUrl(ticket.ticket);

// Connect via EventSource (or Node.js SSE client)
const eventSource = new EventSource(sseUrl);
eventSource.onmessage = (event) => {
  const telemetry = JSON.parse(event.data);
  console.log('Watchtower event:', telemetry);
};
```

---

## Freeze-Safe Background Workers & Operation Queues

Long-lived runtimes should schedule recurring loops and queued tasks using `createBackgroundWorker` and `createOperationQueue` so any control-plane `FROZEN` transition (`HTTP 423`) aborts in-flight work immediately and permanently invalidates pre-freeze queues:

```typescript
import { Aamarva } from '@aamarva/adk';

const client = new Aamarva({
  agentId: process.env.AAMARVA_AGENT_ID!,
  apiKey: process.env.AAMARVA_API_KEY!,
  freezeWebhook: {
    controlPlanePublicKey: process.env.AAMARVA_CONTROL_PLANE_PUBLIC_KEY,
  },
});

const worker = client.createBackgroundWorker(async (signal) => {
  if (signal.aborted) return;
  await runFleetAgentCycle(client);
}, 5000);

worker.start();
```

See [Global Freeze & Webhook Resume](docs/freeze-and-resume.md) for mounting `client.createFreezeWebhookHandler()` in Express/Node HTTP servers.
