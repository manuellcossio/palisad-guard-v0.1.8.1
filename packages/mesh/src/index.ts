import express from "express";
import cors from "cors";

interface MeshShard {
  id: string;
  version: number;
  type: string;
  signature: Record<string, unknown>;
  severity: string;
  confidence: number;
  metadata: Record<string, unknown>;
}

interface GossipMessage {
  type: "shard_publish" | "shard_request" | "peer_announce";
  shard?: MeshShard;
  peer_id?: string;
  timestamp: string;
}

const PORT = parseInt(process.env.GUARD_MESH_PORT ?? "8081", 10);
const PEER_URLS = (process.env.GUARD_MESH_PEERS ?? "").split(",").filter(Boolean);
const NODE_ID = process.env.GUARD_MESH_NODE_ID ?? `mesh_${Date.now()}`;
const API_URL = process.env.GUARD_API_URL ?? "http://localhost:8080";

const app = express();
app.use(cors());
app.use(express.json({ limit: "1mb" }));

const shardStore: Map<string, MeshShard> = new Map();
const gossipLog: GossipMessage[] = [];
const peers: Set<string> = new Set(PEER_URLS);

async function gossipToPeers(shard: MeshShard): Promise<number> {
  const message: GossipMessage = {
    type: "shard_publish",
    shard,
    peer_id: NODE_ID,
    timestamp: new Date().toISOString(),
  };

  let propagated = 0;
  for (const peerUrl of peers) {
    try {
      const res = await fetch(`${peerUrl}/mesh/v1/gossip`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(message),
        signal: AbortSignal.timeout(3000),
      });
      if (res.ok) propagated++;
    } catch {
      // peer unreachable, continue
    }
  }
  return propagated;
}

async function forwardToAPI(shard: MeshShard): Promise<void> {
  try {
    await fetch(`${API_URL}/api/v1/shards`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(shard),
      signal: AbortSignal.timeout(3000),
    });
  } catch {
    // API unreachable
  }
}

function validateShard(shard: MeshShard): boolean {
  if (!shard.id || !shard.signature) return false;
  if (shard.confidence < 0.5) return false;
  if (!shard.metadata?.created_at) return false;

  const created = new Date(shard.metadata.created_at as string).getTime();
  const ttl = (shard.metadata.ttl_seconds as number) ?? 86400;
  if (Date.now() > created + ttl * 1000) return false;

  return true;
}

app.get("/health", (_req, res) => {
  res.json({
    status: "ok",
    service: "palisad-guardmesh",
    node_id: NODE_ID,
    shards: shardStore.size,
    peers: peers.size,
  });
});

app.get("/mesh/v1/shards", (_req, res) => {
  res.json(Array.from(shardStore.values()));
});

app.get("/mesh/v1/shards/:id", (req, res) => {
  const shard = shardStore.get(req.params.id);
  if (!shard) {
    res.status(404).json({ error: "Shard not found" });
    return;
  }
  res.json(shard);
});

app.post("/mesh/v1/publish", async (req, res) => {
  const shard = req.body as MeshShard;
  if (!validateShard(shard)) {
    res.status(400).json({ error: "Invalid or low-confidence shard" });
    return;
  }

  const isNew = !shardStore.has(shard.id);
  shardStore.set(shard.id, shard);

  const message: GossipMessage = {
    type: "shard_publish",
    shard,
    peer_id: NODE_ID,
    timestamp: new Date().toISOString(),
  };
  gossipLog.push(message);
  if (gossipLog.length > 5000) gossipLog.shift();

  const propagated = await gossipToPeers(shard);
  if (isNew) await forwardToAPI(shard);

  res.status(201).json({
    id: shard.id,
    is_new: isNew,
    propagated_to: propagated,
    total_shards: shardStore.size,
  });
});

app.post("/mesh/v1/gossip", async (req, res) => {
  const message = req.body as GossipMessage;

  if (message.type === "shard_publish" && message.shard) {
    if (!validateShard(message.shard)) {
      res.status(400).json({ error: "Invalid shard in gossip" });
      return;
    }

    const isNew = !shardStore.has(message.shard.id);
    shardStore.set(message.shard.id, message.shard);

    gossipLog.push(message);
    if (isNew) await forwardToAPI(message.shard);

    res.json({ accepted: true, is_new: isNew });
    return;
  }

  if (message.type === "peer_announce" && message.peer_id) {
    res.json({ acknowledged: true });
    return;
  }

  res.status(400).json({ error: "Unknown gossip message type" });
});

app.post("/mesh/v1/peers", (req, res) => {
  const { peer_url } = req.body;
  if (!peer_url) {
    res.status(400).json({ error: "peer_url required" });
    return;
  }
  peers.add(peer_url);
  res.json({ peers: Array.from(peers) });
});

app.get("/mesh/v1/peers", (_req, res) => {
  res.json({ node_id: NODE_ID, peers: Array.from(peers) });
});

app.get("/mesh/v1/gossip/log", (req, res) => {
  const limit = parseInt(req.query.limit as string) ?? 50;
  res.json(gossipLog.slice(-limit));
});

app.listen(PORT, () => {
  console.log(`Palisad GuardMesh relay [${NODE_ID}] listening on :${PORT}`);
  console.log(`  Peers: ${peers.size > 0 ? Array.from(peers).join(", ") : "none"}`);
});
