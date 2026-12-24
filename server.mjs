// Bun-compatible HTTP entrypoint for Prisma Compute.
// Mirrors the FastAPI app in app/main.py (GET / and GET /health),
// which cannot run on Compute because Compute runs Bun, not Python.
import { createServer } from "node:http";

const PORT = Number(process.env.PORT) || 3000;
const HOST = "0.0.0.0";

const JSON_HEADERS = { "Content-Type": "application/json" };

const routes = new Map([
  [
    "/",
    () => ({
      project: "AXIS UNIVERSAL BATTERY INTELLIGENCE X",
      organisation: "Axis Ledger Lab Ltd",
      status: "development",
      message: "Welcome to AXIS Battery Intelligence Infrastructure",
    }),
  ],
  [
    "/health",
    () => ({
      status: "healthy",
      service: "AXIS API",
      version: "0.1.0",
    }),
  ],
]);

const server = createServer((req, res) => {
  const pathname = new URL(req.url, "http://localhost").pathname;
  const handler = req.method === "GET" || req.method === "HEAD" ? routes.get(pathname) : undefined;
  if (handler) {
    const body = JSON.stringify(handler());
    res.writeHead(200, JSON_HEADERS);
    res.end(req.method === "HEAD" ? undefined : body);
    return;
  }
  res.writeHead(404, JSON_HEADERS);
  res.end(JSON.stringify({ detail: "Not Found" }));
});

server.listen(PORT, HOST, () => {
  console.log(`AXIS API listening on http://${HOST}:${PORT}`);
});
