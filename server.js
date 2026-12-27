"use strict";

const http = require("http");
const fs = require("fs");
const path = require("path");
const { analyzeLogs, renderIncidentHtml } = require("./engine");

const HOST = "127.0.0.1";
const PORT = Number(process.env.PORT || 4102);

function sendJson(res, status, data) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
}

function readBody(req, maxBytes = 5 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > maxBytes) { reject(new Error("Payload too large")); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, `http://${HOST}:${PORT}`);
    if (req.method === "GET" && u.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(fs.readFileSync(path.join(__dirname, "index.html"), "utf8"));
    }
    if (req.method === "GET" && u.pathname === "/api/demo") {
      const content = fs.readFileSync(path.join(__dirname, "samples", "demo-attack.log"), "utf8");
      return sendJson(res, 200, { content });
    }
    if (req.method === "POST" && u.pathname === "/api/analyze") {
      const body = JSON.parse(await readBody(req));
      return sendJson(res, 200, analyzeLogs(body.logs || ""));
    }
    if (req.method === "POST" && u.pathname === "/api/export-html") {
      const body = JSON.parse(await readBody(req));
      const html = renderIncidentHtml(analyzeLogs(body.logs || ""));
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Disposition": 'attachment; filename="SentinelLog-Incident-Report.html"',
      });
      return res.end(html);
    }
    sendJson(res, 404, { error: "Not found" });
  } catch (err) {
    sendJson(res, 400, { error: err.message });
  }
});

if (require.main === module) {
  server.listen(PORT, HOST, () => console.log(`SentinelLog Mini-SIEM running at http://${HOST}:${PORT}`));
}

module.exports = { server };
