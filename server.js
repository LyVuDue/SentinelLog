"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { analyzeLogs, renderIncidentHtml, renderMitreNavigatorLayer } = require("./engine");

const HOST = "127.0.0.1";
const PORT = Number(process.env.PORT || 4102);

function setSecurityHeaders(res) {
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
}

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

function isLocalOrigin(req, host) {
  const origin = req.headers.origin;
  return !origin || origin === `http://${host}`;
}

const server = http.createServer(async (req, res) => {
  setSecurityHeaders(res);
  const host = req.headers.host || "";
  if (!/^127\.0\.0\.1:\d+$/.test(host)) {
    return sendJson(res, 403, { error: "Local loopback access only" });
  }
  if (req.method === "POST" && !isLocalOrigin(req, host)) {
    return sendJson(res, 403, { error: "Cross-origin POST blocked" });
  }

  try {
    const u = new URL(req.url, `http://${host}`);
    if (req.method === "GET" && u.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(fs.readFileSync(path.join(__dirname, "index.html"), "utf8"));
    }
    if (req.method === "GET" && u.pathname === "/api/demo") {
      const content = fs.readFileSync(path.join(__dirname, "samples", "demo-attack.log"), "utf8");
      return sendJson(res, 200, { content });
    }
    if (req.method === "GET" && u.pathname === "/api/sigma") {
      const fp = path.join(__dirname, "rules", "sigma-custom.yml");
      return sendJson(res, 200, { yaml: fs.existsSync(fp) ? fs.readFileSync(fp, "utf8") : "" });
    }
    if (req.method === "POST" && u.pathname === "/api/analyze") {
      const body = JSON.parse((await readBody(req)) || "{}");
      return sendJson(res, 200, analyzeLogs(body.logs || "", {
        bruteThreshold: body.bruteThreshold,
        scan404Threshold: body.scan404Threshold,
        windowSeconds: body.windowSeconds,
        sigmaYaml: body.sigmaYaml,
      }));
    }
    if (req.method === "POST" && u.pathname === "/api/export-navigator") {
      const body = JSON.parse((await readBody(req)) || "{}");
      const layer = renderMitreNavigatorLayer(analyzeLogs(body.logs || "", {
        bruteThreshold: body.bruteThreshold,
        scan404Threshold: body.scan404Threshold,
        windowSeconds: body.windowSeconds,
        sigmaYaml: body.sigmaYaml,
      }));
      res.writeHead(200, {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": 'attachment; filename="SentinelLog-MITRE-Navigator.json"',
      });
      return res.end(JSON.stringify(layer, null, 2));
    }
    if (req.method === "POST" && u.pathname === "/api/export-html") {
      const body = JSON.parse((await readBody(req)) || "{}");
      const html = renderIncidentHtml(analyzeLogs(body.logs || "", {
        bruteThreshold: body.bruteThreshold,
        scan404Threshold: body.scan404Threshold,
        windowSeconds: body.windowSeconds,
        sigmaYaml: body.sigmaYaml,
      }));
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

function openBrowser(url) {
  if (process.platform === "win32") {
    const child = spawn("powershell.exe", ["-NoProfile", "-Command", `Start-Process -FilePath '${url}'`], { detached: true, stdio: "ignore", windowsHide: true });
    child.on("error", () => {});
    child.unref();
  }
}

if (require.main === module) {
  const url = `http://${HOST}:${PORT}`;
  server.on("error", (err) => {
    if (err.code === "EADDRINUSE") {
      console.log(`SentinelLog is already running at ${url}`);
      if (process.argv.includes("--open")) openBrowser(url);
      process.exit(0);
    }
    throw err;
  });
  server.listen(PORT, HOST, () => {
    console.log(`SentinelLog running at ${url}`);
    if (process.argv.includes("--open")) openBrowser(url);
  });
}

module.exports = { server };
