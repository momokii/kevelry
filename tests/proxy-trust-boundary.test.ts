// The edge proxy is security configuration, not just deployment plumbing: the
// listener a request arrives on decides whether a client-supplied header may
// name the rate-limit identity. A regression here is silent — the app still
// answers, but the limit becomes bypassable — so these assertions pin the trust
// boundary itself: one listener per entry path, the tunnel listener alone reads
// Cloudflare's header, and every forwarding header is overwritten with one
// resolved value.
//
// The test parses the real files (no Caddy binary, no Docker), strips comment
// lines so prose cannot satisfy an assertion, and fails on a missing block
// rather than silently skipping. It complements the live checks recorded in
// `docs/deployment/cloudflare-tunnel.md`; it does not replace them.

import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const ROOT = process.cwd();
const CADDYFILE = readFileSync(path.join(ROOT, "docker", "Caddyfile"), "utf8");
const COMPOSE = readFileSync(path.join(ROOT, "compose.yaml"), "utf8");

/** Comment-free lines only: a directive named in a comment is not a directive. */
function codeLines(text: string): string[] {
  return text
    .split("\n")
    .map((line) => line.replace(/\s+$/, ""))
    .filter((line) => line.trim() !== "" && !line.trim().startsWith("#"));
}

/**
 * Top-level `name { … }` blocks, with nested braces tracked so a snippet's
 * inner `header {` does not end the outer block. A bare global `{` (the Caddy
 * options block) is intentionally not a named block and is skipped.
 */
function blocks(text: string): Map<string, string> {
  const lines = codeLines(text);
  const found = new Map<string, string>();
  let index = 0;
  while (index < lines.length) {
    const match = /^(\S.*?)\s*\{\s*$/.exec(lines[index] ?? "");
    if (match === null) {
      index += 1;
      continue;
    }
    const header = (match[1] ?? "").trim();
    const body: string[] = [];
    let depth = 1;
    index += 1;
    while (index < lines.length) {
      const line = lines[index] ?? "";
      const opens = /\{\s*$/.test(line);
      const closes = /^\s*\}/.test(line);
      if (opens) depth += 1;
      if (closes) depth -= 1;
      if (depth === 0) {
        index += 1;
        break;
      }
      body.push(line);
      index += 1;
    }
    found.set(header, body.join("\n"));
  }
  return found;
}

const CADDY_BLOCKS = blocks(CADDYFILE);
const COMPOSE_CODE = codeLines(COMPOSE).join("\n");

function block(name: string): string {
  const body = CADDY_BLOCKS.get(name);
  if (body === undefined) throw new Error(`Caddyfile is missing the "${name}" block`);
  return body;
}

describe("edge proxy trust boundary", () => {
  it("publishes exactly two entry paths, each on its own Caddy listener", () => {
    // A single listener cannot tell the Cloudflare tunnel from a tailnet caller:
    // Docker's NAT presents both as the bridge gateway, so the proxy would have
    // to believe a header to learn the real client IP.
    expect(CADDY_BLOCKS.has(":8080")).toBe(true);
    expect(CADDY_BLOCKS.has(":8081")).toBe(true);
    expect(block(":8080")).toContain("import tunnel_identity");
    expect(block(":8081")).toContain("import peer_identity");
  });

  it("lets only the tunnel listener read Cloudflare's client header", () => {
    const tunnel = block("(tunnel_identity)");
    const peer = block("(peer_identity)");
    expect(tunnel).toContain("http.request.header.Cf-Connecting-Ip");
    expect(tunnel).toContain("vars client_ip");
    // The tailnet listener must not consult any client header at all.
    expect(peer).not.toContain("Cf-Connecting-Ip");
    expect(peer).not.toContain("X-Forwarded-For");
    expect(peer).not.toContain("X-Real-IP");
    expect(peer).toContain("{http.request.remote.host}");
  });

  it("overwrites every forwarding header with the one resolved identity", () => {
    // Overwrite, never append: an appending proxy would leave a client-supplied
    // leftmost value in place, which is exactly what the limiter must not read.
    const edge = block("(edge)");
    expect(edge).toContain("header_up X-Forwarded-For {vars.client_ip}");
    expect(edge).toContain("header_up X-Real-IP {vars.client_ip}");
    expect(edge).toContain("header_up Cf-Connecting-Ip {vars.client_ip}");
    expect(edge).toContain("flush_interval -1");
  });

  it("keeps the tailnet binding off the tunnel port and never binds 0.0.0.0", () => {
    expect(COMPOSE_CODE).toMatch(
      /PROXY_BIND_ADDR:-127\.0\.0\.1\}:\$\{PROXY_PORT:-18080\}:8080/,
    );
    expect(COMPOSE_CODE).toMatch(
      /PROXY_TAILSCALE_ADDR:-127\.0\.0\.1\}:\$\{PROXY_TAILSCALE_PORT:-3100\}:8081/,
    );
    // The old single-listener mapping is the regression this test exists for.
    expect(COMPOSE_CODE).not.toMatch(/PROXY_TAILSCALE_PORT[^}]*\}:8080/);
    expect(COMPOSE_CODE).not.toContain("0.0.0.0:");
  });
});
