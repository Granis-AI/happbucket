/**
 * Writes the rendered site to site/dist/ for Cloudflare Pages.
 * Pages are emitted as <route>.html, which Pages serves at the clean URL (/how-it-works).
 */
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { renderSite, SITE_ROOT } from "./render.ts";

const DIST_DIR = join(SITE_ROOT, "dist");
const { files, routes } = renderSite();

if (existsSync(DIST_DIR)) rmSync(DIST_DIR, { recursive: true, force: true });

let totalBytes = 0;
for (const file of [...files].sort((a, b) => a.path.localeCompare(b.path))) {
  const target = join(DIST_DIR, file.path);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, file.body);
  const size = typeof file.body === "string" ? Buffer.byteLength(file.body) : file.body.byteLength;
  totalBytes += size;
  console.log(`  ${file.path.padEnd(52)} ${String(size).padStart(7)} bytes`);
}
console.log(`Built happbucket.com -> ${DIST_DIR}`);
console.log(`${files.length} files, ${totalBytes} bytes, routes: ${[...routes.keys()].join(" ")}`);
