/**
 * Live preview server for the site (default http://127.0.0.1:43122).
 * Every request re-renders from the sources, so edits show on refresh with no restart,
 * and the routes are exactly the ones site/build.ts writes to site/dist/.
 */
import { mimeFor, renderSite } from "./render.ts";

const PORT = Number(process.env.PORT ?? "43122");
const HOST = process.env.HOST ?? "127.0.0.1";

function text(body: string, status: number): Response {
  return new Response(body, { status, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } });
}

Bun.serve({
  hostname: HOST,
  port: PORT,
  fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/health") {
      return Response.json({ ok: true, service: "happbucket-web" });
    }

    // Cloudflare Pages canonicalises to the clean URL; mirror that locally.
    const clean = url.pathname.replace(/\/index\.html$/, "/").replace(/\.html$/, "");
    const canonical = clean.length > 1 ? clean.replace(/\/+$/, "") : clean;
    if (canonical !== url.pathname) {
      return Response.redirect(`${canonical}${url.search}`, 308);
    }

    let site;
    try {
      site = renderSite();
    } catch (error) {
      return text(`Site render failed:\n${error instanceof Error ? error.message : String(error)}\n`, 500);
    }

    const byPath = new Map(site.files.map((file) => [file.path, file]));
    const distPath = site.routes.get(url.pathname) ?? url.pathname.replace(/^\/+/, "");
    const file = byPath.get(distPath);
    if (file && distPath !== "_headers") {
      return new Response(file.body, { headers: { "content-type": mimeFor(distPath), "cache-control": "no-store" } });
    }

    const notFound = byPath.get("404.html");
    if (notFound) {
      return new Response(notFound.body, { status: 404, headers: { "content-type": mimeFor("404.html"), "cache-control": "no-store" } });
    }
    return text("Not found\n", 404);
  },
});

console.log(`hAppBucket site dev server listening at http://${HOST}:${PORT}`);
