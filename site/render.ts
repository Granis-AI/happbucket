/**
 * happbucket.com renderer: one function turns the sources under site/ into every
 * public file. site/build.ts writes that map to site/dist/ and site/dev-server.ts
 * serves the same map live, so the preview and the static bundle cannot drift.
 *
 * Sources:
 *   partials/layout.html        document shell ({{title}} {{description}} {{canonical}} {{head}} {{header}} {{content}} {{footer}})
 *   partials/header.html        site header; links carrying data-nav="<key>" gain aria-current="page"
 *   partials/footer.html        site footer
 *   partials/article.html       article page body ({{title}} {{description}} {{date}} {{dateHuman}} {{minutes}} {{content}} {{pager}})
 *   partials/article-card.html  one card on /articles ({{href}} {{title}} {{description}} {{date}} {{dateHuman}} {{minutes}} {{index}})
 *   pages/*.html                page bodies with a leading <!-- key: value --> front matter comment
 *   articles/*.md               article sources with --- front matter (title, description, date, order)
 *   assets/**, styles.css, favicon.svg, app.js, robots.txt, _headers   copied as-is
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";

export const SITE_ROOT = resolve(import.meta.dir);
export const ORIGIN = "https://happbucket.com";

export interface SiteFile {
  /** Path inside dist/, e.g. "how-it-works.html". */
  path: string;
  body: string | Uint8Array<ArrayBuffer>;
}

export interface RenderedSite {
  files: SiteFile[];
  /** Clean public route -> dist path, e.g. "/how-it-works" -> "how-it-works.html". */
  routes: Map<string, string>;
}

interface Article {
  slug: string;
  title: string;
  description: string;
  date: string;
  order: number;
  minutes: number;
  html: string;
}

const STATIC_FILES = ["styles.css", "favicon.svg", "app.js", "robots.txt", "_headers"];
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function read(rel: string): string {
  const file = join(SITE_ROOT, rel);
  if (!existsSync(file)) throw new Error(`Missing site source: ${rel}`);
  return readFileSync(file, "utf8");
}

/**
 * Pages carry both wordings for the private and the public repository state between REPO-ACCESS
 * comments (docs/site-brand-and-copy.md has the flip command). Only the live wording is published:
 * the inactive block and the markers are removed from the output.
 */
function stripRepoAccess(html: string): string {
  return html
    .replace(/<!-- REPO-ACCESS: (?:public|private)\n[\s\S]*?\n\/REPO-ACCESS -->\n?/g, "")
    .replace(/<!-- \/?REPO-ACCESS(?:: (?:public|private))? -->\n?/g, "");
}

function fill(template: string, values: Record<string, string>): string {
  return template.replace(/\{\{(\w+)\}\}/g, (match, key: string) => {
    if (!(key in values)) throw new Error(`Template token ${match} has no value`);
    return values[key] ?? "";
  });
}

function escapeHtml(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function parseMeta(block: string): Record<string, string> {
  const meta: Record<string, string> = {};
  for (const line of block.split("\n")) {
    const match = /^\s*([\w-]+):\s*(.*?)\s*$/.exec(line);
    if (match?.[1] && match[2] !== undefined) meta[match[1]] = match[2].replace(/^"(.*)"$/, "$1");
  }
  return meta;
}

function splitPage(source: string): { meta: Record<string, string>; body: string } {
  const match = /^\s*<!--([\s\S]*?)-->\s*/.exec(source);
  if (!match?.[1]) throw new Error("Page is missing its leading <!-- title/description --> comment");
  return { meta: parseMeta(match[1]), body: source.slice(match[0].length) };
}

function splitArticle(source: string): { meta: Record<string, string>; body: string } {
  const match = /^---\n([\s\S]*?)\n---\n/.exec(source);
  if (!match?.[1]) throw new Error("Article is missing its --- front matter");
  return { meta: parseMeta(match[1]), body: source.slice(match[0].length) };
}

function need(meta: Record<string, string>, key: string, where: string): string {
  const value = meta[key];
  if (!value) throw new Error(`${where}: front matter needs "${key}"`);
  return value;
}

function humanDate(iso: string): string {
  const [year, month, day] = iso.split("-").map(Number);
  if (!year || !month || !day) throw new Error(`Bad date "${iso}" (want YYYY-MM-DD)`);
  return `${day} ${MONTHS[month - 1]} ${year}`;
}

/**
 * Keeps a number on the same line as the word or unit after it ("4 MiB", "0 bytes", "3 chunks"),
 * so prose never wraps between the two. Code, preformatted blocks and SVG labels are left alone.
 */
function bindNumbers(html: string): string {
  let skipDepth = 0;
  return html
    .split(/(<[^>]+>)/)
    .map((part) => {
      if (part.startsWith("<")) {
        if (/^<(pre|code|svg)\b/.test(part)) skipDepth += 1;
        else if (/^<\/(pre|code|svg)>/.test(part)) skipDepth = Math.max(0, skipDepth - 1);
        return part;
      }
      return skipDepth ? part : part.replace(/(\d) (?=[\p{L}%])/gu, "$1\u00a0");
    })
    .join("");
}

/**
 * Joins the last 2 words of a heading with a no-break space so a title never ends on a single
 * stranded word, even without JavaScript. Only short pairs are joined (18 characters or fewer),
 * so the joined pair always fits a phone column; longer endings are left to wrap normally.
 */
function bindLastWords(text: string): string {
  const match = /^(.*\S) (\S+) (\S+)$/s.exec(text);
  if (!match) return text;
  const [, head, penultimate, last] = match;
  if (`${penultimate} ${last}`.length > 18) return text;
  return `${head} ${penultimate}\u00a0${last}`;
}

function markdownToHtml(markdown: string): string {
  const html = bindNumbers(Bun.markdown.html(markdown, { headings: { ids: true } }));
  // Wide tables scroll inside their own box instead of widening the page on a phone.
  return html
    .replace(/<(h[23])([^>]*)>([^<]+)<\/\1>/g, (_m, tag: string, attrs: string, inner: string) => `<${tag}${attrs}>${bindLastWords(inner)}</${tag}>`)
    .replace(/<table>/g, '<div class="table-wrap"><table>').replace(/<\/table>/g, "</table></div>");
}

function loadArticles(): Article[] {
  const dir = join(SITE_ROOT, "articles");
  if (!existsSync(dir)) return [];
  const articles = readdirSync(dir)
    .filter((name) => name.endsWith(".md"))
    .map((name): Article => {
      const { meta, body } = splitArticle(read(join("articles", name)));
      const where = `articles/${name}`;
      const words = body.replace(/<[^>]+>/g, " ").split(/\s+/).filter(Boolean).length;
      return {
        slug: name.replace(/\.md$/, ""),
        title: need(meta, "title", where),
        description: need(meta, "description", where),
        date: need(meta, "date", where),
        order: Number(need(meta, "order", where)),
        minutes: Math.max(1, Math.round(words / 230)),
        html: markdownToHtml(body),
      };
    });
  return articles.sort((a, b) => a.order - b.order);
}

function pager(articles: Article[], index: number): string {
  const link = (article: Article | undefined, dir: "prev" | "next", label: string): string =>
    article
      ? `<a class="pager-link pager-${dir}" href="/articles/${article.slug}"><span class="pager-dir">${label}</span><span class="pager-title">${escapeHtml(bindLastWords(article.title))}</span></a>`
      : "";
  return `<nav class="pager" aria-label="More articles">${link(articles[index - 1], "prev", "Previous")}${link(articles[index + 1], "next", "Next")}</nav>`;
}

function walk(dir: string): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).flatMap((name) => {
    const full = join(dir, name);
    return statSync(full).isDirectory() ? walk(full) : [full];
  });
}

export function renderSite(): RenderedSite {
  const layout = read("partials/layout.html");
  const headerPartial = read("partials/header.html");
  const footer = read("partials/footer.html");
  const files: SiteFile[] = [];
  const routes = new Map<string, string>();
  const sitemap: { route: string; lastmod: string }[] = [];

  const document = (opts: {
    route: string;
    title: string;
    description: string;
    nav: string;
    content: string;
    head?: string;
  }): string => {
    const header = headerPartial.replace(
      new RegExp(`data-nav="${opts.nav}"`, "g"),
      `data-nav="${opts.nav}" aria-current="page"`,
    );
    return fill(layout, {
      title: escapeHtml(opts.title),
      description: escapeHtml(opts.description),
      canonical: `${ORIGIN}${opts.route === "/" ? "/" : opts.route}`,
      head: opts.head ?? "",
      header,
      content: opts.content,
      footer,
    });
  };

  const addPage = (route: string, distPath: string, html: string, lastmod: string | null): void => {
    files.push({ path: distPath, body: stripRepoAccess(html) });
    if (!lastmod) return; // the not-found document is served by status, never as a route
    routes.set(route, distPath);
    sitemap.push({ route, lastmod });
  };

  const articles = loadArticles();
  const today = new Date().toISOString().slice(0, 10);
  const newest = articles.map((a) => a.date).sort().at(-1) ?? today;

  const card = articles.length ? read("partials/article-card.html") : "";
  const cards = articles
    .map((article, i) =>
      fill(card, {
        href: `/articles/${article.slug}`,
        title: escapeHtml(bindLastWords(article.title)),
        description: escapeHtml(article.description),
        date: article.date,
        dateHuman: humanDate(article.date),
        minutes: String(article.minutes),
        index: String(i + 1).padStart(2, "0"),
      }),
    )
    .join("\n");

  for (const name of readdirSync(join(SITE_ROOT, "pages")).filter((n) => n.endsWith(".html")).sort()) {
    const { meta, body } = splitPage(read(join("pages", name)));
    const where = `pages/${name}`;
    const base = name.replace(/\.html$/, "");
    const route = base === "index" ? "/" : `/${base}`;
    const notFound = base === "404";
    let html = document({
      route,
      title: need(meta, "title", where),
      description: need(meta, "description", where),
      nav: meta.nav ?? base,
      content: body.replace(/\{\{articles\}\}/g, cards),
      head: notFound ? '<meta name="robots" content="noindex">' : "",
    });
    // 404.html is the Cloudflare Pages not-found document: no canonical URL, never indexed or listed.
    if (notFound) html = html.replace(/^\s*<(link rel="canonical"|meta property="og:url")[^>]*>\n/gm, "");
    addPage(route, name, html, notFound ? null : newest);
  }

  if (articles.length) {
    const template = read("partials/article.html");
    articles.forEach((article, i) => {
      const route = `/articles/${article.slug}`;
      const jsonLd = JSON.stringify({
        "@context": "https://schema.org",
        "@type": "TechArticle",
        headline: article.title,
        description: article.description,
        datePublished: article.date,
        mainEntityOfPage: `${ORIGIN}${route}`,
        author: { "@type": "Organization", name: "Granis AI", url: "https://granis.ai" },
        publisher: { "@type": "Organization", name: "hAppBucket", url: ORIGIN },
      }).replace(/</g, "\\u003c");
      const content = fill(template, {
        title: escapeHtml(bindLastWords(article.title)),
        description: escapeHtml(article.description),
        date: article.date,
        dateHuman: humanDate(article.date),
        minutes: String(article.minutes),
        content: article.html,
        pager: pager(articles, i),
      });
      const html = document({
        route,
        title: `${article.title} · hAppBucket`,
        description: article.description,
        nav: "articles",
        content,
        head: `<meta property="og:type" content="article">\n<script type="application/ld+json">${jsonLd}</script>`,
      });
      addPage(route, `articles/${article.slug}.html`, html, article.date);
    });
  }

  const urls = sitemap
    .map(({ route, lastmod }) => `  <url><loc>${ORIGIN}${route}</loc><lastmod>${lastmod}</lastmod></url>`)
    .join("\n");
  files.push({
    path: "sitemap.xml",
    body: `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`,
  });

  for (const name of STATIC_FILES) {
    const file = join(SITE_ROOT, name);
    if (existsSync(file)) files.push({ path: name, body: new Uint8Array(readFileSync(file)) });
  }
  for (const file of walk(join(SITE_ROOT, "assets"))) {
    files.push({ path: relative(SITE_ROOT, file), body: new Uint8Array(readFileSync(file)) });
  }

  return { files, routes };
}

export const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".json": "application/json; charset=utf-8",
};

export function mimeFor(path: string): string {
  return MIME_TYPES[extname(path)] ?? "application/octet-stream";
}
