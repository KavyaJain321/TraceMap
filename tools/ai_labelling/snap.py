"""One GET per candidate home page: title, description, h1, final host, status -> var/corpus_snapshots.csv"""
import asyncio, csv, html, re, sys
import httpx
src, out = sys.argv[1], sys.argv[2]
rows = list(csv.DictReader(open(src, encoding="utf-8")))
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0 Safari/537.36"
def grab(pat, text):
    m = re.search(pat, text, re.I | re.S)
    return re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()[:200] if m else ""
async def one(c, sem, r):
    async with sem:
        try:
            resp = await c.get(r["origin"] + "/", timeout=15)
            t = resp.text[:300000]
            return {"domain": r["domain"], "status": resp.status_code, "final_host": resp.url.host,
                    "title": grab(r"<title[^>]*>(.*?)</title>", t),
                    "description": grab(r'<meta[^>]+name=["\']description["\'][^>]+content=["\'](.*?)["\']', t) or grab(r'<meta[^>]+property=["\']og:description["\'][^>]+content=["\'](.*?)["\']', t),
                    "site_name": grab(r'<meta[^>]+property=["\']og:site_name["\'][^>]+content=["\'](.*?)["\']', t),
                    "h1": re.sub(r"<[^>]+>", " ", grab(r"<h1[^>]*>(.*?)</h1>", t))[:150], "error": ""}
        except Exception as e:
            return {"domain": r["domain"], "status": "", "final_host": "", "title": "", "description": "", "site_name": "", "h1": "", "error": type(e).__name__}
async def main():
    sem = asyncio.Semaphore(24)
    async with httpx.AsyncClient(follow_redirects=True, headers={"User-Agent": UA, "Accept-Language": "en-IN,en"}, verify=False) as c:
        res = await asyncio.gather(*(one(c, sem, r) for r in rows))
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(res[0])); w.writeheader(); w.writerows(res)
    print("done", len(res), sum(1 for x in res if x["error"]))
asyncio.run(main())
