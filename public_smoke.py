"""Anonymous public storefront smoke audit. Never reads or uses authentication secrets."""
import json
from collections import Counter
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
from live_audit import SHOP, inspect_route

def main():
    report={"scope":"anonymous_storefront","authentication":"NOT_RUN","admin":"NOT_RUN","pages":[]}
    with sync_playwright() as pw:
        browser=pw.chromium.launch()
        try:
            for w,h in [(390,844),(1366,768)]:
                ctx=browser.new_context(viewport={"width":w,"height":h},has_touch=w<=430,service_workers="block",accept_downloads=False)
                counts=Counter()
                def guard(route):
                    req=route.request
                    u=urlsplit(req.url)
                    if u.scheme!="https" or not (u.hostname=="staging.raayti.com" or (u.hostname or "").endswith(".staging.raayti.com")) or req.method not in ("GET","HEAD","OPTIONS"):
                        counts["request_blocked"]+=1
                        route.abort()
                    else:route.continue_()
                ctx.route("**/*",guard)
                try:
                    for path in ["/","/product/پالت-سایه-چشم-شیگلم-مدل-berry","/cart"]:
                        result=inspect_route(ctx,SHOP+path,path,(w,h),"store",counts)
                        report["pages"].append({k:v for k,v in result.items() if k!="candidates"})
                finally:ctx.close()
        finally:browser.close()
    report["counts"]=dict(Counter(p["status"] for p in report["pages"]))
    print("PUBLIC_AUDIT_RESULT",json.dumps(report,ensure_ascii=False),flush=True)
    return 0 if len(report["pages"])==6 and report["counts"].get("MEASURED")==6 else 2
if __name__=="__main__":raise SystemExit(main())
