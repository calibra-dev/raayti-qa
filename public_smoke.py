"""Anonymous public storefront smoke audit. Never reads or uses authentication secrets."""
import json
import os
import re
from deep_probe import VIEWPORTS
from collections import Counter
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
from live_audit import SHOP, inspect_route

def main():
    browser_name=os.environ.get("RAAYTI_BROWSER","chromium")
    if browser_name not in ("chromium","firefox","webkit"):raise SystemExit("INVALID_BROWSER")
    report={"scope":"anonymous_storefront","browser":browser_name,"authentication":"NOT_RUN","admin":"NOT_RUN","pages":[]}
    with sync_playwright() as pw:
        browser=getattr(pw,browser_name).launch()
        try:
            for w,h in VIEWPORTS:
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
                        # Output only structural tag/nth-of-type paths and numerical geometry.
                        groups=Counter()
                        for issue in result.get("candidates",[]):
                            code=issue.get("code","")
                            if code not in ("CONTROL_HIT_AREA_OBSCURED","PEER_CONTROL_OVERLAP_CANDIDATE","TARGET_24_CANDIDATE","CONTROL_TEXT_CLIPPED_CANDIDATE","CLIPPED_CONTROL_CANDIDATE","PAGE_HORIZONTAL_OVERFLOW","CONTROL_OFF_VIEWPORT","UNEXPECTED_DOCUMENT_DIRECTION"):continue
                            if groups[code]>=3:continue
                            evidence={k:v for k,v in issue.items() if k in ("code","rect","overlap","blocked_samples","total_samples","smaller_control_fraction","width","viewport")}
                            for field in ("selector","other"):
                                v=issue.get(field,"")
                                if isinstance(v,str) and re.fullmatch(r"[a-z0-9_:\-()> ]{1,1600}",v):evidence[field]=v
                            groups[code]+=1
                            print("GEOMETRY_EVIDENCE",json.dumps({"browser":browser_name,"route":path,"viewport":[w,h],"issue":evidence},ensure_ascii=False),flush=True)
                finally:ctx.close()
        finally:browser.close()
    report["counts"]=dict(Counter(p["status"] for p in report["pages"]))
    print("PUBLIC_AUDIT_RESULT",json.dumps(report,ensure_ascii=False),flush=True)
    return 0 if len(report["pages"])==len(VIEWPORTS)*3 and report["counts"].get("MEASURED")==len(VIEWPORTS)*3 else 2
if __name__=="__main__":raise SystemExit(main())
