"""RAAYTI private staging login and read-only geometry audit. No secrets in output."""
import argparse
import json
import os
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
from engine import scan
from deep_probe import VIEWPORTS, scroll_samples

BASE="https://staging.raayti.com"
ADMIN="https://dashboard.staging.raayti.com"
SHOP="https://decoral.staging.raayti.com"
TENANT="/decoral"
DASH=ADMIN+TENANT+"/dashboard"
ADMIN_ROUTES=[
"/dashboard","/analytics/map","/orders","/invoices","/returns","/customers",
"/products","/products/categories","/products/tags","/products/brands",
"/products/attributes","/products/reviews","/media","/coupons","/marketing/deals",
"/marketing/collections","/posts","/posts/categories","/posts/tags","/posts/comments",
"/design","/pages","/templates","/ai","/support","/settings/general",
"/settings/datetime","/settings/media","/settings/products","/tax/classes",
"/shipping/zones","/payments","/settings/checkout","/settings/invoices",
"/settings/recommendations","/settings/notifications","/messages",
"/settings/returns","/settings/team","/settings/domains","/settings/plan"]
SHOP_ROUTES=["/","/products","/category/مراقبت-پوست","/product/پالت-سایه-چشم-شیگلم-مدل-berry","/cart","/login"]
PHONE_SELECTOR='input[type=tel]:not([maxlength="1"]),input[autocomplete=tel],input[name=phone],input[name=mobile],input[placeholder*="موبایل"],input[placeholder*="همراه"]'
OTP_SELECTOR='input[autocomplete=one-time-code],input[name=otp],input[name=code],input[data-input-otp],input[placeholder*="کد تأیید"],input[placeholder*="کد تایید"]'
SEND_RE=re.compile(r"^(دریافت (?:کد|پیامک|کد تأیید|کد تایید|کد ورود)|ارسال (?:کد|پیامک|کد تأیید|کد تایید)|ادامه|ورود)$")
VERIFY_RE=re.compile(r"^(تأیید|تایید|تأیید کد|تایید کد|ورود|ورود به حساب|ادامه)$")
class Blocked(RuntimeError):pass

def permitted_host(url):
    try:
        p=urlsplit(url)
        return p.scheme=="https" and not p.username and not p.password and p.port in (None,443) and (p.hostname=="staging.raayti.com" or p.hostname.endswith(".staging.raayti.com"))
    except (ValueError,TypeError,AttributeError):return False

def same_route(actual,expected):
    from urllib.parse import unquote
    a,b=urlsplit(actual),urlsplit(expected)
    return a.scheme==b.scheme and a.netloc==b.netloc and unquote(a.path).rstrip("/")==unquote(b.path).rstrip("/")

def unique(locator,timeout=10000):
    loc=locator.filter(visible=True)
    loc.first.wait_for(state="visible",timeout=timeout)
    if loc.count()!=1:raise Blocked("AMBIGUOUS_AUTH_CONTROL")
    return loc.first

def guard(context,phase,counts):
    def intercept(route):
        req=route.request
        if not permitted_host(req.url):
            counts["external_request_blocked"]+=1
            route.abort();return
        if phase["read_only"] and req.method not in ("GET","HEAD","OPTIONS"):
            counts["non_read_request_blocked"]+=1
            route.abort();return
        route.continue_()
    context.route("**/*",intercept)

def admin_proof(page):
    if not same_route(page.url,DASH):raise Blocked("ADMIN_ROUTE_NOT_REACHED")
    page.get_by_text(re.compile(r"در انتظار ارسال")).first.wait_for(state="visible",timeout=15000)
    page.get_by_text(re.compile(r"سفارش.{0,4}های امروز")).first.wait_for(state="visible",timeout=15000)

def login(browser,phone,otp,report):
    if not re.fullmatch(r"09[0-9]{9}",phone) or not re.fullmatch(r"[0-9]{5}",otp):
        raise Blocked("INVALID_SECRET_FORMAT")
    ctx=browser.new_context(service_workers="block",accept_downloads=False,viewport={"width":1366,"height":768})
    phase={"read_only":False};counts=Counter()
    guard(ctx,phase,counts)
    page=ctx.new_page()
    stage="navigate_login"
    try:
        page.goto(DASH,wait_until="domcontentloaded",timeout=30000)
        if not permitted_host(page.url):raise Blocked("LOGIN_ORIGIN_UNAPPROVED")
        if same_route(page.url,DASH):
            try:
                admin_proof(page)
                report["auth"]={"status":"AUTHENTICATED","method":"existing_session"}
                return ctx.storage_state()
            except Exception:pass
        stage="locate_phone"
        phone_fields=page.locator(PHONE_SELECTOR).filter(visible=True)
        if not phone_fields.count():
            # Only follow the known entry origin; no arbitrary links or credentials.
            page.goto(BASE+"/",wait_until="domcontentloaded",timeout=30000)
            if not permitted_host(page.url):raise Blocked("LOGIN_ORIGIN_UNAPPROVED")
        field=unique(page.locator(PHONE_SELECTOR))
        stage="send_otp"
        field.fill(phone)
        unique(page.get_by_role("button",name=SEND_RE)).click(timeout=10000)
        stage="locate_otp"
        otp_fields=page.locator(OTP_SELECTOR).filter(visible=True)
        digits=page.locator('input[maxlength="1"]').filter(visible=True)
        otp_fields.or_(digits).first.wait_for(state="visible",timeout=15000)
        stage="submit_otp"
        if digits.count()==len(otp):
            for i,ch in enumerate(otp):digits.nth(i).fill(ch)
        else:
            unique(otp_fields).fill(otp)
        if not same_route(page.url,DASH):
            verify=page.get_by_role("button",name=VERIFY_RE).filter(visible=True)
            if verify.count()==1 and verify.first.is_enabled():
                verify.first.click(timeout=10000)
            elif verify.count()>1:
                raise Blocked("AMBIGUOUS_VERIFY_CONTROL")
        stage="verify_admin"
        # Allow form submission/navigation to settle before the direct tenant readback.
        try:
            page.wait_for_url(lambda u:same_route(u,DASH),timeout=12000)
        except Exception:
            pass
        if not permitted_host(page.url):raise Blocked("LOGIN_ORIGIN_UNAPPROVED")
        phase["read_only"]=True
        if not same_route(page.url,DASH):
            page.goto(DASH,wait_until="domcontentloaded",timeout=30000)
        admin_proof(page)
        report["auth"]={"status":"AUTHENTICATED","method":"test_otp","request_guard":dict(counts)}
        return ctx.storage_state()
    except Exception as exc:
        report["auth"]={"status":"BLOCKED","stage":stage,"reason":str(exc) if isinstance(exc,Blocked) else type(exc).__name__,"request_guard":dict(counts)}
        return None
    finally:
        ctx.close()

def inspect_route(context,url,route,viewport,kind,counts):
    page=context.new_page()
    errors=Counter();before=counts.copy()
    page.on("pageerror",lambda _:errors.update(["pageerror"]))
    page.on("console",lambda msg:errors.update(["console_error"]) if msg.type=="error" else None)
    page.on("response",lambda res:errors.update(["http_"+str(res.status)]) if res.status>=400 else None)
    result={"scope":kind,"route":route,"viewport":list(viewport),"status":"BLOCKED"}
    try:
        resp=page.goto(url,wait_until="domcontentloaded",timeout=25000)
        result["http_status"]=resp.status if resp else None
        if not same_route(page.url,url):raise Blocked("UNEXPECTED_REDIRECT")
        if resp is None or resp.status>=400:raise Blocked("HTTP_ERROR")
        page.locator("body").wait_for(state="visible",timeout=10000)
        if kind=="admin" and page.locator(PHONE_SELECTOR).filter(visible=True).count():raise Blocked("LOGIN_FORM_PRESENT")
        page.evaluate("() => Promise.race([document.fonts.ready,new Promise(r=>setTimeout(r,1500))])")
        options={"touch":viewport[0]<=430}
        data=scan(page,"rtl",options)
        scroll=scroll_samples(page,options,max_samples=8)
        # Keep structural selectors and geometry only; never output page text, URLs, credentials or form values.
        issues=data["issues"]+[i for sample in scroll["samples"] for i in sample["issues"]]
        unique_issues={}
        for i in issues:
            key=(i.get("code"),i.get("selector"),i.get("other"))
            if key not in unique_issues:
                unique_issues[key]={k:v for k,v in i.items() if k in ("code","selector","other","rect","overlap","blocked_samples","total_samples","smaller_control_fraction","visible_text_fraction","actual","baseline","width","viewport","offset_x","offset_y","rendered_height_css_px","covered_fraction")}
        result.update(status="MEASURED",controls=data["controls"],candidate_counts=dict(Counter(i.get("code") for i in unique_issues.values())),candidates=list(unique_issues.values())[:150],scroll_samples=scroll["sampled_positions"],scroll_limited=scroll["sample_limited"])
    except Exception as exc:
        result["reason"]=str(exc) if isinstance(exc,Blocked) else type(exc).__name__
    finally:
        result["runtime_counts"]=dict(errors)
        result["guard_counts"]=dict(counts-before)
        page.close()
    print(json.dumps({k:v for k,v in result.items() if k!="candidates"},ensure_ascii=False),flush=True)
    return result

def main():
    if os.environ.get("GITHUB_ACTIONS")=="true" and (os.environ.get("RAAYTI_REPOSITORY_PRIVATE")!="true" or os.environ.get("GITHUB_REPOSITORY")!="calibra-dev/raayti-qa"):
        raise SystemExit("PRIVATE_REPOSITORY_REQUIRED")
    parser=argparse.ArgumentParser()
    parser.add_argument("--coverage",choices=["smoke","full"],default="smoke")
    parser.add_argument("--out",required=True)
    args=parser.parse_args()
    phone=os.environ.pop("RAAYTI_TEST_PHONE","")
    otp=os.environ.pop("RAAYTI_TEST_OTP","")
    report={"scope":"staging_read_only","browser":"chromium","coverage":args.coverage,"auth":{"status":"BLOCKED","reason":"MISSING_SECRETS"},"pages":[],"functional_write_tests":"NOT_RUN","verdict":"INCOMPLETE_FUNCTIONAL_QA"}
    sizes=VIEWPORTS if args.coverage=="full" else [(390,844),(1366,768)]
    try:
        with sync_playwright() as pw:
            browser=pw.chromium.launch()
            try:
                state=login(browser,phone,otp,report) if phone and otp else None
                phone=otp=""
                print(json.dumps({"auth":report["auth"]}),flush=True)
                for w,h in sizes:
                    for kind,origin,routes in [("store",SHOP,SHOP_ROUTES),("admin",ADMIN+TENANT,ADMIN_ROUTES)]:
                        if kind=="admin" and state is None:continue
                        ctx=browser.new_context(storage_state=state if kind=="admin" else None,viewport={"width":w,"height":h},device_scale_factor=2 if w<=430 else 1,has_touch=w<=430,service_workers="block",accept_downloads=False)
                        counts=Counter()
                        guard(ctx,{"read_only":True},counts)
                        try:
                            if kind=="admin":
                                proof=ctx.new_page()
                                try:
                                    proof.goto(DASH,wait_until="domcontentloaded",timeout=30000)
                                    admin_proof(proof)
                                except Exception:
                                    report["pages"].append({"scope":"admin","viewport":[w,h],"status":"BLOCKED","reason":"SESSION_PROOF_FAILED"})
                                    continue
                                finally:proof.close()
                            for r in routes:
                                report["pages"].append(inspect_route(ctx,origin+r,r,(w,h),kind,counts))
                        finally:ctx.close()
            finally:browser.close()
    except Exception as exc:
        report["execution_error"]=type(exc).__name__
    finally:
        report["page_status_counts"]=dict(Counter(p["status"] for p in report["pages"]))
        report["admin_measurements"]=sum(p["scope"]=="admin" and p["status"]=="MEASURED" for p in report["pages"])
        report["store_measurements"]=sum(p["scope"]=="store" and p["status"]=="MEASURED" for p in report["pages"])
        out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True)
        out.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding="utf-8")
        print(json.dumps({k:v for k,v in report.items() if k!="pages"},ensure_ascii=False),flush=True)
    return 0 if report["admin_measurements"] and not report.get("execution_error") and not report["page_status_counts"].get("BLOCKED") else 2

if __name__=="__main__":raise SystemExit(main())
