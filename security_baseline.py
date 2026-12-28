"""Read-only anonymous staging security baseline; no credentials, payloads or private response bodies."""
import json
import ssl
import http.client
from urllib.parse import urlsplit, urljoin
from collections import Counter

TARGETS=[
 ("entry","https://staging.raayti.com/"),
 ("dashboard_anonymous","https://dashboard.staging.raayti.com/decoral/dashboard"),
 ("store_home","https://decoral.staging.raayti.com/"),
 ("store_cart","https://decoral.staging.raayti.com/cart"),
]
HOSTS={urlsplit(url).hostname for _,url in TARGETS}
HEADER_NAMES=("strict-transport-security","content-security-policy","content-security-policy-report-only","x-content-type-options","x-frame-options","referrer-policy","permissions-policy","cache-control","access-control-allow-origin","access-control-allow-credentials")
def inspect(label,url):
    result={"target":label,"status":"NOT_RUN","redirects":[]}
    current=url
    try:
        for i in range(5):
            p=urlsplit(current)
            if p.scheme!="https" or p.hostname not in HOSTS or p.username or p.password or p.port not in (443,None):
                result["status"]="REDIRECT_OUTSIDE_SCOPE";return result
            conn=http.client.HTTPSConnection(p.hostname,443,timeout=15,context=ssl.create_default_context())
            try:
                conn.connect()
                result["tls_verified"]=True
                result["tls_version"]=conn.sock.version()
                conn.request("GET",(p.path or "/")+("?" + p.query if p.query else ""),headers={"User-Agent":"Raayti-QA-SecurityBaseline/1.0","Accept":"text/html","Connection":"close"})
                r=conn.getresponse()
                headers={k.lower():v for k,v in r.getheaders()}
                result["http_status"]=r.status
                if r.status in (301,302,303,307,308) and headers.get("location"):
                    next_url=urljoin(current,headers["location"])
                    result["redirects"].append({"status":r.status,"https":urlsplit(next_url).scheme=="https","approved_host":urlsplit(next_url).hostname in HOSTS})
                    current=next_url;continue
                result["status"]="OBSERVED"
                result["headers_present"]={k:k in headers for k in HEADER_NAMES}
                csp=headers.get("content-security-policy","").lower()
                directives={part.strip().split()[0]:part.strip().split()[1:] for part in csp.split(";") if part.strip()}
                result["csp"]={"enforced":bool(csp),"frame_ancestors_present":"frame-ancestors" in directives,"object_src_none":directives.get("object-src")==["'none'"],"base_uri_present":"base-uri" in directives,"script_unsafe_inline":"'unsafe-inline'" in directives.get("script-src",[]),"script_unsafe_eval":"'unsafe-eval'" in directives.get("script-src",[])}
                result["nosniff"]=headers.get("x-content-type-options","").strip().lower()=="nosniff"
                result["frame_policy_present"]=bool(headers.get("x-frame-options") or "frame-ancestors" in directives)
                result["cache_no_store"]="no-store" in headers.get("cache-control","").lower()
                result["cors_wildcard"]=headers.get("access-control-allow-origin","").strip()=="*"
                result["cors_credentials"]=headers.get("access-control-allow-credentials","").lower()=="true"
                result["cookies"]=[]
                for name,val in r.getheaders():
                    if name.lower()!="set-cookie":continue
                    attrs={x.strip().split("=",1)[0].lower():x.strip().split("=",1)[1].lower() if "=" in x else "" for x in val.split(";")[1:]}
                    ss=attrs.get("samesite","absent")
                    result["cookies"].append({"secure":"secure" in attrs,"http_only":"httponly" in attrs,"same_site":ss if ss in ("strict","lax","none","absent") else "other","domain_scope":"explicit" if "domain" in attrs else "host_only"})
                if label=="dashboard_anonymous":
                    result["access_control_observation"]="HTTP_DENIED" if r.status in (401,403) else "REDIRECTED" if result["redirects"] else "UI_AND_API_AUTHORIZATION_NOT_PROVEN"
                return result
            finally:conn.close()
        result["status"]="REDIRECT_LIMIT"
    except Exception as e:
        result["status"]="BLOCKED";result["reason"]=type(e).__name__
    return result
def main():
    records=[inspect(label,url) for label,url in TARGETS]
    for rec in records:print("SECURITY_OBSERVATION",json.dumps(rec),flush=True)
    print("SECURITY_SUMMARY",json.dumps({"targets":len(records),"counts":dict(Counter(r["status"] for r in records)),"auth_tests":"NOT_RUN","tenant_isolation":"NOT_RUN","application_source_review":"NOT_RUN"}),flush=True)
    return 0 if all(r["status"]=="OBSERVED" for r in records) else 2
if __name__=="__main__":raise SystemExit(main())
