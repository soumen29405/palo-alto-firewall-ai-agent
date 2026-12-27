"""Read-only PAN-OS firewall security analysis agent."""
import argparse, json, os, ssl, urllib.parse, urllib.request
from xml.etree import ElementTree as ET

MOCK = """<response status="success"><result><rules>
<entry name="demo-wide"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><application><member>any</member></application><service><member>application-default</member></service><action>allow</action></entry>
<entry name="demo-web"><source><member>trusted-zone</member></source><destination><member>web-servers</member></destination><application><member>web-browsing</member></application><action>allow</action></entry>
</rules></result></response>"""

def analyze(root):
    findings=[]
    for rule in root.findall(".//rules/entry"):
        def members(field):
            return {x.text for x in rule.findall(field+"/member") if x.text}
        broad=all("any" in members(f) for f in ("source","destination","application"))
        if rule.findtext("action")=="allow" and broad:
            findings.append({"rule":rule.get("name","unnamed"),"severity":"high","reason":"Broad allow across source, destination and application; review intended scope."})
    return findings

def fetch_rules():
    host=os.environ["PANOS_HOST"]
    if not host or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-" for c in host):
        raise ValueError("PANOS_HOST must be a hostname or IP address without scheme or port")
    query=urllib.parse.urlencode({"type":"config","action":"show","xpath":"/config/devices/entry/vsys/entry[@name='vsys1']/rulebase/security/rules"})
    req=urllib.request.Request("https://"+host+"/api/?"+query,headers={"X-PAN-KEY":os.environ["PANOS_API_KEY"]})
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs): return None
    opener=urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context()),NoRedirect())
    with opener.open(req,timeout=15) as response:
        data=response.read(5_000_001)
    if len(data)>5_000_000: raise ValueError("Response exceeds size limit")
    return data

def run(data):
    root=ET.fromstring(data)
    if root.get("status")!="success": raise ValueError("PAN-OS API returned an error")
    return analyze(root)

def summarize(findings):
    if not findings: return "No broad-allow pattern detected by this limited check."
    return "Review flagged rules and validate business need, source/destination scope and application restrictions."

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live",action="store_true",help="Read rules from PAN-OS vsys1; requires credentials")
    args=parser.parse_args()
    data=fetch_rules() if args.live else MOCK
    findings=run(data)
    print(json.dumps({"mode":"live" if args.live else "offline demo","findings":findings,"advisory":summarize(findings)},indent=2))
if __name__=="__main__": main()
