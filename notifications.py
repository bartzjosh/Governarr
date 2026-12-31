"""Explicit test notifications only. No event contents or credentials returned."""
import urllib.parse
import urllib.request
import json
import operations

PROVIDERS={
 "discord":("Discord",[("DISCORD_WEBHOOK_URL","Webhook URL","secret-url")]),
 "slack":("Slack",[("SLACK_WEBHOOK_URL","Webhook URL","secret-url")]),
 "pushbullet":("Pushbullet",[("PUSHBULLET_TOKEN","Access token","secret")]),
 "pushover":("Pushover",[("PUSHOVER_TOKEN","Application token","secret"),("PUSHOVER_USER","User/group key","secret")]),
 "telegram":("Telegram",[("TELEGRAM_BOT_TOKEN","Bot token","secret"),("TELEGRAM_CHAT_ID","Chat ID","secret")]),
 "ntfy":("ntfy",[("NTFY_TOPIC_URL","Full topic URL","secret-url"),("NTFY_TOKEN","Optional bearer token","secret")]),
}
FIELDS={k for _,fs in PROVIDERS.values() for k,_,_ in fs}
def ready(values,name):
    fields=PROVIDERS[name][1]
    return all(values.get(k) for k,_,_ in fields if k!="NTFY_TOKEN")
def send(values,name,timeout,message=None):
    if name not in PROVIDERS or not ready(values,name):raise ValueError("Destination not configured")
    msg=message or "Governarr test notification. Your destination is connected."
    if name in ("discord","slack"):
        endpoint=values[name.upper()+"_WEBHOOK_URL"];u=urllib.parse.urlsplit(endpoint)
        hosts=("discord.com","discordapp.com") if name=="discord" else ("hooks.slack.com","hooks.slack-gov.com")
        prefix="/api/webhooks/" if name=="discord" else "/services/"
        if u.scheme!="https" or u.hostname not in hosts or not u.path.startswith(prefix):raise ValueError("Invalid provider webhook")
        return operations.request(endpoint,timeout=timeout,method="POST",body={"content":msg} if name=="discord" else {"text":msg},read_json=False)
    if name=="pushbullet":return operations.request("https://api.pushbullet.com","/v2/pushes",values["PUSHBULLET_TOKEN"],timeout,method="POST",auth_header="Access-Token",body={"type":"note","title":"Governarr","body":msg},read_json=False)
    if name=="pushover":
        data=urllib.parse.urlencode({"token":values["PUSHOVER_TOKEN"],"user":values["PUSHOVER_USER"],"message":msg,"title":"Governarr"}).encode()
        req=urllib.request.Request("https://api.pushover.net/1/messages.json",data=data,headers={"Content-Type":"application/x-www-form-urlencoded"},method="POST")
        with operations.HTTP.open(req,timeout=timeout) as r:
            response=json.loads(r.read(65536))
            if response.get("status")!=1:raise ValueError("Provider did not accept test")
            return {"http_status":r.status}
    if name=="telegram":
        token=values["TELEGRAM_BOT_TOKEN"]
        if not all(x.isalnum() or x in ":-_" for x in token):raise ValueError("Invalid bot token")
        return operations.request("https://api.telegram.org","/bot"+token+"/sendMessage",timeout=timeout,method="POST",body={"chat_id":values["TELEGRAM_CHAT_ID"],"text":msg},read_json=False)
    endpoint=values["NTFY_TOPIC_URL"];u=urllib.parse.urlsplit(endpoint)
    if u.scheme not in ("http","https") or not u.hostname or u.username or u.password or u.query or u.fragment:raise ValueError("Invalid ntfy URL")
    # ntfy accepts plaintext publishing; send only the fixed test text.
    headers={"Content-Type":"text/plain; charset=utf-8","Title":"Governarr"}
    if values.get("NTFY_TOKEN"):headers["Authorization"]="Bearer "+values["NTFY_TOKEN"]
    req=urllib.request.Request(endpoint,data=msg.encode(),method="POST",headers=headers)
    with operations.HTTP.open(req,timeout=timeout) as r:return {"http_status":r.status}
