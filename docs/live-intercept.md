# Live API interception (your own traffic only)

REA covers *recorded* captures (HAR/SAZ/pcap). It offers no live-intercept
setup. This workflow fills that gap — for traffic **you** generate, from
**your own** client, against **your own** backend or a service you are
authorized to test. Never intercept traffic you have no right to see, and
never use a capture to attack someone else's service.

## Setup (mitmproxy)

```bash
# install (pick one)
pip install mitmproxy        # or: sudo apt install mitmproxy

# 1. Run the proxy on your machine
mitmproxy --mode regular --listen-port 8080

# 2. Point YOUR test device/emulator at it (Wi-Fi proxy settings),
#    install mitmproxy's CA certificate on THAT device only.
#    The CA is yours; never install it on a device you don't own.

# 3. Use your own app. Every request it makes goes through the proxy.
#    Save what you need: in mitmproxy, press `E` to export a flow file,
#    or run headless:
mitmdump --mode regular --listen-port 8080 -w capture.mitm
```

## From capture to schema

1. **Inventory first.** Open the capture and list endpoints: method +
   path + status. That list is your `[ASSET]` evidence.
2. **Pick one endpoint.** Read one request/response pair end to end.
   Note headers, auth scheme (name only — never record tokens), and the
   JSON shape (field names + types, not values).
3. **Recover the schema by hand.** Write it as a table: field, type,
   required?, what it means. That table is your finding — paraphrased,
   never pasted payloads.
4. **Replay only against your own backend.** If you must replay a
   request, point it at a backend you control, with your own credentials.
   Never replay captured credentials or tokens against someone else's
   service.
5. **File it.** Endpoint inventory → `templates/re-report.md`;
   behaviour (what the API does for the user) → `templates/gap-map.md`
   with `[WEB]`-style tags; unknowns stay UNKNOWN.

## What stays out

- Intercepting another person's traffic, device, or account.
- Stripping TLS from a service you don't own to steal data or tokens.
- Replaying captured auth against someone else's backend.
- Publishing raw captures: they contain tokens and personal data. The
  report carries the schema, never the payload.

## Tools

- mitmproxy / mitmdump (free, open source) — live intercept + export.
- REA `inspect-web-network-capture` / `inspect-packet-capture` — analyse
  the exported HAR/pcap after the fact.
- `scripts/static-mine.py` — mine the client binary for the endpoint
  vocabulary first, so you know what to look for in the capture.
