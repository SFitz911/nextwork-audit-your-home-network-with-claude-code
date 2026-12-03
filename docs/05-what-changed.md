# What changed on the lab router, and what it did to the score

| Check | Before | After |
|---|---|---|
| Telnet (TCP 23) | open | closed |
| Wi-Fi security advertised | WPA1 + WPA2 (legacy) | WPA2 + WPA3 (modern) |
| Other APs on my channel | 3 (channel 6) | 1 (channel 11) |
| Plain-http admin (TCP 80) | open | open (left alone) |
| UPnP | on, 2 mappings | on, 2 mappings (left alone) |
| DNS encryption | unknown | unknown |

Score: **11 → 72 (+61)**, evidence coverage 89% both times. The checker counts unknown as "no penalty", so it reports coverage next to the score so that a blind spot can't pass as a clean result.

I made three changes at once. That shows the before/after comparison working, but it doesn't say which change helped most. The per-check rows above do: telnet was worth 30 points, the Wi-Fi mode 25, and the channel move 6.

Watch mode (`docs/04-watch-run.txt`) ran five passes 5 s apart instead of 30 minutes, to keep the demo short. I turned telnet back on during the run, and only that check was reported, as `CHANGED tcp_23: closed -> open`. Passes with no difference printed `no change`.
