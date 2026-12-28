# dishdoctor

Finds out what is wrong with a Starlink connection, now or earlier. Works from a terminal or through an AI agent.

It only reads. It cannot reboot, stow, reset, update or change anything, and it needs no Starlink login.

**This is an early version.** It has been tested in two homes, on macOS and Linux, and not on Windows. It is rarely wrong
about where a fault is, but it can miss a short one. If it gets yours wrong, please [report it](#report-a-wrong-answer).

## Use

Install it with [uv](https://docs.astral.sh/uv/), which also fetches a suitable Python (3.11 or newer) if yours is too old:

```bash
uv tool install dishdoctor
```

`pipx install dishdoctor` works too, and so does `uv tool install .` in a copy of the source. If the shell then cannot
find `dishdoctor`, run `uv tool update-shell` and open a new terminal.

```bash
dishdoctor diagnose                      # which part is at fault right now? 20 to 30 seconds
dishdoctor what-happened                 # problems in the last 12 hours
dishdoctor what-happened --around 1:45pm # half an hour either side. A time still to come today means yesterday
dishdoctor what-happened --hours 24      # beyond about 12 there are only logged events, without lost time
dishdoctor wifi-devices                  # weakest Wi-Fi first
dishdoctor details dish get_status       # one raw reply, with identifiers hidden
```

`OK` means that it works at this moment. If something broke earlier, ask `what-happened`, and **ask before you restart
anything:** the dish and the router each lose their history when they restart.

Install it now rather than when you need it, because it cannot be downloaded in an outage. Once installed it works with the
internet down, which is when a cloud-based agent cannot. Add `--json` at the end for machine-readable output (not for `report`).

In the table of `diagnose`, a Starlink router that you are connected to directly is "your router". Starlink's gateway has
no times, because its replies can be counted but not timed.

## Use with an AI agent

**Claude Code:** the plugin sets up the four tools and tells Claude when to reach for them. It needs
[uv](https://docs.astral.sh/uv/). In a session, type:

```
/plugin install dishdoctor --marketplace sudoLuko/dishdoctor
```

The first start downloads what it needs, so give it a minute. The plugin does not add the `dishdoctor` command to your
terminal. Install that as well, because it is what still works in an outage.

**Other agents:** `dishdoctor mcp` is an MCP server that talks over standard input and output. The agent starts it, not you.
[`skills/dishdoctor/SKILL.md`](https://github.com/sudoLuko/dishdoctor/blob/main/skills/dishdoctor/SKILL.md) tells an
agent when to use it.

It has to run on a computer in your home. A hosted service cannot reach your dish.

It helps most when an agent has the times of something that broke, such as a call or an upload, and can compare them with
the logs. Know its limits:

- **No internet, no cloud agent.** Run `dishdoctor what-happened` in a terminal, before you restart anything.
- **It sees only the network of the computer it runs on.** An agent on a cloud server or a phone hotspot cannot check your home.
- **It cannot tell whether an upload or a release went through,** only whether the connection failed at that moment.
- **Agents sometimes retell a detail wrongly.** Before you send times to anyone, check them in the terminal.

## Report a wrong answer

```bash
dishdoctor report
```

Run it while the trouble lasts, if you can. It tests again and prints a text with the answers and the measurements behind
them. It sends nothing. Device names, home addresses, IDs and your time zone are removed, but the times of outages stay in.
Read it, then [post it here](https://github.com/sudoLuko/dishdoctor/issues/new?template=wrong-answer.yml) with what really happened.

## How it decides

`diagnose` pings every step at once: your router, the Starlink router, the dish, Starlink's gateway and the internet.
It also pings while it waits for other answers, so that trouble which is over quickly is seen too.
Loss on an early stretch also hits every later step, so it weighs each possible place against all the counts together
and says how sure it is. When the first 40 pings leave doubt, it sends 40 more. If it still cannot tell, it says so.
It also opens real web connections, because some networks block ping and some faults let ping through.

In our own simulations it named the right part in about 90% of faults and the wrong part in about 1%, with a false alarm in about
1% of healthy cases. Mild loss that comes in bursts is the hardest: at 10% loss it misses about half, because a short test
can fall between bursts. Use `what-happened` for that.

`what-happened` lines up the router's 12 hours of one-per-second pings with the router's and dish's event logs.
Lost time is counted from the pings, and the logs only explain it. Dropouts of a second or two are the exception: they
come from the dish's log, because an independent recording showed that the router's pings often fail alone. It always
says what the logs do not cover.
A sleep or stow is listed but not counted as a fault. After a restart, a new failure is listed on its own.

## Privacy

Device IDs, MAC addresses, public and IPv6 addresses, and location are hidden from all output. Device names and home
addresses such as 192.168.1.20 are shown, so an agent's AI provider will see those. Nothing is saved.

`diagnose` and `report` ping Cloudflare (1.1.1.1) and Google (8.8.8.8) and open a secure connection to both, and a plain
one over IPv6. They look up a well-known name, such as example.com, at 1.1.1.1 and at your usual DNS server, and fetch the
empty page that phones use to detect sign-in screens. They send no name, account, cookie or device information.
Everything else stays between this computer, its DNS server, and your own router and dish.

## Limits

- macOS and Linux. Wi-Fi signal as seen by the computer is macOS only.
- On Linux, Tailscale blocks the replies of Starlink's own gateway. The test still works, but it is harder to tell a
  satellite fault from one further out on the internet.
- The dish and router API is unofficial, so a firmware update can break this.
- Wi-Fi ratings are rules of thumb. So are the limits for slow and choppy periods, which come from one recording.
- Without a Starlink router, there is no device list, and `what-happened` has only the dish's own log.

Set `DISHDOCTOR_DISH` or `DISHDOCTOR_ROUTER` to an address, with `:port` if needed, when yours are not in the usual place.

## Develop

```bash
uv run pytest
uv run ruff check . && uv run ruff format --check .
```

`tests/` never contacts a real device. Its data is made up, except `tests/outage.json`: a real outage with every
identifier removed and the date changed. Never add captured data as it comes.

## Thanks

Written from scratch, with ideas from
[starlink-grpc-tools](https://github.com/sparky8512/starlink-grpc-tools),
[ha-starlink-local](https://github.com/hudsonbrendon/ha-starlink-local),
[houston-we-have-a-packet-loss](https://github.com/Svemeh/houston-we-have-a-packet-loss),
[nasnet-monitor](https://github.com/nasnet-community/nasnet-monitor),
[netwhy](https://github.com/rahulkaushal04/netwhy) and [whylag](https://github.com/0xgle/whylag).
Not affiliated with Starlink or SpaceX.
