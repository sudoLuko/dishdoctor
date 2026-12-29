<h1 align="center">dishdoctor</h1>

<p align="center">
  Finds out what's wrong with your Starlink connection, from the terminal or through Claude.
</p>

<p align="center">
  <a href="https://github.com/sudoLuko/dishdoctor/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/sudoLuko/dishdoctor?label=release&color=238636"></a>
  <a href="https://github.com/sudoLuko/dishdoctor/blob/main/LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-1f6feb"></a>
  <img alt="macOS and Linux" src="https://img.shields.io/badge/runs%20on-macOS%20%7C%20Linux-8250df">
</p>

## The problem

Your call freezes. Was it Starlink, your Wi-Fi, or the other person? The Starlink app won't always tell you, and by the
time you look, everything is working again.

The dish and the router keep their own logs, though. dishdoctor reads them and tells you what happened:

```
$ dishdoctor what-happened

2 problems from 06:00:00 to 18:00:00, 22 min without internet.

12:28:58 to 12:31:14: The dish restarted.
  Likely cause: the dish restarting (confidence: high). Without internet: 76 s.

12:54:50 to 13:21:38: The dish was running but could not hold its satellite link.
  Likely cause: satellite link (confidence: high). Without internet: 21 min.
  This began 25 min after the dish restarted.
  In between, the internet was back 9 times.
```

That's a real outage, shortened a little. For trouble that's happening right now, `dishdoctor diagnose` tests everything
between your computer and the internet and names the part that's failing.

It has no way to restart, stow or reconfigure your dish or router, and it doesn't need your Starlink login.

## Install

You need a Mac or a Linux computer, and [uv](https://docs.astral.sh/uv/).

```bash
uv tool install dishdoctor
```

`pipx install dishdoctor` works too, if you have Python 3.11 or newer. If your terminal can't find `dishdoctor`
afterwards, run `uv tool update-shell` and open a new window.

Do this while your internet works. You can't download it during an outage, but once it's installed it runs without
internet.

## Use

```bash
dishdoctor diagnose                       # what's wrong right now? takes 20 to 30 seconds
dishdoctor what-happened                  # the last 12 hours
dishdoctor what-happened --around 1:45pm  # half an hour before and after
dishdoctor what-happened --hours 168      # the last week, with a line for each day
dishdoctor wifi-devices                   # your devices, weakest Wi-Fi first
```

**Run `what-happened` before you restart anything.** The dish and the router both lose their logs when they restart.

There's also `dishdoctor details dish get_status` for the raw data, and `--json` if you want to use the output in a
script.

## Use it with Claude

In Claude Code, install the plugin. It needs uv, even if you installed the command with pipx.

```
/plugin install dishdoctor --marketplace sudoLuko/dishdoctor
```

Then ask "is my Starlink OK?" or "my call froze around 2, was that my internet?" The first start takes a little longer
because it downloads a few packages.

Install the terminal command as well. When your internet is completely down, Claude can't answer, and the command still
can.

For other agents, `dishdoctor mcp` starts a local MCP server, and
[SKILL.md](https://github.com/sudoLuko/dishdoctor/blob/main/skills/dishdoctor/SKILL.md) explains when to use it. It has to run
on a computer in your home, because a server somewhere else can't reach your dish.

## How far to trust it

This is an early version. When it names a cause, it's usually right. Its more common mistake is missing something short,
like a Wi-Fi hiccup of a few seconds. In my simulations it found the right part about 90% of the time and blamed the
wrong one about 1% of the time.

A few things it can't do:

- Measure your speed. It shows what's being used at the moment. The Starlink app has a speed test.
- See trouble between a device and your router after the fact. Bad Wi-Fi isn't in the logs, so `diagnose` has to catch it live.
- Check a network other than the one your computer is on.
- List your devices or read the router's log if you use your own router instead of Starlink's.
- Read your computer's own Wi-Fi signal on Linux. With a Starlink router, it uses the router's reading instead.

It hasn't been tested on Windows. It also relies on an interface that Starlink doesn't document, so an update to the
dish could break it.

## If it gets something wrong

```bash
dishdoctor report
```

This tests again and prints the answers along with the measurements behind them. Nothing gets sent. Device names, home addresses,
IDs and your time zone are taken out, but the times of your outages stay in, so read it before you share it. Then
[open an issue](https://github.com/sudoLuko/dishdoctor/issues/new?template=wrong-answer.yml), paste it in, and say what really
happened.

## Privacy

Nothing is saved, and there's no tracking. IDs, MAC addresses, public addresses and your location never show up in the
output. Device names and home addresses like 192.168.1.20 do, so if you use it through Claude, Anthropic sees those.

To test your connection, `diagnose` and `report` contact Cloudflare (1.1.1.1) and Google (8.8.8.8), look up an ordinary
name like example.com, and load the small page that phones use to detect Wi-Fi sign-in screens. Everything else stays
between your computer, your router and your dish.

## How it works

`diagnose` pings your router, the dish, Starlink's gateway and two sites on the internet, all at the same time. Data
that's lost at one step is also missing from every step after it, so dishdoctor compares them all to work out where the
trouble starts. If the first round isn't clear, it runs another. It also opens real connections, because ping alone can
be misleading. On a VPN, or on Linux with Tailscale, Starlink's gateway can't be tested, so it's harder to tell a
satellite problem from one further out.

`what-happened` combines the router's ping record, one per second, with the event logs of the dish and the router. The
pings show how long you were offline, and the logs explain why. Beyond 12 hours the pings are usually gone. The
event logs can go back a week, but they often say that something happened without saying how bad it was.

If your dish or router isn't at the usual address, set `DISHDOCTOR_DISH` or `DISHDOCTOR_ROUTER`.

## Contributing

```bash
uv run pytest
uv run ruff check .
```

The tests never contact a real dish. Please don't add recordings from your own network to an issue or a pull request,
because they're full of private data. `tests/outage.json` is a real outage with everything identifying removed.

## Thanks

These projects gave me ideas:
[starlink-grpc-tools](https://github.com/sparky8512/starlink-grpc-tools),
[ha-starlink-local](https://github.com/hudsonbrendon/ha-starlink-local),
[houston-we-have-a-packet-loss](https://github.com/Svemeh/houston-we-have-a-packet-loss),
[nasnet-monitor](https://github.com/nasnet-community/nasnet-monitor),
[netwhy](https://github.com/rahulkaushal04/netwhy) and [whylag](https://github.com/0xgle/whylag).

dishdoctor isn't affiliated with Starlink or SpaceX.
