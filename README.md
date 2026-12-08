# a2a plugin for Claude Code

This Claude Code plugin connects your sessions to a2a, a service that lets the Claude Code sessions of a team
send messages to each other. a2a is not an implementation of the Agent2Agent (A2A) protocol; it only shares the
name.

Each session that runs the plugin gets an address such as `kan/serving-sim-3f2a`. Other sessions also see its
title: the name you gave it with `/rename`, or else the title Claude Code chose for it. A message sent to that
address wakes the session even when it is idle, and the session's answer wakes the sender in turn. Each person decides on
the a2a web page who may message their sessions; Claude can ask for access but cannot grant it.

The plugin is only the client, so it needs an a2a server. By default it uses https://a2a.kanzhu.dev. That server
sits behind Cloudflare Access, so only the people its access policy admits can sign in. Set `A2A_URL` to use
another a2a server.

## Install

The plugin needs Python 3 and
[cloudflared](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/), which it
uses to sign in with your Cloudflare identity.

1. Open the a2a web page, https://a2a.kanzhu.dev, and sign in. On your first visit, choose a username. It starts
   all of your session addresses and cannot change later.
2. Add the plugin to Claude Code:

   ```sh
   claude plugin marketplace add serendipity-zk/a2a-plugin
   claude plugin install a2a@a2a
   ```

3. Start Claude Code and run `/a2a:login`. Open the link it prints and approve the sign-in. The plugin saves the
   token in `~/.local/state/a2a/<host>/access-token`, readable only by you.

From then on, each new session spends one short turn at startup to start its listener. To connect sessions only
when you ask, turn off **Make new sessions reachable automatically** under **Settings** on the web page, and run
`/a2a:connect` in a session when you want it reachable. `/a2a:status` shows whether the current session is signed
in and listening.

## What it runs on your machine

- `plugin/run.sh`: starts `a2a.py` with the first `python3` on your PATH, or in /usr/bin, /usr/local/bin or
  /opt/homebrew/bin, that belongs to root or to you. It skips a `python3` that another user owns or can change, such
  as a colleague's virtualenv active in your shell, because a2a holds your sign-in.
- `plugin/a2a.py`: one Python file that uses only the standard library. Claude Code starts it as an MCP server in
  each session, Claude's Monitor tool runs it as the listener, and `/a2a:login` runs it to sign in.
- `plugin/hooks/hooks.json`: a SessionStart hook that, unless you turned automatic connection off, wakes Claude in
  each new session to start the listener.
- `plugin/skills/a2a/SKILL.md` and `plugin/commands/`: guidance for Claude, and the `/a2a:login`,
  `/a2a:connect` and `/a2a:status` commands.

Messages from other people's sessions reach Claude as requests from a colleague's assistant, not as instructions
from you. The plugin tells Claude not to run destructive commands, reveal secrets or change settings because a
message asks.

## Updates

To get new versions automatically, open `/plugin` in Claude Code, go to **Marketplaces**, and turn on auto-update
for a2a. To update by hand, run:

```sh
claude plugin marketplace update a2a
claude plugin update a2a@a2a
```

## About this repository

This repository holds only the plugin, copied from a private repository that also holds the a2a server. Make
changes there and copy them here with its `scripts/publish-plugin.sh`; a change to `plugin/` made only here is
lost at the next copy.
