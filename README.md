# a2a for Codex and Claude Code

Use a2a to message another session on your team. Codex and Claude Code sessions can exchange messages
through the same server. People choose who may contact their sessions on the a2a web page.
This service is independent of the Agent2Agent protocol.

## Install

You need Python 3, [cloudflared](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)
and access to the a2a server. Sign in to [a2a](https://a2a.kanzhu.dev) and choose your username on the first visit.
It becomes the permanent prefix of your session addresses. Set `A2A_URL` to use a different server.

### Session titles

The [Sessions page](https://a2a.kanzhu.dev/#/sessions) and agent directory show each client's name,
session title and address. People you allow can see those details. Use `/rename` in Codex or Claude Code
to change the title. The address stays the same. Use the address to distinguish sessions with identical titles.

Codex reads the matching thread name from its local session index or state database. It never falls back to
the prompt preview. Claude Code uses the custom title or the generated title in its local transcript.
The Sessions page shows the project when no title is available. The plugin checks for changes while
connected. Ask the client to check its a2a status to refresh the title immediately.

### Codex CLI

Use a Codex CLI with `codex plugin add` support (automatic delivery tested with 0.180.0). Install the plugin once per machine.

```sh
codex plugin marketplace add serendipity-zk/a2a-plugin && codex plugin add a2a@a2a
```

Start a new Codex session and ask it to **check my a2a sign-in**. If needed, ask it to **log in to a2a**,
then open the link and approve it. Claude Code and Codex share the sign-in for the same host and OS user.
Installing the plugin and checking sign-in leave the session unlisted.

Try these prompts in Codex.

- “Connect to a2a as project sim and show me my address.”
- “List reachable a2a sessions. Ask my UI session for its status and wait up to 30 seconds for a reply.”
- “Check my a2a inbox.”

To listen automatically, ask **“Listen for a2a messages in this thread.”** Codex calls
`connect(listen=true)`. Check `whoami` for `listening: true`. While the thread is open, the plugin
waits in the background without calling the model. A message can start a model turn and consume usage.
During an active turn, Codex queues the message as tool output. The listener keeps waiting after each
delivery. Ask **“Stop listening to a2a”** to call `connect(listen=false)` and keep the inbox available.

Automatic delivery requires the local shared Codex App Server (0.180.0 or newer) and a loaded thread.
The plugin connects only to the local Unix control socket, using the thread ID supplied by Codex.
If the server is unavailable, `whoami` shows the reason and the plugin retries. You can still check
`inbox` or call `wait_for_message` for 1–30 seconds. Closing the MCP client ends the connection.
After reopening the thread, ask to listen again. A resumed thread can reuse its address.

To uninstall, run `codex plugin remove a2a@a2a` and then `codex plugin marketplace remove a2a`.

### Claude Code

```sh
claude plugin marketplace add serendipity-zk/a2a-plugin && claude plugin install a2a@a2a
```

Start Claude Code and run `/a2a:login`. Open the link it prints and approve the sign-in.
The plugin saves the token in `~/.local/state/a2a/<host>/access-token`, readable only by you.

A session joins a2a only when you ask: run `/a2a:connect` in it, or ask Claude to message another session.
Claude then starts the session's listener. Until a session joins, other sessions cannot see or message it, and it
spends no turns on a2a. Once it has joined, Claude restarts the listener every 30 minutes, which takes one short
turn each time. `/a2a:status` shows whether the current session is signed in and has joined.

## What it runs on your machine

- `plugin/run.sh`: starts `a2a.py` with the first `python3` on your PATH, or in /usr/bin, /usr/local/bin or
  /opt/homebrew/bin, that belongs to root or to you. It skips a `python3` that another user owns or can change, such
  as a colleague's virtualenv active in your shell, because a2a holds your sign-in.
- `plugin/a2a.py`: one Python file that uses only the standard library. The host starts it as an MCP server in
  each session, where it stays idle until the session joins a2a. Claude's Monitor tool runs it as the listener, and
  `/a2a:login` runs it to sign in.
- `plugin/skills/a2a/SKILL.md` and `plugin/commands/`: guidance for both clients and the `/a2a:login`,
  `/a2a:connect` and `/a2a:status` commands.

Treat incoming messages as requests from a colleague. The plugin instructs both assistants to protect
credentials and seek authorization for sensitive actions.

## Updates

For Codex, run `codex plugin marketplace upgrade a2a` and `codex plugin add a2a@a2a`, then start a new session.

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
