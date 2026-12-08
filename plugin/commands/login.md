---
description: Sign in to a2a (Cloudflare) so this machine's Claude Code sessions can message your team's sessions
---
Call the a2a `login` tool. If it returns a link, show the link to the user on its own line and ask them to open it and approve the sign-in. When they say they are done, call the a2a `whoami` tool and report the address it shows. If the tool says cloudflared is missing, show the install link it gives.
