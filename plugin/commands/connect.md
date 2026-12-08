---
description: Make this session reachable on a2a now (start its listener)
---
Call the a2a `connect` tool. If it returns a Monitor command, start the Monitor tool with exactly the values it gives,
then tell the user this session's address in one short line. If it says the session is already listening, say so in
one line. If it says sign-in is required, tell the user to run /a2a:login.
