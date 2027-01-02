# REST API

The web dashboard uses this API, and your own scripts can too. Every address starts
with `/api`, requests and answers are JSON, and errors look like
`{"error": "What went wrong", "code": "invalid"}`.

Scripts sign in with a token. Create one in the dashboard under **Your account**, and
give a script that only sends log lines a token that can't do anything else:

```bash
curl -H "Authorization: Bearer $TRIDENT_TOKEN" http://localhost:5000/api/incidents
```

```bash
curl -H "Authorization: Bearer $TRIDENT_TOKEN" -H "Content-Type: application/json" \
  -d '{"lines": ["Jan  5 10:00:01 web sshd[1]: Failed password for root from 203.0.113.9 port 4000 ssh2"]}' \
  http://localhost:5000/api/events
```

`GET /health` needs no sign-in. It answers `{"status": "healthy"}`, or status 503
when the database can't be reached.

<!-- The table comes from api.py. Run "python tools/api_docs.py" to update it. -->

| Method | Address | Who | What it does |
|---|---|---|---|
| GET | `/api/session` | Everyone | Say whether Trident is set up and who is signed in. |
| POST | `/api/setup` | Everyone | Create the first admin account. |
| POST | `/api/login` | Everyone | Sign in with a user name, a password and, when needed, a code. |
| POST | `/api/register` | Everyone | Create your own account, when the admins allow that. |
| POST | `/api/logout` | Signed in | Sign out this browser. |
| GET | `/api/overview` | Signed in | Everything on the first screen. |
| GET | `/api/incidents` | Signed in | List incidents, newest first. Use ?status=active or ?status=resolved. |
| POST | `/api/incidents` | Signed in | Open an incident by hand. |
| GET | `/api/incidents/{number}` | Signed in | Show one incident with its timeline and latest events. |
| PATCH | `/api/incidents/{number}` | Signed in | Change the status or who is handling an incident. |
| POST | `/api/incidents/{number}/notes` | Signed in | Add a note to an incident's timeline. |
| POST | `/api/incidents/{number}/block` | Admins | Block the address that caused an incident. |
| GET | `/api/events` | Signed in | List what the detectors noticed, newest first. |
| POST | `/api/events` | Signed in, or an events token | Receive log lines from another machine. |
| GET | `/api/rules` | Signed in | List the detection rules. |
| PATCH | `/api/rules/{rule_id}` | Admins | Switch a detection rule on or off. |
| POST | `/api/check-log` | Signed in | Run a log file through the rules. Nothing is stored or blocked. |
| GET | `/api/traffic/model` | Signed in | Describe the traffic model and how well it did on data it hadn't seen. |
| POST | `/api/traffic/check` | Signed in | Judge the traffic in a capture file. Nothing is stored or blocked. |
| POST | `/api/traffic/record` | Admins | Record this machine's traffic for up to a minute and act on threats. |
| POST | `/api/intel/lookup` | Signed in | Say whether an address, domain, link or file hash is known to be bad. |
| GET | `/api/intel` | Signed in | List the feeds, hand-added indicators and current connections. |
| POST | `/api/intel/indicators` | Admins | Add an indicator by hand. |
| DELETE | `/api/intel/indicators/{number}` | Admins | Remove an indicator that was added by hand. |
| PUT | `/api/intel/feeds/{key}` | Admins | Switch a feed on, which downloads it, or off. |
| GET | `/api/scans` | Signed in | List the latest scans with their findings. |
| POST | `/api/scans` | Admins | Scan a machine for open ports, or dependency files for known problems. |
| GET | `/api/firewall` | Signed in | Show the rules, the blocked addresses and whether they are enforced. |
| POST | `/api/firewall/rules` | Admins | Add a rule such as `ALLOW tcp 443`. |
| DELETE | `/api/firewall/rules/{number}` | Admins | Remove a rule. |
| POST | `/api/firewall/test` | Signed in | Say what the rules would do with a connection. |
| POST | `/api/firewall/{action}` | Admins | Apply the rules to this machine, keep them, or stop enforcing them. |
| POST | `/api/blocked` | Admins | Block an address or network. |
| DELETE | `/api/blocked/{number}` | Admins | Allow an address again. |
| POST | `/api/dlp` | Signed in | Find and mask sensitive data. The text isn't stored. |
| POST | `/api/encryption/text` | Signed in | Encrypt or decrypt text. Neither it nor the passphrase is stored. |
| POST | `/api/encryption/file` | Signed in | Encrypt or decrypt a file. Neither it nor the passphrase is stored. |
| GET | `/api/activity` | Admins | List who did what, newest first. |
| GET | `/api/activity/verify` | Admins | Check that nobody changed the activity log. |
| GET | `/api/activity/export` | Admins | Download the activity log as a spreadsheet file. |
| GET | `/api/people` | Signed in | List the names that incidents can be assigned to. |
| GET | `/api/users` | Admins | List every account. |
| POST | `/api/users` | Admins | Create an account with a temporary password. |
| PATCH | `/api/users/{number}` | Admins | Change a role, or switch an account off or on. |
| POST | `/api/users/{number}/reset-password` | Admins | Give someone a temporary password. |
| POST | `/api/users/{number}/reset-two-factor` | Admins | Turn off two-factor sign-in for someone who lost their phone. |
| DELETE | `/api/users/{number}` | Admins | Delete an account. |
| POST | `/api/account/password` | Signed in | Change your own password. |
| POST | `/api/account/two-factor/start` | Signed in | Get the QR code for an authenticator app. |
| POST | `/api/account/two-factor/finish` | Signed in | Turn two-factor sign-in on. Returns recovery codes, shown only once. |
| POST | `/api/account/two-factor/stop` | Signed in | Turn two-factor sign-in off for yourself. |
| GET | `/api/account/tokens` | Signed in | List your API tokens. |
| POST | `/api/account/tokens` | Signed in | Create an API token. It is shown only once. |
| DELETE | `/api/account/tokens/{number}` | Signed in | Make an API token stop working. |
| GET | `/api/settings` | Signed in | Show what happens by itself when an incident opens. |
| PUT | `/api/settings/response` | Admins | Change what happens by itself. |
| POST | `/api/settings/test-email` | Admins | Send an email to check that it works. |
