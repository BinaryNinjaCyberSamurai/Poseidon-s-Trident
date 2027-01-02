# Security

As guardians of digital realms, we want to hear about every crack in the trident before anybody else does.

## Report a vulnerability

Please don't open a public issue. Use the **Security** tab of this repository and choose **Report a vulnerability**, which only the maintainers can read. If you don't see that button, open an issue that asks for a private way to reach us and leaves out the details.

Tell us what you found, how to repeat it and which version you used. The newest version on `main` is the one that gets fixes.

## How Trident protects itself

- **No default accounts.** A link that works once creates the first admin.
- **Passwords** are stored as Argon2id hashes. Guessing is slowed down and then blocked. The dashboard and the API both support two-factor sign-in with one-time codes, and each code works once.
- **Sessions** use cookies that scripts can't read and other sites can't send, plus a token against forged requests. They end after 15 minutes without activity. API tokens can be limited to sending events and stop working as soon as you delete them.
- **Pages** have a strict Content-Security-Policy and load nothing from other servers.
- **Stored secrets**, such as the keys for two-factor sign-in, are encrypted with a key in `data/secret.key`. Logs leave out passwords and tokens.
- **The activity log** is a chain of signatures. Changing, adding or removing a line breaks every signature after it, and the *Activity log* page shows where. Cutting off the newest lines is the one change it can't show, so download the log regularly.
- **Scans** only reach this machine unless you list others in `SCAN_ALLOWED_TARGETS`, and lists of addresses are only downloaded over HTTPS from public servers.
- **The container** runs without root, without extra privileges and with a read-only file system.

## Run it safely

- Trident only answers on your own computer until you change `HOST` or `TRIDENT_BIND`. Use HTTPS when you do, with `python server.py` or a reverse proxy, and tell it about the proxy with `TRUSTED_PROXIES`.
- Keep `data/secret.key` and your backups private. Whoever has the key and the database can make API tokens and read the keys for two-factor sign-in.
- Turn on two-factor sign-in for every admin. The overview counts the ones who have it.
- Somebody with full access to the machine can read `data/secret.key` and rewrite the activity log. Copy the events to another place, such as AWS CloudWatch, if that matters to you.
