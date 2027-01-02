# Poseidon's Trident 🔱

<p align="center">
  <img src="assets/logos/logo.png" alt="Poseidon's Trident Logo" width="400"/>
</p>

**Poseidon's Trident** is a comprehensive cybersecurity framework built around three core principles - threat detection, protection, and response. Harness the power of the sea god's trident to secure your network and cloud infrastructure.

[![CI](https://github.com/Cyber-Samurai-Group/Poseidon-s-Trident/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Cyber-Samurai-Group/Poseidon-s-Trident/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**[Try the online demo](https://cyber-samurai-group.github.io/Poseidon-s-Trident/)** with sample data. There is nothing to install.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/overview-dark.webp">
  <img src="assets/screenshots/overview-light.webp" alt="The overview: a chart of the last 24 hours with every event at the depth of its severity, and below it the state of Detect, Protect and Respond">
</picture>

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Quick Start](#quick-start)
- [First Steps](#first-steps)
- [Configuration](#configuration)
- [Usage](#usage)
- [AWS Deployment](#aws-deployment)
- [Limits](#limits)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [License](#license)

---

## Overview

Trident runs on one machine. It reads logs, web requests and network traffic, opens an incident when something looks like an attack, blocks the address behind it, and shows you what happened and what to do next. Other machines can send their logs to it.

🔍 **Threat Detection** - Rules, a traffic model, lists of known-bad addresses and vulnerability scans
🛡️ **Protection** - Firewall, data loss prevention, encryption and accounts with two-factor sign-in
🚨 **Response** - Incidents with a timeline, automatic blocking, email alerts and an activity log

You can use it in three ways: a web dashboard, a desktop app and a [REST API](docs/api.md). All three share the same accounts and data.

**Technology Stack:**
- **Backend:** Python 3.12+, Flask, scikit-learn, SQLAlchemy (SQLite, PostgreSQL or MySQL)
- **Frontend:** React 19, TypeScript, Vite
- **Infrastructure:** Docker, Terraform for AWS, GitHub Actions, Jenkins

---

## Features

### Detect

- **Intrusion detection** - 14 rules for logs, web requests and sign-ins, from SQL injection to password guessing. Each names its MITRE ATT&CK technique, and you can change them in `ids_config.yaml`.
- **Traffic analysis** - A Random Forest model judges recordings from Wireshark or tcpdump, or live traffic. It recognises port scans, password guessing, floods and large amounts of data leaving.
- **Threat intelligence** - Two public lists of known-bad addresses ([IPsum](https://github.com/stamparm/ipsum) and [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/)), your own additions, and a check of this machine's connections against them.
- **Vulnerability assessment** - Open ports, with [Nmap](https://nmap.org) when it is installed, and known problems in `requirements.txt` and `package-lock.json` files.

### Protect

- **Firewall** - One list of rules and blocked addresses. On Linux, Trident can enforce it with nftables. If a change locks you out, it is undone after 60 seconds.
- **Data loss prevention** - Finds and masks card numbers, national ID numbers, passwords and keys in text and files.
- **Encryption** - Encrypts files and text with a passphrase.
- **Accounts** - Admins and users, two-factor sign-in with any authenticator app, API tokens and automatic sign-out. There is no default password.

### Respond

- **Incidents** - Every incident has the evidence, a timeline, advice, an owner and notes.
- **Automatic blocking** - 15 minutes for high and 24 hours for critical incidents. You can change both or switch it off. Trident never blocks itself or the address an admin is signed in from.
- **Alerts** - By email, and as a copy of every event in AWS CloudWatch.
- **Activity log** - Shows who did what. Trident can tell you if somebody changed it.

---

## Quick Start

First get the code:

```bash
git clone https://github.com/Cyber-Samurai-Group/Poseidon-s-Trident.git
cd Poseidon-s-Trident
```

### With Docker

You need [Docker](https://docs.docker.com/get-started/get-docker/) and nothing else.

```bash
docker compose up --detach --wait
docker compose logs webserver
```

The log shows a link. Open it to create your admin account.

### With Python

You need [Python](https://www.python.org/downloads/) 3.12 or newer and [Node.js](https://nodejs.org) 22.12 or newer.

```bash
python3 start.py
```

On Windows, double-click `start.bat` instead. The first start takes a few minutes, because it installs what Trident needs into the project's folder. Then your browser opens the page that creates your admin account. On a machine without a screen, the terminal shows the link to it.

### Just looking around

The [online demo](https://cyber-samurai-group.github.io/Poseidon-s-Trident/) runs in your browser. To try the real thing on your own computer, start Trident with a sample day of attacks. It stays apart from your own data:

```bash
python3 start.py --demo
```

It shows the name and password to sign in with. On Windows, type `start.bat --demo` in a terminal in the project's folder. The same goes for the desktop app below.

### Desktop app

```bash
python3 start.py --desktop
```

---

## First Steps

1. **Turn on two-factor sign-in** under *Your account*. Your phone needs an authenticator app.
2. **Choose the logs to watch.** List them under `watch:` in `ids_config.yaml`, for example `/var/log/auth.log`, and restart Trident. With Docker, [send them](#send-the-logs-of-other-machines) instead, because the container can't see your files.
3. **Switch on a list of known-bad addresses** under *Threat intelligence*. Trident downloads it again every day.
4. **Scan this machine** under *Vulnerabilities*.
5. **Check what happens by itself** under *Automatic response*.

### Send the logs of other machines

Trident can watch a web server or SSH host that it doesn't run on.

1. Start Trident so that other machines can reach it over HTTPS:

   ```bash
   HOST=0.0.0.0 .venv/bin/python server.py
   ```

   It makes its own certificate, `data/trident-cert.pem`. You can use [your own](#configuration) instead.
2. Under *Your account*, create an API token that may only send events.
3. Copy `client.py`, `ids.py` and the certificate to the other machine, and start it there:

   ```bash
   pip install requests pyyaml
   export TRIDENT_TOKEN=the-token
   python3 client.py --server https://192.168.1.10:5443 --ca trident-cert.pem /var/log/auth.log
   ```

---

## Configuration

Trident works without any settings. To change one, copy `.env.example` to `.env`, edit it and restart. The file explains every setting. These are the ones you are most likely to need:

| Setting | What it does | Default |
|---|---|---|
| `HOST` | `0.0.0.0` lets other machines reach Trident | `127.0.0.1` |
| `PORT` | The port of the dashboard | `5000` |
| `PUBLIC_URL` | The address people type, used in links and emails | |
| `TLS_CERT`, `TLS_KEY` | Your own certificate for HTTPS | |
| `DATABASE_URL` | PostgreSQL or MySQL instead of SQLite | |
| `SCAN_ALLOWED_TARGETS` | Other machines that Trident may scan | only this machine |
| `FIREWALL_BACKEND` | `nftables` lets Trident enforce its firewall on Linux, as root | `none` |
| `SMTP_HOST`, `ALERT_EMAIL` | Email alerts | |

Docker Compose reads the same `.env` file. It also understands `TRIDENT_PORT`, the port on your computer (80 by default), and `TRIDENT_BIND`, the address that may use it (only your computer by default). Put HTTPS in front before you open it to a network.

Everything Trident stores is in the `data` folder, or in the volume `trident-data` with Docker. Stop Trident and copy it to make a backup.

---

## Usage

### Command line

These work without starting Trident. First switch to its Python environment with `source .venv/bin/activate`, or `.venv\Scripts\activate` on Windows.

Check a log file for attacks:
```bash
python ids.py --check samples/web-server.log
```

Judge a recording of network traffic:
```bash
python PoseidonsTrident_Cybersecurity.py --pcap samples/port-scan.pcap
```

Look for open ports, and for known problems in packages:
```bash
python vulnerability_assessment.py ports localhost
python vulnerability_assessment.py packages requirements.txt
```

Find sensitive data in files, and encrypt one:
```bash
python dlp.py notes.txt
python encryption.py encrypt report.pdf
```

Only scan and record what you own or have permission to test.

### REST API

Scripts can do everything the dashboard does. Create a token under *Your account*:

```bash
curl -H "Authorization: Bearer $TRIDENT_TOKEN" http://localhost:5000/api/incidents
```

[docs/api.md](docs/api.md) lists every address.

---

## AWS Deployment

The Terraform files run Trident on one EC2 instance that nothing on the internet can reach. You open the dashboard through AWS Session Manager, which checks your AWS sign-in. They also email you new Amazon GuardDuty findings, if your account uses GuardDuty.

You need [Terraform](https://developer.hashicorp.com/terraform/install), the [AWS CLI](https://aws.amazon.com/cli/), signed in, and its [Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html). This costs money for as long as it runs, mostly for the `t3.small` instance.

```bash
terraform init
terraform apply -var alert_email=you@example.com
```

After about ten minutes, this shows the link for your admin account:

```bash
eval "$(terraform output -raw first_admin)"
```

Keep this running while you use the dashboard at http://localhost:8080:

```bash
eval "$(terraform output -raw connect)"
```

`terraform destroy` deletes everything again, including Trident's data. The choices are in `variables.tf`.

Two Lambda functions come with it. `guardduty_handler.py` is part of the setup above, and it only reports until you let it block addresses or switch off stolen keys. `lambda_function.py` checks requests to an API Gateway with Trident's rules; `make lambda-package` builds it.

---

## Limits

- **It finds what it knows.** The rules recognise common attacks, and new or well-hidden ones can pass. Trident is a second pair of eyes, not a replacement for updates, backups and antivirus.
- **The traffic model learned from generated examples.** It judged all 31 recordings from an isolated test network correctly, but nobody has measured it on a busy company network. Treat its verdicts as hints, and train it on your own traffic with `TRAINING_DATA`.
- **Blocking works inside Trident** unless you turn on `FIREWALL_BACKEND`. Until then, a blocked address can still reach the other programs on the machine.
- **Docker Desktop hides addresses.** On Windows and Mac, every visitor to the container can seem to have the same address, so blocking by address isn't reliable there. Start Trident with Python or on Linux instead.

---

## Troubleshooting

**`Port 5000 can't be used`**

Another program uses it. On a Mac, that is usually the AirPlay Receiver. Make a file named `.env` with another port:

```bash
PORT=5050
```

With Docker, `port is already allocated` means the same for port 80. Put these two lines into `.env`:

```bash
TRIDENT_PORT=8080
PUBLIC_URL=http://localhost:8080
```

**Nobody can sign in any more**

Give an account a new password, or remove a block:

```bash
.venv/bin/python auth.py reset-password captain
.venv/bin/python auth.py unblock 192.168.1.20
```

With Docker, put `docker compose exec webserver` and `python` in front instead of `.venv/bin/python`.

**The link for the first account is gone**

Restart Trident. It shows a link until an admin account exists.

**`No module named 'tkinter'`**

The desktop app needs it. Install `python3-tk` on Ubuntu and Debian, or `python-tk` with Homebrew on a Mac.

**Update to the newest version**

```bash
git pull
python3 start.py
```

With Docker, run `docker compose up --build --detach --wait` after `git pull`.

Something else? Look through the [issues](https://github.com/Cyber-Samurai-Group/Poseidon-s-Trident/issues) or open a new one with the error message and your versions of Python and your system.

---

## Contributing

We welcome contributions from the community! [CONTRIBUTING.md](CONTRIBUTING.md) explains how to start. Found a security problem? Please follow [SECURITY.md](SECURITY.md) instead of opening an issue.

```bash
make install-dev frontend-install
make frontend-build check
```

`make` on its own lists everything else.

---

## License

**Poseidon's Trident** is licensed under the MIT License. See the [LICENSE](LICENSE) file for more information.

The logo is by Ashutosh Agarwal. The dashboard uses the fonts Marcellus and B612, which have the SIL Open Font License.
