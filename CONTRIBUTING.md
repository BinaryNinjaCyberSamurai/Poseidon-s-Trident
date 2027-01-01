# Contributing to Poseidon's Trident

Thank you for your interest in contributing to Poseidon's Trident, a triad of cybersecurity - threat detection, protection, and response. We welcome contributions from anyone who wants to improve the security of their network and cloud infrastructure.

Please be respectful and constructive in issues, pull requests and reviews.

## Reporting Issues

Look through the [issues](https://github.com/Cyber-Samurai-Group/Poseidon-s-Trident/issues) first. If nobody has reported the problem yet, open a new one with the steps to repeat it, what you expected, what happened instead, and your versions of Python and your system.

Security problems are different: follow [SECURITY.md](SECURITY.md).

## Getting Started

You need Python 3.12 or newer, Node.js 22.12 or newer, git and make.

1. Fork the repository, then clone your fork and create a branch:

   ```bash
   git clone https://github.com/<your-username>/Poseidon-s-Trident.git
   cd Poseidon-s-Trident
   git checkout -b <your-branch-name>
   ```

2. Install everything the tests need and run them once:

   ```bash
   make install-dev frontend-install
   make frontend-build check
   ```

3. To change the dashboard, start the server and the dashboard in two windows. The second one shows your changes right away at http://localhost:5173:

   ```bash
   make run-web
   ```

   ```bash
   make frontend-start
   ```

## Where Things Are

| Part | Files |
|---|---|
| The engine that connects everything | `trident.py`, `database.py`, `config_manager.py` |
| Detect | `ids.py`, `ids_config.yaml`, `threat_detection.py`, `threat_intelligence.py`, `vulnerability_assessment.py`, `monitor.py` |
| Protect | `firewall.py`, `dlp.py`, `encryption.py`, `auth.py`, `security_policy.py` |
| Respond | `incident_response.py`, `notifications.py`, `audit.py` |
| Web server and API | `app.py`, `server.py`, `api.py`, `api_security.py` |
| Web dashboard | `frontend/src` |
| Desktop app | `UI.py` |
| AWS | `*.tf`, `install.sh.tftpl`, `guardduty_handler.py`, `lambda_function.py` |

## Coding Standards

- [Black](https://black.readthedocs.io) formats the Python code. `make format` runs it, and `make lint` looks for mistakes.
- Use meaningful names, and docstrings that say what something is for.
- Write messages for the people who read them: what happened, and what to do next.
- New behaviour needs a test. The ones in `tests/` use the real database, server and browser where they can.
- After adding or changing an API address, run `make docs`. After changing what the API answers, run `make demo`.
- A new setting goes into `.env.example` with an explanation. A test checks that.

## Submitting Pull Requests

1. Run `make check` and make sure it passes.
2. Push your branch and open a pull request against `main`.
3. Explain what you changed and why. Add a screenshot if it changes how something looks.

A maintainer will review it.

## License

By contributing, you agree that your work is published under the [MIT License](LICENSE).
