# homescan

[![tests](https://github.com/pilot-steve/homescan/actions/workflows/tests.yml/badge.svg)](https://github.com/pilot-steve/homescan/actions/workflows/tests.yml)

A cautious security scanner for your own home network. It finds devices, checks them for common weaknesses with Nmap and Nuclei, and writes a plain-English report with a suggested fix for each finding.

**Only scan networks and devices you own or have permission to test.**

**[See a sample report](docs/sample-report.md)** (made-up devices and findings).

## What it does
- **Discover, scan, report, compare:** results are kept in SQLite, so `diff` can show what changed between scans.
- **Explains findings locally:** an optional model running in Ollama explains the results. Nothing is sent to a cloud service.
- **Evidence and fixes:** proof commands come from fixed patterns, never from the model or from text a device sent.

## Safety features
- Accepts private IPv4 ranges only, and refuses anything outside the scope file.
- Stops if a "canary" address that should be empty answers.
- Refuses to run if the router is not the one you paired it with.
- Lists printer ports without probing them, and only checks that fragile devices are present.
- Runs in a read-only container with no added privileges.
- The default `safe` profile leaves out exploit checks and logins. The `deep` profile adds known-vulnerability and default-password checks, for machines you own. Neither uses denial-of-service or brute-force checks.

## Quick start
You need Docker with Compose and Buildx.

```bash
./run.sh setup                         # build the image and run the tests
./run.sh lab                           # try it on an isolated practice target
cp scope.example.yaml scope.yaml       # then edit it for your network
./run.sh pair                          # remember your home router
./run.sh scan --dry-run                # show what would happen
./run.sh scan
./run.sh report
```

## Tests
```bash
python -m unittest discover -s tests   # needs PyYAML
```

## Built with
Python, Docker, SQLite, [Nmap](https://nmap.org), [Nuclei](https://github.com/projectdiscovery/nuclei) and [Ollama](https://ollama.com). The practice target is [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/).

Findings are suspected issues, not proof. Check each one before acting on it.
