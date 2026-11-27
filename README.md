
# VHunter

A mobile/Termux-friendly virtual-host hunter — discovers hostnames behind a given set of target IP addresses using OSINT and active reconnaissance techniques (SSL/TLS certificate inspection, HTTP header analysis, reverse DNS, and the HackerTarget API).

> Based on [HostHunter](https://github.com/SpiderLabs/HostHunter) by Andreas Georgiou ([@superhedgy](https://twitter.com/superhedgy)).
> Termux port & modifications by Hasan ([@MLBOR](https://github.com/MLBOR)).

## Features

- Extracts hostnames from SSL/TLS certificates (CN + Subject Alternative Names)
- Reverse DNS lookups
- HTTP redirect / header analysis
- HackerTarget.com reverse IP lookup API integration
- IPv4 and IPv6 support
- Output formats: TXT, CSV, Nessus
- Runs on Linux, macOS, and Android (via Termux) — no pyOpenSSL dependency, uses the modern `cryptography` library

## Installation

### Linux / macOS

```bash
git clone https://github.com/<your-username>/vhunter.git
cd vhunter
pip install -r requirements.txt
```

### Android (Termux)

```bash
pkg install git
git clone https://github.com/<your-username>/vhunter.git
cd vhunter
bash termux_setup.sh
```

`termux_setup.sh` installs the system packages (`rust`, `clang`, `make`, `openssl`, `libffi`) needed to build the `cryptography` dependency on Termux, then installs the Python requirements.

## Usage

```bash
python3 vhunter.py [-h] [-f FORMAT] [-o OUTPUT] [-t TARGET] [-g GRAB] [-v] [-V] [-d] [targets]
```

### Positional arguments

| Argument    | Description                                         |
| ----------- | --------------------------------------------------- |
| `targets` | Path to a file containing target IPs (one per line) |

### Options

| Flag   | Long form     | Description                                                                                    |
| ------ | ------------- | ---------------------------------------------------------------------------------------------- |
| `-h` | `--help`    | Show the help page and exit                                                                    |
| `-f` | `--format`  | Output format(s): `txt`, `csv`, `nessus`, or `all` (comma-separated, default: `txt`) |
| `-o` | `--output`  | Output file path/prefix                                                                        |
| `-t` | `--target`  | Hunt a single IP instead of a target list                                                      |
| `-g` | `--grab`    | Comma-separated SSL ports to actively scan (default: `21,25,443,993,8443`)                   |
| `-v` | `--verify`  | Attempt to resolve each discovered hostname back to the target IP                              |
| `-V` | `--version` | Display the current version and exit                                                           |
| `-d` | `--debug`   | Show additional debug output                                                                   |

### Examples

Scan a single target and write results to a CSV:

```bash
python3 vhunter.py -t 8.8.8.8 -o vhosts.csv -f csv
```

Scan a list of targets from a file, output both TXT and Nessus formats:

```bash
python3 vhunter.py targets.txt -f "txt,nessus"
```

Scan only specific SSL ports:

```bash
python3 vhunter.py targets.txt -g 443,8443
```

Verify discovered hostnames resolve back to the target:

```bash
python3 vhunter.py targets.txt -v
```

## Output

Depending on the chosen format(s), VHunter writes:

- `<prefix>.vhosts` — plain list of discovered hostnames
- `<prefix>.vhosts.csv` — CSV with IP, port/protocol, and discovered domains
- `<prefix>.nessus` — hostname[IP] pairs in Nessus-compatible format
- `<prefix>.webapps` — redirect targets discovered via HTTP header analysis

## Credits

- **Original tool**: [HostHunter](https://github.com/SpiderLabs/HostHunter) by Andreas Georgiou ([@superhedgy](https://twitter.com/superhedgy)), Trustwave SpiderLabs
- **Termux port & modifications**: Hasan ([@MLBOR](https://github.com/MLBOR))

## License

MIT License — see [LICENSE](LICENSE). This is a derivative of [HostHunter](https://github.com/SpiderLabs/HostHunter) (MIT, Copyright (c) 2023 Andreas Georgiou), with Termux-focused modifications by Hasan (@MLBOR).
