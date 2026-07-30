# ipneighbors

Find what else lives on an IP: reverse DNS + shared hosting.

## Features

- PTR records plus passive-DNS co-hosted domains (rapiddns, hackertarget)
- accepts IPs, CIDRs and hostnames; threaded
- table / JSON / CSV output, `-o` file output, `--unique` merged domain list
- no third-party deps (bs4 replaced by regex)

## Usage

```
    python ipneighbors.py 1.1.1.1
    python ipneighbors.py 192.0.2.0/28 -f csv -o neighbors.csv
    python ipneighbors.py 192.0.2.0/28 --unique
    python ipneighbors.py example.com --ptr-only
```

Run `python ipneighbors.py -h` for all options.

## Requirements

Python 3.9+ and the standard library only (no third-party packages).
Running the tests needs `pytest` (`pip install pytest`).

## Tests

```
    python -m pytest -q
```

CI runs the suite on Python 3.9, 3.11 and 3.13 for every push and pull request.

## Scope / ethics

This is a security tool. Only use it against systems you own or are explicitly
authorised to test.

## Credits & license

Reworked from [nullt3r/rapiddns](https://github.com/nullt3r/rapiddns) by nullt3r,
used under the MIT License. The original license text is kept in `LICENSE`.
This reworked version is a substantial rewrite; significant new code is
Copyright (c) 2026 and released under the same MIT License.
