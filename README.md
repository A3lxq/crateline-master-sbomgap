# Crateline — Sbomgap

![banner](banner.jpeg)

**Difficulty: Master tier.** The fifth box of **Crateline**, a new
8-tier game about software supply-chain and SCA security.

This box: the published SBOM lists `yamlparse-lite 3.2.0` with a VEX
statement claiming the service isn't affected by its known unsafe-
deserialization CVE ("patched in vendor fork, see ticket INV-445" --
a ticket that doesn't exist). The real bulk-invoice-import endpoint
still calls `yaml.load()` with the default, unsafe `Loader` — a real,
live PyYAML deserialization gadget (`!!python/object/apply`) that
really executes code as the unprivileged `invoice-svc` OS account.
From there: a leaked deploy credential, an SSH foothold, and a `sudo
perl` GTFOBins privilege escalation to root. 10 real flags, no
decoys.

## Running it

Built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator); this
repo is pulled in as a git submodule under
`boxes-src/crateline-master-sbomgap/`.

```bash
cd docker
docker build -t ctf-boxes/crateline-master-sbomgap:latest .
docker run -d -e CTF_SECRET=<any-string> -p 22:22 -p 8000:8000 \
    ctf-boxes/crateline-master-sbomgap:latest
```

## More

- [`STORY.md`](STORY.md) — the in-universe case file
