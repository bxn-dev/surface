# Surface

Surface is a domain intelligence kit written in Rust. Explore DNS records, mail
policies, TLS certificates, and web technologies from your terminal. Compare
reports to see what changed after a deployment.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/stack-dark.png">
  <img src="docs/assets/screenshots/stack.png" alt="Stack tab showing WordPress, its generator version, and two plugins on wordpress.test">
</picture>

**Stack** (`t`) found two plugins in a local copy of WordPress.org:
`gutenberg` and `pub-sync`.

## Get started

From the repository root, install Surface and open the offline `cedar.test`
demo (Rust 1.89+):

```bash
cargo install --locked --path crates/surface-cli
surface view examples/cedar.json
```

> [!TIP]
> Press `m` then `x` to expand the SPF record, or `f` to review findings.
> Press `?` for help and `q` to quit.

<details>
<summary>Explore SEO, mail, and port views</summary>

**SEO** shows the local page's title, canonical URL, and Open Graph metadata:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/seo-dark.png">
  <img src="docs/assets/screenshots/seo.png" alt="SEO tab with WordPress page metadata and Open Graph data">
</picture>

**Mail** breaks down the SPF record in `examples/cedar.json`:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/mail-dark.png">
  <img src="docs/assets/screenshots/mail.png" alt="Mail tab with expanded SPF terms">
</picture>

For **Ports**, run `surface view examples/ports.json` and press `p`. In this
sample, TCP port 5432 is open. UDP `open|filtered` means no response.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/ports-dark.png">
  <img src="docs/assets/screenshots/ports.png" alt="Ports tab showing TCP 5432, unanswered UDP probes, and a timeout">
</picture>

</details>

## Look up a target

Run `surface` for a prompt or pass a target directly. Replace `example.test`
with your own domain. The URL examples use a local web server on port 8080.

```bash
surface example.test             # registration data (RDAP)
surface 127.0.0.1                # IP metadata
surface http://127.0.0.1:8080    # HTTP response
```

Tabs load on first use and keep their results. Press `a` to load all applicable
tabs, then `f` to review findings. For a bare IP, `a` loads only IP metadata.

**HTTP**, **SEO**, and **Stack** share one page response. Stack looks for clues
in headers, cookie names, and the first 128 KiB of unencoded HTML. Even asset
names like `vendor-react-A1.js` and `Layout.astro.B2.css` can point to React
and Astro.

<details>
<summary>Keyboard shortcuts and terminal colors</summary>

| Key | Action |
| --- | --- |
| `Tab` / `Shift+Tab` or `←` / `→` | Switch tabs |
| Highlighted letter | Jump to a tab, e.g. `t` for Stack |
| `j` / `k` or `Page Down` / `Page Up` | Scroll |
| `r` | Toggle JSON for the current section |
| `c` | Stop a lookup and keep partial results |
| `n` | Start a new lookup |

Set `SURFACE_THEME=light` or `SURFACE_THEME=dark` to select a theme.
`NO_COLOR` disables color.

</details>

### Use the output in scripts

```bash
surface stack http://127.0.0.1:8080
surface all http://127.0.0.1:8080 > report.json
surface view report.json
```

`whois`, `dns`, `mail`, `tls`, `http`, `seo`, `stack`, and `ip` each write one
section as JSON. Use `all` to save a complete lookup for `surface view`.

`surface TARGET --json` prints the initial section as JSON; `--plain` prints
it as text. Redirecting `surface view` also produces plain text.

## Scan and compare

`scan` adds TCP and UDP port checks. This example uses `--only` to compare
ports and HTTP responses before and after a change:

```bash
surface scan 127.0.0.1 --only ports,http --tui -o scan.json -o scan.html

# After deploying a change:
surface scan 127.0.0.1 --only ports,http -o next.json
surface diff scan.json next.json -o diff.html
```

`--tui` opens the finished report in your terminal. Without `-o`, `scan` saves
`surface-<SCAN_ID>.html` in the current directory. Repeat `-o` to export
multiple formats: JSON, HTML, SARIF (`.sarif.json`), or CycloneDX (`.cdx.json`).

<details>
<summary>See an HTML report</summary>

The local server returned HTTP 200 instead of redirecting to HTTPS. The report
shows the evidence and a suggested fix.

![HTML report showing a score and finding from a local check](docs/assets/screenshots/html-report.png)

</details>

<details>
<summary>Save scan history in SQLite</summary>

Use `--persist` with `--database` to keep a local history:

```bash
surface scan 127.0.0.1 --only ports,http --persist --database ./surface.db
surface history list --database ./surface.db
```

Set `SCAN_ID` to an ID from the list to retrieve a report. Use `--dry-run`
to preview which scans a retention policy would remove.

```bash
surface history show "$SCAN_ID" --database ./surface.db -o show.json
surface history prune --database ./surface.db --older-than 180d --dry-run
surface database backup --database ./surface.db --output ./surface.backup.db
surface database verify --database ./surface.backup.db
```

**Restore replaces the destination database.** Close processes using it first.

```bash
surface database restore --database ./surface.db --input ./surface.backup.db
```

</details>

<details>
<summary>Sign and verify a report</summary>

Use a pair of hex-encoded Ed25519 keys (32 bytes each). On Unix, restrict
access to the private key with `chmod 600 private-key.hex`. The signature
covers the exact bytes of the report.

```bash
surface report sign scan.json --key private-key.hex --signature scan.sig.json
surface report verify scan.json --signature scan.sig.json --public-key public-key.hex
```

</details>

**Exit codes:** `0` success · `1` invalid input or configuration · `2` completed
scan with high or critical findings · `3` incomplete, interrupted, or failed operation.

## Documentation

Run `surface --help` or `surface scan --help` for options.

- [Architecture](docs/architecture.md)
- [Report schema](docs/report-schema.md)
- [Scoring](docs/scoring.md)
- [Database and recovery](docs/database-schema.md)
- [Scope, evidence, and privacy](docs/limitations.md)

## Credits

[Quien](https://github.com/retlehs/quien) by Ben Word inspired the tabbed lookup
workflow. Surface also adapts some of its technology detection rules. See
[third-party notices](THIRD_PARTY_NOTICES.md).

The Stack and SEO screenshots use the [WordPress.org](https://wordpress.org/)
homepage served locally at `wordpress.test`.
