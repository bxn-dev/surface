# Surface

Inspect a domain, URL, or IP from your terminal. Start with a quick lookup,
move between tabs, or run a bounded exposure scan when you need more detail.
The target-to-tabs workflow is inspired by [quien](https://github.com/retlehs/quien);
Surface does not depend on it.

![Offline terminal overview of a simulated cedar.test report](docs/assets/screenshots/terminal-report.png)

> [!WARNING]
> Use Surface only on systems you own or are explicitly authorized to assess.

## Get started

Build from this checkout with Rust 1.89 or newer. With `rustup`, the checkout
selects the [same toolchain as CI](rust-toolchain.toml).

```bash
cargo install --locked --path crates/surface-cli
surface
```

Enter a target at the prompt. Or open the supplied **simulated**, offline report
without sending any requests:

```bash
surface view examples/cedar.json
```

`surface view` opens a read-only browser, or prints plain text when redirected.
The `cedar.test` screenshots show synthetic data, not a real assessment.
Press `t` in the browser to see the simulated Stack tab.

## Choose a workflow

```bash
surface 127.0.0.1                  # interactive lookup
surface http://127.0.0.1:8080     # start with HTTP
surface dns example.test          # targeted JSON lookup
surface stack http://127.0.0.1:8080 # focused stack JSON
surface mail example.test --dkim-selector selector1
surface all example.test > report.json
surface scan 127.0.0.1 --tui -o scan.json -o scan.html
surface view scan.json             # offline, read-only browser
```

Replace `example.test` with an authorized domain for a real lookup. A bare
domain starts with WHOIS-style registration data from public RDAP; an IP starts
with IP metadata; an HTTP(S) URL starts with HTTP. Tabs load on first use and
reuse the result, including errors. `a` loads all applicable lookup groups and
finalizes findings, without a port scan; for a bare IP it loads only IP
metadata. `f` then opens findings.

`surface all TARGET` writes a complete, reloadable Surface JSON report, but is
still a lookup, not a scan. The focused `whois`, `dns`, `mail`, `tls`, `http`,
`seo`, `stack`, and `ip` commands write section JSON. `surface TARGET --json`
prints only the initial section, not the full report. `--plain` prints that
section as text. Without a usable terminal, a supplied target falls back to
plain text; without a target, a terminal is required.

HTTP, SEO and Stack share one HTTP response. Stack groups passive technology
hints from response headers, cookie names and up to 128 KiB of unencoded HTML.
For example, `vendor-react-A1.js` and `Layout.astro.B2.css` indicate React
and Astro. `preact` does not count as React.
It does not execute scripts, fetch assets or query plugin lists. Some recognition
rules are adapted from Quien; see [third-party notices](THIRD_PARTY_NOTICES.md).

![Mail tab with expanded SPF terms in the simulated offline report](docs/assets/screenshots/mail.png)

![HTTP tab from a lookup against a local loopback server](docs/assets/screenshots/http.png)

![Stack tab showing HTML, JavaScript, WebAssembly, React, Rust and Tailwind CSS in the simulated offline report](docs/assets/screenshots/stack.png)

### Keyboard

Use `Tab` / `Shift+Tab` or arrow keys to change tabs, and the highlighted
letters for direct access. Scroll with arrows, `j` / `k`, or Page Up / Down.
`?` shows help; `q` quits. `r` switches to the retained section JSON, not
uncut upstream responses. In Mail, `x` expands local SPF terms. During a live
lookup, `c` stops work and keeps partial observations; `n` starts a new target.
Available tabs depend on the target and report.

Set `SURFACE_THEME=light` or `SURFACE_THEME=dark` to select a theme;
`COLORFGBG` can provide a terminal background hint. `NO_COLOR` disables color.

### Read port results

Open the simulated report with `surface view examples/ports.json` and press
`p` for Ports. Press `f` for the findings or `r` to see each recorded result,
including closed ports and the individual ports in a range.

![Offline Ports tab showing open TCP ports, unanswered UDP probes and a timeout](docs/assets/screenshots/ports.png)

`open` means the endpoint responded. UDP `open|filtered` means no response:
neither a service nor filtering is confirmed. Timeouts are counted separately.
Here, the **High** finding marks a reachable TCP port commonly used by databases.
It does not identify a database product.

## Full scans and reports

`scan` runs the applicable built-in checks, including bounded TCP and UDP port
discovery. Restrict its scope with `--only` or explicit ports:

```bash
surface scan 127.0.0.1 --only dns,http,tls
surface scan 127.0.0.1 --ports 80,443 --udp-ports 53 --global-timeout 30s
surface diff old.json new.json -o diff.html
```

`--tui` opens the finished report only in a usable terminal and does not change
file output. Without `-o`, scans also create a self-contained HTML report in the
current directory. Repeat `-o` to write additional formats: `.json` for the
complete report, `.html` for HTML, `.sarif.json` for SARIF, and `.cdx.json`
for CycloneDX. SARIF and CycloneDX are lossy projections. Unknown extensions
fall back to HTML with a warning.

![Self-contained HTML report generated by a local scan](docs/assets/screenshots/html-report.png)

SQLite history is opt-in. A normal scan opens no database:

```bash
surface scan 127.0.0.1 --persist --database ./surface.db
surface history list --database ./surface.db
surface database backup --database ./surface.db --output ./surface.backup.db
surface database verify --database ./surface.backup.db
```

<details>
<summary>Signing, history, recovery, and scan inputs</summary>

Sign exact report bytes with a 32-byte hexadecimal Ed25519 private key and
verify the detached signature with the corresponding public key. Reformatting
the report changes its bytes and invalidates the signature.

```bash
surface report sign scan.json --key private-key.hex --signature scan.sig.json
surface report verify scan.json --signature scan.sig.json --public-key public-key.hex
```

Use an ID from `surface history list` to inspect a saved report. Preview
retention candidates without deleting them:

```bash
surface history show <SCAN_ID> --database ./surface.db -o show.json
surface history prune --database ./surface.db --older-than 180d --dry-run
```

Before restoring, verify the backup as shown above and close processes using the
destination database. Restore is a separate operation that replaces it:

```bash
surface database restore --database ./surface.db --input ./surface.backup.db
```

For a scan, `--intelligence-bundle PATH` supplies an offline intelligence
bundle; `--subdomain HOST` and `--dkim-selector SELECTOR` supply explicit
subdomains and DKIM selectors. The latter two options are repeatable.

</details>

Run `surface --help`, `surface scan --help`, or a subcommand's `--help` for
options, including report signing, history, and recovery.

## Scope and privacy

Active scan targets are explicit IPs and primary-target DNS A/AAAA results.
MX/NS records, redirects, links, certificate names, and related domains do not
expand that set. Lookup and scan requests can contact DNS, target services,
public RDAP registries and other third-party intelligence providers; the target
or its addresses may be disclosed to them. Results and generated files can
contain sensitive infrastructure data.

Surface does not crawl, authenticate, brute-force, exploit, or establish that a
target is secure. Timeouts and incomplete evidence need review. See
[limitations](docs/limitations.md) for the evidence and scope boundaries.

## Exit codes

`0` means success; `1` means invalid input or configuration; `2` means a
completed scan has high or critical findings; `3` means incomplete or
interrupted work, or an operation failed. Inspect any partial output.

## More information

- [Architecture](docs/architecture.md)
- [Report schema](docs/report-schema.md)
- [Scoring](docs/scoring.md)
- [Database and recovery](docs/database-schema.md)
- [Contributing](CONTRIBUTING.md)
