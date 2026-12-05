# dmarc-lens

Offline analyzer for DMARC aggregate reports (RUA) for small IT teams.

Point it at the report files you already saved (XML, `.xml.gz`, `.zip`, or `.eml` messages carrying those) and it tells you who sends mail as your domain, which of those senders pass DMARC, why the others fail, and whether tightening your policy would block legitimate mail. It never fetches mail, never makes a DNS query, and never touches a mailbox. The runtime uses only the Python standard library.

![dmarc-lens dashboard, overview](docs/dashboard-overview.png)

| Rollout advisor | Sender inventory |
|---|---|
| ![rollout advisor with the stage ladder and the senders to fix](docs/dashboard-rollout.png) | ![sender table with heuristic classes and evidence](docs/dashboard-senders.png) |

![dark theme](docs/dashboard-dark.png)

The screenshots show **synthetic data** from the built-in generator (`dmarc-lens generate`): invented reporters ("Mailbox Provider A" to "D"), the reserved `example.com` / `example.net` domains, and documentation-only IP ranges.

## What it does

**Safe parsing.** Report files are untrusted input, so:

- any XML document with a `DOCTYPE` is refused before ElementTree sees it (DMARC reports never need one). That blocks billion-laughs entity expansion and external entities (XXE) whatever the local expat version;
- gzip and zip data are decompressed in memory, in chunks, with a per-member cap (64 MiB by default, `--max-member-mib`), a compression-ratio cap (250x once past 1 MiB) and a total budget across all inputs, so a zip bomb stops at the limit;
- zip member names that would escape a folder (`../`, absolute POSIX paths, drive letters, UNC paths, checked with both `PureWindowsPath` and `PurePosixPath`) are refused and reported. Nothing is ever extracted to disk anyway;
- encrypted members, symlinks, corrupt archives, nesting deeper than 3 levels and more than 1000 members are skipped with a reason;
- duplicate reports (same reporter and report ID) are counted once.

**Normalized records.** Source IP, count, disposition, the reporter's own DKIM/SPF verdicts, override reasons (`forwarded`, `sampled_out`, `trusted_forwarder`, `mailing_list`, `local_policy`, `policy_test_mode`, `other`) with comments, `header_from`, envelope identifiers, and every DKIM (domain, selector, result) and SPF (domain, scope, result) entry.

**Alignment math.** DMARC alignment is recomputed from the raw DKIM and SPF results rather than trusted from the reporter, and any record where the two disagree is counted. Relaxed mode compares organizational domains, strict mode needs an exact match, and a public suffix (`d=com`) never aligns. SPF uses the MAIL FROM identity and falls back to HELO only when no MAIL FROM result exists. Organizational domains come from a **small bundled subset** of the Public Suffix List (normal, wildcard and exception rules, implicit `*` fallback). For real use, download the full list yourself and pass `--psl public_suffix_list.dat`.

**Sender inventory.** Records are grouped three ways: by the label in an optional local sender map (`CIDR label` per line, most specific match wins), by /24 (IPv4) or /48 (IPv6) netblock, and by DKIM `d=` domain. No reverse DNS. Each record gets one of four **heuristic** classes, and the evidence behind it:

| Class | Main signals |
|---|---|
| Aligned legitimate | aligned DKIM or SPF passes (including the ESP pattern: aligned DKIM plus SPF passing for the service's own bounce domain) |
| Misconfigured legitimate | something authenticates but nothing aligns with the From domain, or a source in your sender map fails everything |
| Likely forwarding | receiver override reason (`forwarded`, `trusted_forwarder`, `mailing_list`, or an ARC hint in a reason comment); aligned DKIM surviving while SPF fails from an unlisted source; an aligned DKIM signature broken in transit while the list's own domain authenticates |
| Likely spoofing | unlisted source and nothing authenticates |

**Rollout advisor.** For each policy domain in the chosen window (`--since`, `--until`), it works out the current stage from the published policy and checks the next rung of the ladder `p=none -> p=quarantine pct=25 -> p=quarantine -> p=reject`. A rung is safe when legitimate mail failing DMARC stays under its limit (2%, 0.5%, 0.1% of legitimate volume); `p=reject` also requires forwarded mail failing DMARC to stay under 1%. It shows how many legitimate and forwarded messages each rung would act on and lists the senders to fix first (legitimate senders under a 98% pass rate, worst first, with the evidence). It needs at least 7 days and 200 messages before it gives an opinion.

**Outputs.** Plain text, JSON (everything, including per-record evidence), CSV (sender inventory, with spreadsheet-formula cells neutralized), and a self-contained HTML dashboard: frosted-glass panels over a painted room, light and dark themes (follows the system, or use the theme button), an inline SVG daily volume and pass-rate chart, a filterable sender table, the rollout ladder, the other groupings and an input-issues view. The page makes no external requests: no web fonts, no CDNs, no images. Every value from a report is HTML-escaped and the script only sets `textContent`.

## Install

Python 3.11 or newer.

```
pip install .
pip install -e ".[dev]"    # tests and ruff
```

## Usage

```
dmarc-lens analyze reports/
dmarc-lens analyze reports/ --senders senders.txt -f html -o dashboard.html
dmarc-lens analyze reports/ --since 2026-10-01 --until 2026-10-31 --domain example.com
dmarc-lens analyze a.xml.gz b.zip c.eml -f json
dmarc-lens analyze reports/ -f csv -o senders.csv
dmarc-lens analyze reports/ --psl public_suffix_list.dat
```

A sender map is a plain text file you write yourself:

```
# CIDR                 label
192.0.2.0/28           Corporate mail gateway
198.51.100.0/26        Newsletter service (ESP)
2001:db8:1::/48        Corporate mail gateway (IPv6)
```

Exit codes for `analyze`: 0 when at least one record was analyzed, 1 when nothing usable was found, 2 when an input path does not exist.

### Try it on synthetic data

```
dmarc-lens generate demo --seed 1 --fixtures
dmarc-lens analyze demo/reports --senders demo/senders.txt -f html -o demo/dashboard.html
dmarc-lens analyze demo/fixtures          # every hostile fixture is refused
dmarc-lens eval                           # seeds 1 2 3
```

`generate` writes about 110 reports for 14 days across two domains in all four input formats (gzip, zip, `.eml` with a gzip attachment, plain XML), in both the RFC 7489 and RFC 9990 XML flavors, plus `senders.txt` and `ground_truth.json`. Seeded senders cover every class: a corporate gateway (IPv4 and IPv6), an ESP signing for a subdomain, a helpdesk that aligns under relaxed but not strict policy, a CRM vendor and a billing system that never align, plain and SRS forwarders, a mailing list, spoofers, and spoofers passing SPF for their own throwaway domain. `--fixtures` adds billion-laughs, XXE, zip-bomb, gzip-bomb, zip-slip and malformed XML files.

## Evaluation (synthetic)

**The data is synthetic, and one author wrote both the generator and the analyzer.** These numbers show the heuristics behave as designed on the patterns the generator knows about. They say nothing about accuracy on real reports. The generator does use its own simple alignment rule rather than the analyzer's code, and it deliberately includes cases the heuristics are expected to miss.

`dmarc-lens eval` over seeds 1, 2 and 3 (2976 records, record level, precision / recall):

| Class | Seed 1 | Seed 2 | Seed 3 | All seeds (support) |
|---|---|---|---|---|
| Aligned legitimate | 0.885 / 1.000 | 0.902 / 1.000 | 0.893 / 1.000 | 0.894 / 1.000 (1470) |
| Misconfigured legitimate | 0.786 / 1.000 | 0.969 / 1.000 | 0.958 / 1.000 | 0.949 / 1.000 (451) |
| Likely forwarding | 1.000 / 0.760 | 1.000 / 0.776 | 1.000 / 0.763 | 1.000 / 0.766 (748) |
| Likely spoofing | 1.000 / 0.914 | 1.000 / 0.917 | 1.000 / 0.936 | 1.000 / 0.922 (307) |

The two error types are both known limits, not noise:

- 175 forwarding records were called aligned legitimate. These are SRS forwarders (SPF passes for the forwarder's own domain, DKIM still aligned) reported without an override reason. That pattern is identical to an ESP in aggregate data. The mistake is harmless to the advisor because the mail passes DMARC.
- 24 spoofing records were called misconfigured legitimate: spoofers passing SPF for their own domain look exactly like an unaligned real service. This errs on the cautious side for the advisor (it makes the domain look less ready).

Rollout advisor: **6 of 6** verdicts match the scenario each domain was generated for (all five scenarios covered: broken and almost-ready `p=none`, clean and stuck `pct=25`, clean full quarantine).

## Standards checked

- **RFC 7489** (DMARC, March 2015), read for the Appendix C XML schema, identifier alignment (section 3.1) and organizational domain determination (section 3.2): https://www.rfc-editor.org/rfc/rfc7489.html
- **RFC 7489 has been replaced.** RFC 9989 (DMARC, Proposed Standard, May 2026) states that it obsoletes RFCs 7489 and 9091, with aggregate reporting moved to RFC 9990 and failure reporting to RFC 9991: https://www.rfc-editor.org/info/rfc9989 and https://www.rfc-editor.org/rfc/rfc9989.html
- What that means here, from reading RFC 9989 and RFC 9990 (https://www.rfc-editor.org/rfc/rfc9990.html):
  - RFC 9990 reports use the `urn:ietf:params:xml:ns:dmarc-2.0` namespace and add `np`, `testing`, `discovery_method` (`psl` or `treewalk`), a `pass` disposition and the `policy_test_mode` reason; `pct` is gone. dmarc-lens parses both flavors through one namespace-agnostic path and labels each report with its schema.
  - RFC 9989 keeps relaxed and strict alignment but finds the organizational domain with a **DNS tree walk** instead of a public suffix list. A tree walk needs live DNS, which this tool will not do, so it keeps the RFC 7489 PSL method. Results can differ from a DMARCbis receiver for domains that publish `psd=` tags or sit under suffixes missing from the list.
  - RFC 9989 removed `pct` and added `t=y` test mode. The advisor still offers the `pct=25` rung for receivers that follow RFC 7489 and says that DMARCbis receivers use `t=y` instead.
- Public Suffix List format and license (MPL 2.0) checked against https://publicsuffix.org/list/public_suffix_list.dat; every rule in the bundled subset was confirmed present there.

## Limits

- Classes are heuristics. Aggregate reports carry no message content, no ARC headers and no hostnames, so forwarding versus an ESP, or a spoofer with its own SPF versus a misconfigured service, cannot be told apart reliably. Use the evidence column to check.
- The bundled public suffix list is a subset. Domains under suffixes it lacks can get the wrong organizational domain; use `--psl` with the full list.
- Netblock grouping is coarse: forwarders and spoofers in the same /24 share a row (the sender table shows the class mix). A sender map fixes that for sources you know.
- Report days are the UTC date of each report's `begin` time; reports spanning several days are not split.
- The advisor's thresholds are fixed judgment calls, not values from any standard.
- Generated data and the eval are synthetic only.

## Development

```
py -3.14 -m pytest -q -p no:warnings -p no:anyio
py -3.14 -m ruff check .
```

Tests write only to pytest's `tmp_path`. CI runs ruff, pytest and an eval smoke run on Ubuntu and Windows with Python 3.11 and 3.14.

## License

MIT. See [LICENSE](LICENSE).
