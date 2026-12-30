# Overview and GeoIP

The **Overview** is the case at a glance: event, source, IP and user counts, the time range,
events per hour, and the top source IPs, users, binaries (`exe`), programs and sources, plus
severity. Click a row to open the Explorer already filtered on it.

![The Overview](../assets/shots/overview/overview.webp){ .shot }

## GeoIP

IPs are always tagged **internal** (RFC 1918, loopback, link-local) or **external** — no database
needed.

**Update GeoIP and Tor list** downloads the free **DB-IP Lite** databases once; from then on, offline,
public IPs also get their **country, ASN and ISP**, the top source IPs show **ASN · Org/ISP**
inline, and the Overview adds Top ISP and Top countries. On start, Longanizer refreshes them in the
background **only if they are missing or older than 30 days**, and stays silent without network.

Click any IP for its detail: first and last seen, authentication failures, a breakdown by source,
users and sample events, with **Open in Explorer**.

The same ASN · Org/ISP tags appear in the Explorer columns, the IOC extractor, the IOC sweep and
the Network tab.

## Tor exit nodes

The same button downloads the **[Tor Project's exit list](https://check.torproject.org/torbulkexitlist)**;
on start, Longanizer refreshes it in the background if it is missing or older than 24 hours. Offline, the
last copy is used.

Public IPs in the list get a **Tor** tag in the Overview, the IP detail, the IOC extractor, the IOC
sweep and the HTML report, and the Explorer has a **Tor** column. When the case has any, the
Overview lists them all under **Tor exit nodes**.

Past lists are not stored, only one line per IP with the **first and last list it was seen in**, so
nodes that are no longer active are still recognised if a previous update saw them.

!!! warning "A hint, not proof"
    The list is from the day it was downloaded, not from the date of the log. A tagged IP may not
    have been a Tor node back then, and **an IP without a tag is not ruled out**. To confirm an IP on
    a given date, use [ExoneraTor](https://metrics.torproject.org/exonerator.html).

## Report

**HTML report** opens the case report in a new tab and **Download report** saves it — see
[Marks and report](marks-report.md#report).
