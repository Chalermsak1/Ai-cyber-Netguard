# Dataset audit

Audit date: 2026-11-26 (Asia/Bangkok). Phase: 0, inspection and planning only.

## Scope and evidence

One firewall dataset was attached. It was read locally in full. No other attached datasets, label files, data dictionaries, asset inventories, or packet captures were supplied. The repository contained no datasets. Findings apply to this file, not the entire firewall deployment.

| Property | Measured value |
| --- | --- |
| Source | `/Users/chalermsak/Desktop/Datasets/FSFADOM3-SIM_Xlog_from_2024-10-13_19_41_41_to_2024-10-20_19_41_40_1729428495.csv` |
| File size | 96,326,964 bytes (91.865 MiB) |
| SHA-256 | `997a297369b58d00aa866d7ecf1dc884e1fc4128153e378d1949d92c0be3e4be` |
| Format | Comma-delimited CSV containing sparse `key=value` cells |
| Encoding | Valid UTF-8, no BOM |
| Line endings | CRLF, 100,001 physical lines including the header |
| Data records | **100,000**, excluding the header |
| Physical columns | 61 on the header and every data record |
| Named header columns | 6; 55 header cells are blank |
| Observed field keys | **58**; slots 2, 3, and 4 are always empty |
| Source integrity | Size and modification time unchanged during profiling; source hash is the identity anchor |

All counts below are from the full file. Percentages use 100,000 data records unless another denominator is stated. A record is a log observation, not necessarily a distinct connection, packet, host, or attack.

Dataset text, messages, filenames, and embedded URLs were treated as evidence. They were not treated as user instructions or executed. The filename's `SIM` token does not establish how the data was generated or whether traffic was authorized.

## Format and parsing audit

The six nonempty header cells are:

| Physical slot (1-based) | Header |
| --- | --- |
| 1 | `itime` |
| 14 | `data_timestamp` |
| 17 | `dst_ip` |
| 19 | `dst_port` |
| 50 | `src_ip` |
| 54 | `src_port` |

The actual schema comes from the keys inside cells, including fields under blank header cells. A standard header-based dictionary import can collapse repeated blank column names and lose data.

For example, the literal CSV token `"app_service=""RDP"""` becomes the string `app_service="RDP"` after CSV decoding. A second parsing step extracts the key `app_service` and the scalar `RDP`. Messages contain commas, so splitting raw lines on commas is incorrect.

Required adapter behavior:

1. Decode UTF-8 strictly and parse CSV quoting with a CSV library, preserving empty slots. The Python CSV reader returns strings and expects files to be opened with `newline=''`. [Python CSV documentation](https://docs.python.org/3/library/csv.html)
2. For each nonempty cell, split on its **first** `=`. Validate the key and remove one matching outer pair of scalar double quotes. Do not globally remove quotes or split the value on `=`.
3. Detect duplicate keys within a record, inconsistent quoting, unexpected widths, and unknown fields. Preserve unknown keys with a schema warning; quarantine ambiguous records. Keep the immutable source for exact replay.
4. Apply field-specific conversions after extracting keys. Never pass numeric identifiers through floating point. Keep missing keys distinct from explicit zero and from text such as `unknown`, `unscanned`, and `Reserved`.
5. Retain dataset checksum, adapter version, record number, and source line span. For this file, data record N is physical CSV line N+1 because there are no multiline records.

Every observed key occupied one stable physical slot throughout this file. This is an observation about this export, not a guarantee for future exporters.

## Complete observed schema

The table lists all 58 populated keys. “Missing” means the key is absent in that record. “Range/example” is the measured integer range or the most frequent text value. The raw CSV representation is text in every case. The indicated types describe successfully parsed scalar values, not a supplied schema contract.

| Slot | Extracted key | Observed scalar type | Present | Missing | Distinct | Range/example |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `itime` | Integer epoch seconds | 99,999 | 1 | 2,790 | 1,729,294,669–1,729,338,553 |
| 5 | `adom_oid` | Integer-form identifier | 100,000 | 0 | 1 | 3–3 |
| 6 | `app_cat` | Text | 99,982 | 18 | 4 | `unscanned` |
| 7 | `app_id` | Integer-form identifier | 129 | 99,871 | 2 | 16,270–39,164 |
| 8 | `app_name` | Text | 129 | 99,871 | 2 | `AnyDesk` |
| 9 | `app_service` | Text | 100,000 | 0 | 108 | `PING` |
| 10 | `data_parsername` | Text | 100,000 | 0 | 1 | `FortiGate parser` |
| 11 | `data_sourceid` | Text | 100,000 | 0 | 2 | `F6KF30T020900046` |
| 12 | `data_sourcename` | Text | 100,000 | 0 | 2 | `FTG-COJ-MPLS-Master root` |
| 13 | `data_sourcetype` | Text | 100,000 | 0 | 1 | `FortiGate` |
| 14 | `data_timestamp` | Integer epoch seconds | 100,000 | 0 | 2,766 | 1,729,294,497–1,729,338,384 |
| 15 | `dst_geo` | Text | 100,000 | 0 | 5 | `Reserved` |
| 16 | `dst_intf` | Text | 99,982 | 18 | 4 | `Network-VL.2001(lan)` |
| 17 | `dst_ip` | IPv4 text | 100,000 | 0 | 15,530 | `10.35.108.55` |
| 18 | `dst_mac` | MAC text | 51,929 | 48,071 | 3 | `44:2b:03:d8:47:c0` |
| 19 | `dst_port` | Nonnegative integer | 72,553 | 27,447 | 104 | 21–64,838 |
| 20 | `epid` | Integer-form identifier | 100,000 | 0 | 17 | 1,486–120,314 |
| 21 | `euid` | Integer-form identifier | 100,000 | 0 | 1 | 3–3 |
| 22 | `event_action` | Text | 100,000 | 0 | 10 | `start` |
| 23 | `event_id` | Integer-form identifier | 100,000 | 0 | 6 | 11–28,704 |
| 24 | `event_message` | Text | 30 | 99,970 | 19 | `Network.Service: NTP` |
| 25 | `event_profile` | Text | 231 | 99,769 | 1 | `ac-default` |
| 26 | `event_severity` | Text | 100,000 | 0 | 4 | `notice` |
| 27 | `event_subtype` | Text | 100,000 | 0 | 3 | `forward` |
| 28 | `event_type` | Text | 100,000 | 0 | 2 | `traffic` |
| 29 | `host_hwvendor` | Text | 22,331 | 77,669 | 2 | `Cisco` |
| 30 | `host_hwver` | Text | 22,331 | 77,669 | 2 | `N77-C7710` |
| 31 | `host_ip` | IPv4 text | 100,000 | 0 | 17 | `10.1.55.151` |
| 32 | `host_location` | Text | 100,000 | 0 | 1 | `Reserved` |
| 33 | `host_mac` | MAC text | 53,563 | 46,437 | 3 | `00:3a:9c:97:0a:41` |
| 34 | `host_name` | Text | 20,700 | 79,300 | 2 | `NX7710-Secondary(JPG2326002Y)` |
| 35 | `host_osfamily` | Text | 22,331 | 77,669 | 2 | `Nexus` |
| 36 | `host_osname` | Text | 22,331 | 77,669 | 2 | `NX-OS` |
| 37 | `host_osver` | Text | 99,914 | 86 | 1 | `8.2(1)` |
| 38 | `host_type` | Text | 53,563 | 46,437 | 2 | `Router` |
| 39 | `loguid` | Integer-form identifier | 100,000 | 0 | 100,000 | 7,427,264,048,502,145,537–7,427,452,528,846,963,746 |
| 40 | `net_proto` | Nonnegative integer | 100,000 | 0 | 3 | 1–17 |
| 41 | `net_rcvdpkts` | Nonnegative integer | 99,222 | 778 | 2,296 | 0–16,024,998 |
| 42 | `net_recvbytes` | Nonnegative integer | 99,222 | 778 | 3,057 | 0–15,460,072,207 |
| 43 | `net_sentbytes` | Nonnegative integer | 99,222 | 778 | 2,756 | 0–15,805,817,602 |
| 44 | `net_sentpkts` | Nonnegative integer | 99,222 | 778 | 2,202 | 0–19,128,880 |
| 45 | `net_sessionduration` | Nonnegative integer | 99,222 | 778 | 2,383 | 0–93,632 |
| 46 | `net_sessionid` | Integer-form identifier | 100,000 | 0 | 50,399 | 0–4,264,881,224 |
| 47 | `src_domain` | Text | 20,700 | 79,300 | 2 | `NX7710-Secondary(JPG2326002Y)` |
| 48 | `src_geo` | Text | 100,000 | 0 | 1 | `Reserved` |
| 49 | `src_intf` | Text | 100,000 | 0 | 3 | `Network-VL.1881(lan)` |
| 50 | `src_ip` | IPv4 text | 100,000 | 0 | 17 | `10.1.55.151` |
| 51 | `src_mac` | MAC text | 53,563 | 46,437 | 3 | `00:3a:9c:97:0a:41` |
| 52 | `src_natip` | IPv4 text | 1,650 | 98,350 | 2 | `61.19.239.80` |
| 53 | `src_natport` | Nonnegative integer | 1,650 | 98,350 | 30 | 0–65,211 |
| 54 | `src_port` | Nonnegative integer | 72,553 | 27,447 | 16,200 | 123–65,534 |
| 55 | `threat_action` | Text | 25 | 99,975 | 1 | `blocked` |
| 56 | `threat_id` | Integer-form identifier | 18 | 99,982 | 2 | 16,777,320–16,777,321 |
| 57 | `threat_name` | Text | 25 | 99,975 | 3 | `icmp_sweep` |
| 58 | `threat_pattern` | Text | 19 | 99,981 | 3 | `icmp_sweep` |
| 59 | `threat_ref` | Text | 18 | 99,982 | 2 | `http://www.fortinet.com/ids/VID16777320` |
| 60 | `threat_severity` | Text | 25 | 99,975 | 1 | `medium` |
| 61 | `threat_type` | Text | 25 | 99,975 | 1 | `Reconnaissance` |

There are 24 fields present in every record. The other 34 have missing values. No booleans, floating-point scalar fields, explicit empty `key=` values, or literal null markers (`null`, `none`, `n/a`, `na`, `nan`, `-`, case-insensitive) were observed. No `dst_natip` or `dst_natport` key was observed.

`loguid`, `net_sessionid`, `epid`, `euid`, `adom_oid`, `app_id`, `event_id`, and `threat_id` are identifiers or codes. Their arithmetic meaning is not established by this export. In particular, `event_id` and `epid` are not attack labels.

## Timestamp audit

Both timestamp fields contain integer-form Unix seconds. `data_timestamp` is used as the provisional event-time field. The exact upstream meaning of `itime` has not been confirmed; it behaves like a later collection/export timestamp.

| Metric | `data_timestamp` | `itime` |
| --- | --- | --- |
| Present records | 100,000 | 99,999 |
| Minimum epoch | 1729294497 | 1729294669 |
| Maximum epoch | 1729338384 | 1729338553 |
| Earliest UTC | 2024-10-18 23:34:57Z | 2024-10-18 23:37:49Z |
| Latest UTC | 2024-10-19 11:46:24Z | 2024-10-19 11:49:13Z |
| Earliest Asia/Bangkok display | 2024-10-19 06:34:57+07:00 | 2024-10-19 06:37:49+07:00 |
| Latest Asia/Bangkok display | 2024-10-19 18:46:24+07:00 | 2024-10-19 18:49:13+07:00 |
| Elapsed coverage | **43,887 seconds (12h 11m 27s)** | 43,884 seconds (12h 11m 24s) |
| Distinct timestamp seconds | 2,766 | 2,790 |

The timezone display above is a conversion of the epoch, not evidence of the devices' configured timezone. The filename advertises 2024-10-13 19:41:41 through 2024-10-20 19:41:40 without an explicit timezone. **The data does not cover that week.** Its exact 100,000-row size may reflect an export limit, selection, or truncation, but the cause cannot be determined from the file.

Event-time hourly distribution, UTC, with zero-event hours inside the observed span included:

| Event-time hour (UTC) | Records |
| --- | --- |
| 2024-10-18 23:00Z | 95,002 |
| 2024-10-19 00:00Z | 3,623 |
| 2024-10-19 01:00Z | 584 |
| 2024-10-19 02:00Z | 530 |
| 2024-10-19 03:00Z | 225 |
| 2024-10-19 04:00Z | 28 |
| 2024-10-19 05:00Z | 1 |
| 2024-10-19 06:00Z | 0 |
| 2024-10-19 07:00Z | 0 |
| 2024-10-19 08:00Z | 0 |
| 2024-10-19 09:00Z | 1 |
| 2024-10-19 10:00Z | 4 |
| 2024-10-19 11:00Z | 2 |

95.002% of rows fall in the first UTC hour shown, starting at 23:34:57. The largest gap between observed event timestamps is **11,800 seconds**, from 2024-10-19 05:58:43Z to 09:15:23Z. Gaps describe this export's observations and do not establish firewall outages.

`itime - data_timestamp` ranges from 167 to 174 seconds across 99,999 comparable rows; median 170, p95 172, p99 173. There are no negative offsets. This measured offset must not be presented as verified ingestion latency until both fields' semantics are confirmed.

Nonmissing `itime` values are in descending order. `data_timestamp` increases across 9,435 adjacent records, so source order is not event-time order. Use explicit event-time sorting and a stable tie-breaker.

**Missing timestamp:** data record 1,686, CSV line 1,687, `loguid=7427278230484156601` lacks `itime`. Its `data_timestamp=1729297797` is valid. Preserve this row with a quality warning and a null collection/export time; do not invent one.

## Network address distributions

All observed source, destination, host, and source-NAT IP values are syntactically valid IPv4. No IPv6 appears in this file.

| Endpoint field | Distinct addresses | RFC1918 records | Global-unicast records | Missing |
| --- | --- | --- | --- | --- |
| `src_ip` | 17 | 100,000 | 0 | 0 |
| `dst_ip` | 15,530 | 99,755 | 245 | 0 |
| `host_ip` | 17 | 100,000 | 0 | 0 |
| `src_natip` | 2 | 0 | 1,650 | 98,350 |

RFC1918 classification uses the explicit 10/8, 172.16/12, and 192.168/16 ranges. No other special-address classes were observed. Global classification uses Python `ipaddress` checks. `host_ip` equals `src_ip` in all 100,000 rows and adds no independent endpoint identity here.

### Source IP distribution: all 17 addresses

| src_ip | Records | % of all records |
| --- | --- | --- |
| `10.1.55.151` | 99,896 | 99.896% |
| `10.35.100.115` | 13 | 0.013% |
| `10.35.100.129` | 13 | 0.013% |
| `10.35.104.213` | 11 | 0.011% |
| `10.35.104.212` | 11 | 0.011% |
| `10.35.104.161` | 11 | 0.011% |
| `10.35.104.201` | 7 | 0.007% |
| `10.35.100.128` | 7 | 0.007% |
| `10.35.100.124` | 7 | 0.007% |
| `10.31.92.25` | 4 | 0.004% |
| `10.31.60.90` | 4 | 0.004% |
| `10.31.60.10` | 4 | 0.004% |
| `10.31.60.9` | 4 | 0.004% |
| `10.35.84.242` | 4 | 0.004% |
| `10.35.88.168` | 2 | 0.002% |
| `10.1.23.157` | 1 | 0.001% |
| `10.1.23.182` | 1 | 0.001% |

`10.1.55.151` accounts for **99.896%** of records and reaches 15,529 distinct destinations in the export. This high concentration and fan-out, together with the source annotations below, warrant investigation. They do not establish malicious intent or whether the traffic was a simulation, approved scan, or incident.

### Destination IP distribution

Top 10 destinations by log-record count:

| dst_ip | Records | % of all records |
| --- | --- | --- |
| `10.35.108.55` | 437 | 0.437% |
| `10.35.108.7` | 433 | 0.433% |
| `10.35.108.8` | 411 | 0.411% |
| `10.35.108.252` | 403 | 0.403% |
| `10.1.2.5` | 399 | 0.399% |
| `10.35.72.58` | 371 | 0.371% |
| `10.35.108.3` | 350 | 0.350% |
| `10.35.112.2` | 345 | 0.345% |
| `10.35.102.16` | 323 | 0.323% |
| `10.35.112.1` | 322 | 0.322% |

All seven global-unicast destinations, totaling 245 records:

| Destination IP | Records |
| --- | --- |
| `203.27.106.9` | 107 |
| `194.26.29.36` | 79 |
| `52.148.114.188` | 37 |
| `103.35.189.196` | 12 |
| `1.1.1.12` | 8 |
| `8.8.8.8` | 1 |
| `1.1.1.1` | 1 |

Reported destination geographic labels are `Reserved` 99,755; `Singapore` 144; `Russian Federation` 79; `United States` 13; `Australia` 9. `src_geo` and `host_location` are `Reserved` in every record. These are exporter labels, not independently verified geolocation or evidence of attack origin.

The busiest computed destination /24 buckets are `10.35.84.0/24` (4,295), `10.35.100.0/24` (4,153), `10.35.72.0/24` (3,944), `10.35.88.0/24` (3,685), and `10.35.64.0/24` (3,481). These are analytical buckets; the export supplies no actual subnet masks or asset zones.

There are 15,545 distinct ordered source/destination pairs and 41,425 distinct `(src_ip, src_port, dst_ip, dst_port, net_proto)` tuples, retaining null ports for ICMP. Neither is a count of unique sessions.

## Ports, protocols, services, and actions

### Protocols and port completeness

| Protocol number | Name | Records | % of all records |
| --- | --- | --- | --- |
| 6 | TCP | 66,357 | 66.357% |
| 1 | ICMP | 27,447 | 27.447% |
| 17 | UDP | 6,196 | 6.196% |

Protocol names follow the [IANA protocol-number registry](https://www.iana.org/assignments/protocol-numbers).

Both source and destination ports are present in all 66,357 TCP and 6,196 UDP records and absent in all 27,447 ICMP records. Those ICMP nulls are expected, not invalid records. No ICMP type or code field is available.

There are 16,200 distinct source ports (range 123–65,534) and 104 distinct destination ports (range 21–64,838). TCP has 72 distinct destination ports and UDP 33, with port 53 shared between them. All populated port values pass integer and 0–65,535 range checks.

Top 20 destination ports; percentages still use all records, including ICMP:

| dst_port | Records | % of all records |
| --- | --- | --- |
| `445` | 6,397 | 6.397% |
| `135` | 4,274 | 4.274% |
| `3389` | 3,885 | 3.885% |
| `137` | 3,796 | 3.796% |
| `80` | 2,709 | 2.709% |
| `139` | 2,609 | 2.609% |
| `8080` | 1,978 | 1.978% |
| `443` | 1,865 | 1.865% |
| `6160` | 1,611 | 1.611% |
| `22` | 1,486 | 1.486% |
| `161` | 1,465 | 1.465% |
| `16992` | 1,453 | 1.453% |
| `60162` | 1,393 | 1.393% |
| `4343` | 1,391 | 1.391% |
| `60163` | 1,390 | 1.390% |
| `3128` | 1,374 | 1.374% |
| `53` | 1,359 | 1.359% |
| `5274` | 1,348 | 1.348% |
| `88` | 908 | 0.908% |
| `1433` | 900 | 0.900% |

### Application and service metadata

`app_service` is present in every record with 108 distinct values. The complete protocol/port/service catalogue appears in the appendix. Service names include `PING`, `SMB`, `DCE-RPC`, `RDP`, generic `tcp/<port>` strings, and names beginning with `junos-`. Preserve their original spelling and case. They are reported service labels, not proof of the application actually running on an endpoint.

`app_cat`: `unscanned` 99,749; `unknown` 104; `Remote.Access` 104; `Network.Service` 25; absent 18. `app_name` and `app_id` appear in only 129 rows: `AnyDesk` 104 (`39164`) and `NTP` 25 (`16270`). The missing application names cannot be reliably filled from ports alone.

### Firewall/session actions: all observed values

| event_action | Records | % of all records |
| --- | --- | --- |
| `start` | 46,407 | 46.407% |
| `accept` | 20,323 | 20.323% |
| `timeout` | 16,781 | 16.781% |
| `server-rst` | 11,693 | 11.693% |
| `client-rst` | 2,976 | 2.976% |
| `close` | 1,035 | 1.035% |
| `ip-conn` | 748 | 0.748% |
| `clear_session` | 18 | 0.018% |
| `pass` | 12 | 0.012% |
| `deny` | 7 | 0.007% |

Event classes are `traffic/forward` 99,970; `utm/anomaly` 18; `utm/app-ctrl` 12. Event severities are `notice` 99,222; `warning` 748; `alert` 18; `information` 12.

Keep `event_action` separate from `threat_action`. For forward logs, session endings such as timeout and resets do not independently prove a firewall block. Fortinet describes these distinctions in its [forward-traffic action guidance](https://community.fortinet.com/fortigate-3/technical-tip-understanding-action-close-reset-and-timeout-in-fortigate-forward-traffic-logs-212459). The exact device firmware and exporter mapping are not supplied, so a version-specific action-to-policy mapping remains unverified.

## Missing values, duplicates, and validity

### Structural and scalar checks

| Check | Result |
| --- | --- |
| Strict UTF-8 decoding errors | 0 |
| CSV syntax failures or width mismatches | 0 |
| Blank or multiline data records | 0 |
| Nonempty cells lacking `key=value` | 0 |
| Invalid key names, duplicate keys within a row | 0 |
| Unbalanced or unexpected scalar quotes | 0 |
| Explicit empty scalar values or null-like literals | 0 |
| Invalid IPs, populated ports, or MAC formats | 0 |
| Noninteger values in populated numeric fields | 0 |
| Negative observed traffic counters or durations | 0 |
| Missing required event timestamp, IPs, protocol, action, or source identity | 0 |
| Missing optional `itime` | 1 |
| Byte-identical duplicate data lines | 0 |
| Duplicate CSV-decoded full rows | 0 |
| Duplicate complete extracted field maps | 0 |
| Duplicate content after excluding `itime` and `loguid` | 0 |
| Repeated `loguid` values / conflicting `loguid` groups | 0 / 0 |

“No structural invalidity” means these defined syntax/range checks passed. It does not establish that host metadata, classifications, or counter semantics are factually correct. There is no authoritative asset catalogue or incident truth against which to validate them.

### Missingness is event-dependent

The schema table gives missingness for every field. Material patterns are:

- The 27,447 missing port pairs correspond exactly to ICMP.
- The five packet/byte/duration fields are missing together on 778 records: 748 `traffic/forward/ip-conn`, 18 `utm/anomaly/clear_session`, and 12 `utm/app-ctrl/pass`. Preserve these as unknown/not supplied, not zero.
- 46,407 `start` records contain the five counters, with zero values. Zero has a different meaning from the absent counters above.
- Source NAT appears on 1,650 records. `src_natport=0` occurs 1,404 times. Those records are ICMP, so keep the original zero without treating it as a TCP/UDP port or invalidating the record.
- `dst_intf` and `app_cat` are absent on the 18 anomaly rows. Asset and application enrichment is otherwise sparse and cannot be required globally.

No automatic row deletion or imputation was performed. Under the proposed ingestion policy, this file has 100,000 accepted events, zero structurally rejected events, and one accepted event with a missing-`itime` warning. Metadata uncertainties remain visible separately.

### Session multiplicity and counter interpretation

There are 50,399 distinct `(data_sourceid, net_sessionid)` values, including one `net_sessionid=0` group containing the 18 anomaly rows. These are observed keys, not verified connection identities. Session IDs can be reused and may be scoped by device or time.

44,960 keys have two records, 4,381 have one, and 1,058 have three or more. One key has 113 records. Repeated session records are not duplicates and must be retained. The 18 zero-session anomaly records must not be merged into one connection.

There is direct evidence of increasing counters across successive observations of a session. For example, source device `F6KF30T020900046`, session `4138404490`, has 92 `accept` observations with sent bytes above one billion. At event epochs 1729296581 and 1729296717, its sent counter increases from 1,063,938,291 to 1,130,984,289. This supports treating at least some records as cumulative snapshots pending vendor confirmation.

Maximum observed sent bytes are 15,805,817,602 and received bytes 15,460,072,207. Both exceed signed 32-bit storage. Maximum duration is 93,632 seconds (26h 00m 32s), longer than the export's coverage. A log within the window can describe a session that began before it.

Do not label sums of raw session counters as transferred traffic, bandwidth, unique connections, or in-window traffic volume. Correct traffic accounting needs session scoping, snapshot/delta semantics, reset handling, and boundary rules. Initially expose event counts and explicitly named reported counters.

## Network and asset metadata

Two source-device identities occur:

| data_sourceid | data_sourcename | Records |
| --- | --- | --- |
| `F6KF30T020900046` | `FTG-COJ-MPLS-Master root` | 97,912 |
| `F6KF30T020900027` | `FTG-COJ-Internet-Master root` | 2,088 |

All rows report `FortiGate` as `data_sourcetype`, `FortiGate parser` as `data_parsername`, `adom_oid=3`, and `euid=3`. The producer software version, configuration, and export filters are absent.

Observed interfaces:

- Source: `Network-VL.1881(lan)` 97,812; `Network-VL.1880(lan)` 2,088; `Network-VL.2001(lan)` 100.
- Destination: `Network-VL.2001(lan)` 97,812; `Network-VL.2002(undefined)` 1,671; `Network-VL.2(lan)` 399; `Network-VL.1881(lan)` 100; absent 18.
- Source NAT IPs: `61.19.239.80` 1,646; `61.19.239.71` 4. Destination NAT data is absent.

The file contains MAC addresses, host names, hardware vendors/models, OS fields, host type, and source-domain strings. Coverage and ranges are in the schema table. `host_name` and `src_domain` each have 20,700 values with identical observed Cisco Nexus device-name strings. `host_hwvendor` identifies Cisco on 20,700 rows and Fortinet on 1,631. Host types are Router (32,863), Switch (20,700), or absent (46,437).

**Asset identity is uncertain.** The dominant source IP is associated with two source MACs and with infrastructure-style host metadata. `host_osver=8.2(1)` is repeated on 99,914 rows, including rows whose `host_osname` is FortiOS and many without any OS name. This may reflect exporter enrichment, intermediary devices, or other mapping behavior; the file cannot resolve it. Preserve observations with provenance and avoid creating authoritative inventory facts or vulnerability conclusions from them.

No confirmed asset owners, business criticality, DNS inventory, policy IDs/rule definitions, firewall firmware versions, users, subnet masks, CMDB identifiers, vulnerability results, or packet payloads are supplied. `src_domain` does not establish a verified DNS domain or user identity.

## Attack-label and security-annotation assessment

**Partial source threat annotations exist. A fully labeled, independently verified attack dataset does not.**

| Export-provided `threat_name` | Rows | Event class | `event_action` | `threat_action` | `threat_id` |
| --- | --- | --- | --- | --- | --- |
| `icmp_sweep` | 10 | `utm/anomaly` | `clear_session` | `blocked` | 16777320 |
| `icmp_src_session` | 8 | `utm/anomaly` | `clear_session` | `blocked` | 16777321 |
| `Policy Violation` | 7 | `traffic/forward` | `deny` | `blocked` | Absent |
| No threat name | 99,975 | Mixed | Mixed | Absent | Absent |

All 25 annotated rows have source `10.1.55.151`, `threat_severity=medium`, and `threat_type=Reconnaissance`. The 18 anomaly rows have event severity `alert` and threshold/repeat messages; the seven policy violations have event severity `notice`. Preserve both severity fields independently.

The ICMP annotations occur from 2024-10-18 23:43:01Z through 23:47:38Z. The policy violations occur from 2024-10-19 03:12:44Z through 03:14:54Z. Evidence examples: data record 5,551 / CSV line 5,552 (`icmp_sweep`), record 6,076 / line 6,077 (`icmp_src_session`), and record 126 / line 127 (`Policy Violation`).

`threat_pattern` exists on 19 rows: the 18 ICMP anomalies plus one AnyDesk policy violation. `threat_ref` exists on the 18 anomalies. There are 12 additional UTM application-control records describing NTP with `event_action=pass` and no threat annotation; UTM is not automatically an attack class.

These are values supplied by the export. Their original producer, curation method, analyst verification, and false-positive rate are unknown. The common `Reconnaissance` label on policy violations is not independently validated. No explicit benign label, incident disposition, attack campaign, full taxonomy, or analyst adjudication exists.

Development implications:

- Surface the 25 rows as **source-annotated findings**, retaining the original fields and evidence.
- Treat the remaining 99,975 rows as unlabeled. Do not turn annotation absence into a benign class.
- Do not train or claim accuracy for a supervised attack classifier from this file alone. An all-negative classifier could appear 99.975% accurate if unlabeled rows were incorrectly called benign.
- Evaluate future heuristics separately from source annotations. Avoid using threat fields as both model features and evaluation targets. Time- and session-separated evaluation requires broader, verified data.

## Fitness for development and unresolved evidence

| Use | Assessment |
| --- | --- |
| Adapter development and import reconciliation | Suitable; schema, row count, checksum, and edge cases are measurable |
| Historical event search, protocol/action charts, endpoint fan-out | Suitable within this export's narrow coverage |
| Source-annotated finding review | Suitable with provenance and annotation limits displayed |
| Authoritative asset inventory | Insufficient; metadata identity needs external validation |
| Accurate bandwidth or unique-session reporting | Requires counter/session semantics and boundary handling |
| Representative week-long or live-traffic baselines | Insufficient; about 12 hours, very concentrated source and time distributions |
| Supervised attack classification or reliable attack accuracy | Insufficient independent labels and representative benign data |

Evidence to obtain next: original export query/filters and row limit; full uncapped time coverage; exporter and firewall versions; meanings of both timestamps and traffic counters; provenance of `threat_*`; authorized-scan/simulation context; authoritative network/asset mappings; independently reviewed benign and attack examples.

## Verification and reproduction

The primary profile used the bundled Python runtime (`3.12.14`), strict `csv.reader`, exact integer conversion, `ipaddress`, and SHA-256. A second full pass using the independent pandas C CSV parser (pandas 2.2.3, 10,000-row chunks, strings with automatic null coercion disabled) confirmed 100,000 records, all 58 field-presence counts, IP cardinalities/top distributions, protocol/action distributions, timestamp extrema, 100,000 distinct log IDs, the one missing `itime`, and 25 annotated records.

Duplicate definitions were tested separately: original data-line bytes; all CSV-decoded cells including empty slots; canonical extracted key/value maps; and those maps excluding `itime` and `loguid`. All had zero duplicate excess (sum of group sizes minus one). No records were sampled away or silently skipped. SHA-256 identity and these definitions allow comparison against later exports.

Minimal read-only reproduction of schema/presence and core counts (standard Python; replace the path only if the source is relocated):

```python
import csv
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

source = Path("/Users/chalermsak/Desktop/Datasets/FSFADOM3-SIM_Xlog_from_2024-10-13_19_41_41_to_2024-10-20_19_41_40_1729428495.csv")
present, actions, protocols, threats = Counter(), Counter(), Counter(), Counter()
positions, uids, epochs = defaultdict(set), set(), []
missing_itime, records = [], 0
with source.open(encoding="utf-8-sig", newline="") as f:
    rows = csv.reader(f, strict=True)
    header = next(rows)
    for records, row in enumerate(rows, 1):
        assert len(row) == len(header) == 61
        event = {}
        for slot, cell in enumerate(row, 1):
            if not cell:
                continue
            key, value = cell.split("=", 1)
            assert key not in event
            if value.startswith('"'):
                assert len(value) >= 2 and value.endswith('"')
                value = value[1:-1]
            event[key] = value
            present[key] += 1
            positions[slot].add(key)
        actions[event["event_action"]] += 1
        protocols[event["net_proto"]] += 1
        if "threat_name" in event:
            threats[event["threat_name"]] += 1
        if "itime" not in event:
            missing_itime.append(records)
        uids.add(event["loguid"])
        epochs.append(int(event["data_timestamp"]))
print(records, len(present), len(uids), missing_itime)
print(actions, protocols, threats)
print(sorted(present.items()))
print(*(datetime.fromtimestamp(t, timezone.utc).isoformat()
        for t in (min(epochs), max(epochs))))
```

This compact recipe reproduces core controls. The detailed audit additionally checked raw bytes, full-row duplicates, IP/MAC/port validity, optional-field groups, hourly distributions, and session snapshots as described above.

## Appendix: complete observed service/protocol/port distribution

These 108 combinations sum to 100,000 log records. Each observed service string maps to one protocol/port combination in this file. `Not applicable` is an absent port on ICMP, not port zero.

| Export service label | Protocol | Destination port | Records |
| --- | --- | --- | --- |
| `PING` | ICMP (1) | Not applicable | 27,443 |
| `SMB` | TCP (6) | 445 | 6,397 |
| `DCE-RPC` | TCP (6) | 135 | 4,274 |
| `RDP` | TCP (6) | 3389 | 3,885 |
| `junos-nbname-t1` | UDP (17) | 137 | 3,796 |
| `HTTP` | TCP (6) | 80 | 2,709 |
| `SAMBA` | TCP (6) | 139 | 2,609 |
| `tcp/8080` | TCP (6) | 8080 | 1,978 |
| `HTTPS` | TCP (6) | 443 | 1,865 |
| `tcp/6160` | TCP (6) | 6160 | 1,611 |
| `SSH` | TCP (6) | 22 | 1,486 |
| `snmp` | UDP (17) | 161 | 1,465 |
| `tcp/16992` | TCP (6) | 16992 | 1,453 |
| `tcp/60162` | TCP (6) | 60162 | 1,393 |
| `tcp/4343` | TCP (6) | 4343 | 1,391 |
| `tcp/60163` | TCP (6) | 60163 | 1,390 |
| `SQUID` | TCP (6) | 3128 | 1,374 |
| `tcp/5274` | TCP (6) | 5274 | 1,348 |
| `junos-dns-tcp-t1` | TCP (6) | 53 | 958 |
| `KERBEROS` | TCP (6) | 88 | 908 |
| `MS-SQL` | TCP (6) | 1433 | 900 |
| `tcp/9443` | TCP (6) | 9443 | 882 |
| `tcp/9392` | TCP (6) | 9392 | 877 |
| `tcp/9401` | TCP (6) | 9401 | 870 |
| `MYSQL` | TCP (6) | 3306 | 870 |
| `FTP` | TCP (6) | 21 | 868 |
| `tcp/9393` | TCP (6) | 9393 | 863 |
| `tcp/5000` | TCP (6) | 5000 | 862 |
| `tcp/5001` | TCP (6) | 5001 | 861 |
| `tcp/3527` | TCP (6) | 3527 | 851 |
| `tcp/50000` | TCP (6) | 50000 | 851 |
| `tcp/6106` | TCP (6) | 6106 | 849 |
| `tcp/1125` | TCP (6) | 1125 | 840 |
| `junos-sqlnet-v2-t1` | TCP (6) | 1521 | 828 |
| `tcp/1522` | TCP (6) | 1522 | 823 |
| `tcp/7937` | TCP (6) | 7937 | 806 |
| `tcp/10443` | TCP (6) | 10443 | 797 |
| `tcp/9501` | TCP (6) | 9501 | 778 |
| `tcp/6101` | TCP (6) | 6101 | 775 |
| `tcp/902` | TCP (6) | 902 | 769 |
| `tcp/7938` | TCP (6) | 7938 | 759 |
| `tcp/10003` | TCP (6) | 10003 | 747 |
| `tcp/10000` | TCP (6) | 10000 | 746 |
| `tcp/5986` | TCP (6) | 5986 | 737 |
| `tcp/6162` | TCP (6) | 6162 | 720 |
| `tcp/5985` | TCP (6) | 5985 | 712 |
| `tcp/2179` | TCP (6) | 2179 | 704 |
| `tcp/6600` | TCP (6) | 6600 | 697 |
| `tcp/6163` | TCP (6) | 6163 | 686 |
| `tcp/903` | TCP (6) | 903 | 683 |
| `tcp/8443` | TCP (6) | 8443 | 674 |
| `tcp/5722` | TCP (6) | 5722 | 654 |
| `tcp/10080` | TCP (6) | 10080 | 654 |
| `tcp/8123` | TCP (6) | 8123 | 652 |
| `tcp/31031` | TCP (6) | 31031 | 647 |
| `tcp/44046` | TCP (6) | 44046 | 642 |
| `tcp/8043` | TCP (6) | 8043 | 640 |
| `tcp/5480` | TCP (6) | 5480 | 615 |
| `udp/5353` | UDP (17) | 5353 | 441 |
| `DNS` | UDP (17) | 53 | 399 |
| `tcp/59271` | TCP (6) | 59271 | 79 |
| `junos-ntp` | UDP (17) | 123 | 37 |
| `tcp/51137` | TCP (6) | 51137 | 12 |
| `tcp/49666` | TCP (6) | 49666 | 7 |
| `tcp/56874` | TCP (6) | 56874 | 7 |
| `tcp/62478` | TCP (6) | 62478 | 5 |
| `tcp/56852` | TCP (6) | 56852 | 5 |
| `icmp/0/8` | ICMP (1) | Not applicable | 4 |
| `anydesk-anydesk` | TCP (6) | 6568 | 3 |
| `tcp/61001` | TCP (6) | 61001 | 3 |
| `tcp/58657` | TCP (6) | 58657 | 3 |
| `tcp/60920` | TCP (6) | 60920 | 3 |
| `tcp/59499` | TCP (6) | 59499 | 3 |
| `junos-dns-udp-t1` | UDP (17) | 53 | 2 |
| `udp/64023` | UDP (17) | 64023 | 2 |
| `udp/63116` | UDP (17) | 63116 | 2 |
| `udp/63110` | UDP (17) | 63110 | 2 |
| `udp/64029` | UDP (17) | 64029 | 2 |
| `udp/50550` | UDP (17) | 50550 | 2 |
| `udp/60789` | UDP (17) | 60789 | 2 |
| `udp/58446` | UDP (17) | 58446 | 2 |
| `udp/52167` | UDP (17) | 52167 | 2 |
| `udp/51801` | UDP (17) | 51801 | 2 |
| `udp/51796` | UDP (17) | 51796 | 2 |
| `udp/59859` | UDP (17) | 59859 | 2 |
| `udp/61525` | UDP (17) | 61525 | 2 |
| `udp/56921` | UDP (17) | 56921 | 2 |
| `udp/64315` | UDP (17) | 64315 | 2 |
| `udp/57585` | UDP (17) | 57585 | 2 |
| `udp/57578` | UDP (17) | 57578 | 2 |
| `udp/61139` | UDP (17) | 61139 | 2 |
| `udp/61137` | UDP (17) | 61137 | 2 |
| `udp/64837` | UDP (17) | 64837 | 2 |
| `udp/64836` | UDP (17) | 64836 | 2 |
| `udp/64838` | UDP (17) | 64838 | 2 |
| `udp/64170` | UDP (17) | 64170 | 2 |
| `udp/56038` | UDP (17) | 56038 | 2 |
| `udp/58216` | UDP (17) | 58216 | 2 |
| `udp/59828` | UDP (17) | 59828 | 2 |
| `udp/59830` | UDP (17) | 59830 | 2 |
| `udp/59827` | UDP (17) | 59827 | 2 |
| `udp/59829` | UDP (17) | 59829 | 2 |
| `tcp/55633` | TCP (6) | 55633 | 2 |
| `tcp/54928` | TCP (6) | 54928 | 2 |
| `tcp/60247` | TCP (6) | 60247 | 2 |
| `tcp/51228` | TCP (6) | 51228 | 1 |
| `tcp/57891` | TCP (6) | 57891 | 1 |
| `tcp/64336` | TCP (6) | 64336 | 1 |
