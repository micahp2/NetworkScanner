# Discovery Network Scanning Module - Implementation Summary

## Overview

Asynchronous discovery monitors for local mDNS and SSDP traffic, with Matter / Bonjour service classification, broadcast storm detection, and a WinUI **Discovery** page for live inspection.

## Deliverables

### 1. Core (`Core/`)

| File | Role |
|---|---|
| `MDnsPacketMonitor.cs` | mDNS IPv4/IPv6 listener, DNS parse, Matter fabric IDs, storms |
| `SsdpPacketMonitor.cs` | SSDP / UPnP UDP 1900 listener + storms |
| `DiscoveryServiceClassifier.cs` | Service label mapping (Matter, HomeKit, AirPlay, Cast, …) |

**Features**:
- Multicast join (including per-interface when binding all NICs)
- 5-second sliding window; 15 pps storm threshold
- Shared enriched event args (`Protocol`, `ServiceLabel(s)`, `QueryName`, `Detail`)
- Thread-safe queues / dictionaries; graceful cancel/dispose

### 2. WinUI Discovery UI (`NetworkScanner.WinUIPrototype/Pages/MDnsPage.cs`)

- Nav item **Discovery** (cached page keeps monitor alive when switching views)
- Packet + storm tables with resizable/reorderable/sortable columns
- Storm sources grouped by IP; full event history on demand
- Protocol filter, top-bar search with highlight + Find next/prev
- CSV export; Deep Info / copy / shell context actions

### 3. Documentation

- `docs/MDNS_MONITOR_GUIDE.md` — architecture and API
- `Core/README_MDNS_MONITOR.md` — quick start

### 4. Examples / tests

- `examples/MDnsMonitorExample.cs`
- Optional console harness under `TestMDns/`

## Storm Detection

Rate is computed per source IP over a 5-second window. Events fire above **15 pps**. The WinUI UI groups repeated warnings into one row per IP.

## Performance Notes

- Quiet LAN: negligible CPU
- Busy announcement bursts: UI batches updates (~150 ms) to avoid ListView thrash

## Configuration

Storm threshold is a fixed default (15 pps) — sufficient for typical home/lab LANs. Protocol filter and search cover most triage without a threshold dial.
