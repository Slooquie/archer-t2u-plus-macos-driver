# Development notes

How the driver is put together, what was learned getting it to work, and how to measure changes. Written for someone who
wants to fix a bug, add an adapter, or build on it.

## Data flow

```
Wi-Fi network <-> RTL8821AU <-USB-> IOUSBHost (userspace) <-> 802.11 station + WPA2 <-> utun interface <-> macOS network stack
                                      library: Sources/RTL8821AU            service: rtlctl daemon
```

The library never needs root. Only the service does, to create the `utun` interface and its route.

## Source layout

| Path | What it does |
| --- | --- |
| `Sources/RTL8821AU/USBDevice.swift` | Thin IOUSBHost wrapper: vendor control requests, bulk pipes, queued asynchronous reads and writes. |
| `Chip.swift`, `EFuse.swift`, `Init.swift` | Power on, firmware download, configuration ROM, MAC/DMA/baseband/RF initialisation. Ported from FreeBSD `rtwn`. |
| `Channel.swift` | Band and channel switching at 20, 40 and 80 MHz. |
| `TX.swift`, `RX.swift` | TX power and descriptors; the receive stream (reassembly, descriptors, firmware reports). |
| `Calibration.swift` | IQ calibration through the firmware command. |
| `Dot11.swift`, `Frames.swift`, `DataFrames.swift` | Parsing and building 802.11 frames. |
| `Station.swift` | Find the AP, scan, authenticate, associate. |
| `Session.swift` | Four-way handshake, encrypted data path, Block Ack both ways, rate selection, aggregation, DHCP, the tunnel bridge. |
| `WPA2.swift`, `CCMP.swift`, `TKIP.swift` | Key derivation and handshake supplicant; AES-CCM; TKIP receive. |
| `HostNet.swift` | DHCP client, ARP, ICMP, as pure data-in/data-out code. |
| `RateControl.swift` | Rate tables and the rate controller. |
| `Tunnel.swift` | `utun` creation, addressing, routes. |
| `MiniTCP.swift`, `MiniTCPUpload.swift` | Small TCP receiver and sender used only by `rtlctl speedtest`. |
| `Sources/rtlctl/` | The CLI and the service (`Supervisor.swift` is the reconnecting loop, `Control.swift` the socket). |
| `Sources/DongleWiFi/` | The menu bar app (AppKit only, talks to the control socket). |
| `tools/` | Table generators, test suites, build scripts, mock daemon, measurement server. |

## Chip bring-up notes

- IOUSBHost works from a normal process as long as no kernel driver has claimed the device. Register access is vendor
  control transfers (`bRequest 0x05`).
- Firmware goes down in 4096 byte pages of 196 byte blocks. The configuration ROM tells which RF front end the board has;
  this board has an external 5 GHz power amplifier and LNA, so the matching variants of the baseband/AGC/RF tables are used.
- **The first channel set after initialisation is unreliable.** Some runs received nothing until the radio was retuned to a
  different channel, and register dumps of good and bad runs were identical. `primeRadio()` hops through four channels at the
  end of initialisation and then forgets the band, which made starts reliable (16 of 16).
- **Receive framing.** One 24 byte descriptor per frame, then `info` bytes of PHY status, then the frame; a frame may continue
  in the next USB transfer. Frames inside one transfer are padded to 8 bytes, but the last frame of a transfer is not. Carrying
  padding over into the next transfer misaligns every later transfer. Firmware-to-host reports use the same framing with the
  C2H flag (descriptor word 2, bit 28) set.
- **Transmit.** 40 byte descriptor with an XOR checksum over the first 32 bytes. Management and voice use bulk endpoint
  0x05, video 0x06, best effort 0x08. Flags used here: `DRVRATE` (rate in the descriptor), `SPE_RPT` (ask for a TX report),
  `DISDATAFB` (retries stay at the chosen rate), `AGGEN`/`MAX_AGG`/`AMPDU_DEN` (aggregation). HT and VHT rates carry a
  bandwidth code; legacy and management frames stay 20 MHz. An HT rate with an 80 MHz bandwidth code is not a valid frame.
- Firmware commands: media status (0x01) after association, IQ calibrate (0x45). Reports: TX report (0x03), IQ calibration
  finished (0x11).
- **DFS.** The driver never transmits on channels 52 to 144 before it has heard the access point's beacon there, and scans
  them passively.
- 2.4 GHz needs the AP's own rate set (including the CCK basic rates) in the association request, management frames at CCK 1
  Mbit/s, and group-addressed frames at a legacy OFDM rate. Some access points reject or mishandle anything else.

## 802.11 and security notes

- Open authentication, then association with an RSN element (CCMP pairwise, PSK, the AP's group cipher), HT and, at 80 MHz,
  VHT capabilities.
- **Advertise VHT only when operating at 80 MHz.** The VHT capabilities say the station can receive 80 MHz. Sending them while
  tuned to 40 MHz made the AP send 80 MHz frames that could not be heard; association, EAPOL and DHCP (basic rate, duplicated
  across 20 MHz channels) still worked, which made it look like a TCP bug. At 40 MHz the station joins as plain HT40.
- WPA2: PMK by PBKDF2, four-way handshake with a downgrade check against the beacon's RSN element, software CCMP. Replay
  checks run after Block Ack reordering, otherwise a retransmitted subframe looks like a replay, and use one counter per TID
  (plus one for non-QoS frames), since the AP numbers each TID's frames independently. For a TKIP group key, non-QoS and
  TID 0 share a counter because the Michael MIC treats both as priority 0.
- A-MSDUs are received and split into their subframes. One whose first destination address reads like an LLC/SNAP header is
  dropped: that is the shape of the A-MSDU injection attack (FragAttacks, CVE-2020-24588). The QoS Control field is read at its
  own offset, since HT Control follows it when the order bit is set.
- The HT and VHT capabilities advertise receive STBC (one stream), as Linux rtw88 does for this chip.
- TKIP is receive only, for networks whose group cipher is TKIP (a REV Control Hub does this). The Michael key is bytes 16
  to 23 of the group key. DHCP is asked for unicast replies on such networks, so joining does not depend on it.
- Block Ack, receiving: the AP's ADDBA request is accepted with a window of 64, frames are reordered per TID, and a hole that is
  not filled in 100 ms is given up on. A new ADDBA request or a DELBA for a TID first releases whatever that TID has buffered.
- Block Ack, sending: the station asks for an agreement for TID 0 once it has a key. Frames inside an agreement are retried up
  to 31 times, because a frame the chip abandons leaves a hole the AP waits on. `Session.verifyAggregation` compares a ping
  burst with and without aggregation and switches it off for an access point that does worse.

## Rate control

`RateController` keeps a smoothed per-attempt success probability for each rate and picks the rate with the best expected goodput,
counting fixed airtime per frame exchange (divided by the typical number of frames per aggregate). Two lessons:

- Estimate with airtime, not nominal speed. TCP ACKs are small, so at any rate their airtime is mostly overhead, and a "faster"
  rate that retries a lot loses.
- Trying a faster rate with real data loses packets when it fails. A trial frame is sent twice: once at the trial rate with one
  attempt, then an identical copy (retry bit set, same sequence and packet number) at the current rate. A receiver that got both
  discards the second.

Probes go mostly to the next faster rate, and every third one to the next slower rate, so the controller can step down
before the current rate collapses. An estimate for a rate other than the current one expires after 600 frames and is measured
again. If the current rate collapses and nothing measured is usable, it drops to the fastest lower rate not known to be dead.

A 15 second fallback to a fixed OFDM 24 rate follows 40 undelivered frames in a row, as insurance against an access point that
mishandles HT rates.

## The service and the control protocol

`rtlctl daemon` is a launchd daemon with a `LaunchEvents` rule that starts it when USB `2357:0120` appears and exits after the
adapter has been gone for 15 seconds. Each connection attempt starts from a fresh chip initialisation. Backoff between attempts
is 1, 2, 4, 8, 16, then 30 seconds; a network whose key was refused is not retried until the user joins again.

After a lost link (deauthenticated, or nothing heard from the AP, beacons or data, for 8 seconds) the next attempt asks the
DHCP server for the previous address first (INIT-REBOOT, falling back to discovery). The `utun` is kept in the meantime with
its default routes and its host route to the router withdrawn; if the lease comes back the same, the same interface carries
on, so its name and address do not change. A stop, a pause, a scan or a different network closes it.

The control socket speaks newline-delimited JSON, protocol version 1: `status`, `networks`, `scan`, `saved`, `join` (name plus
`pmkHex`, or name only for a saved network), `disconnect`, `setAutoConnect`, `forget`, `ping`, and development commands
`setVerbose`, `setBroadcastDHCP`, `pause`, `resume`. `tools/ctl_client.py '{"cmd":"status"}'` sends one request.

## Measuring

Throughput results on a Wi-Fi link are noisy and easy to get wrong. What was learned:

- **Compare configurations interleaved in one run**, for example `--rates auto:agg,auto:noagg,auto:agg,auto:noagg`. Moving an adapter a
  few centimetres changed the signal by 10 to 20 dB and the same setup went from 44 to 5 Mbit/s.
- Run the test server on a machine on the same network (`python3 -I tools/bulk_server.py ADDRESS 5201 900`) and use
  `rtlctl speedtest --bulk ADDRESS:5201`. Tests through the internet add loss and variation that has nothing to do with the driver.
- A TCP receiver that discards out-of-order data (the first version of `MiniTCP`) under-reported by up to five times. It now buffers
  and sends SACK blocks like a real stack.
- Many routers rate-limit ICMP sent to themselves, so ping bursts to a gateway can lose most replies. Use another host.
- Some routers refuse a 2.4 GHz association from a client they know on 5 GHz (status code 1).
- `rtlctl speedtest` flags: `--chan`, `--width 20|40|80`, `--rates auto,vht3,mcs7,ofdm24` (a rate may carry `:agg` or `:noagg`),
  `--bulk`, `--download`, `--no-iqk`, `--verify-agg`, `--probe-interval`, `--agg-retries`, `--verbose`. Environment variable
  `RTL_RX_SYNC=1` selects the single-blocking-read receive path for comparison.

## Regenerating the tables

`GeneratedRegisters.swift` and `Tables.swift` come from FreeBSD headers. `tools/fetch_reference.sh` downloads exactly the nine
files needed from a pinned commit and checks their SHA-256 sums, then `python3 -I tools/gen_regs.py && python3 -I tools/gen_tables.py`
rewrites the Swift files (the output is byte-identical to what is committed).

## Adding another adapter

The chip family (RTL8812AU, RTL8821AU and the older RTL8192CU/RTL8188CU) shares the `rtwn` lineage, so much of the structure carries over. For another
RTL8821AU board, add its USB ID in the three places listed in the README and report what the configuration ROM says (`rtlctl rom`).
Other chips need their own tables and power sequences from the reference driver.

## Not done

WPA3-SAE and protected management frames, 802.1X, IPv6, open networks, regional channel and power enforcement, transmit power
tuning beyond the ROM values, LDPC, transmit STBC, sending A-MSDUs, power save, roaming between access points, USB-level batching of several
frames per transfer, a tunnel MTU above 1400, and any automated hardware test.
