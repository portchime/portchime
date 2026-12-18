# Local Discovery Fixture

The P06E fixture checks whether two synthetic peers can find one short-lived invitation on a selected link without disclosing a permanent identity or creating trust.

**Keep v1 in force.** This lab has no Portchime executable, profile, protected key, service, or grant API. An exact match can consume an in-memory listing once so that the lab can check withdrawal. It cannot authenticate a peer. The fixture discards the private half of each temporary Ed25519 key and never opens the advertised pairing port. No enrollment or fallback to another protocol takes place.

## Offline Checks

1. From the repository root, run the Python tests with CPython 3.11 or later and OpenSSL 3 on the path (or a later release with Ed25519). The tests use private pipes for key generation and simulated clocks, sockets, and frames so that they can run on macOS and Linux without sending traffic.

   ```sh
   python3 -I -S -B -m unittest discover -s lab/discovery -v
   ```

2. To exercise the original P06B handlers, set `P06B_HTML` to the local, accepted `P06B-Rehearsal.html` and run the following with Node 18 or later. The runner checks the file digest before executing the inline script so a changed rehearsal cannot pass as the accepted one.

   ```sh
   node lab/discovery/prompts.cjs "$P06B_HTML"
   ```

Both checks use the same six synthetic displays and [11 expected states](prompts.json). The Python check also compares the three local entry errors (incomplete, incorrect check digit, and tab) and ends when the owner consumes a route suggestion. For an unrelated prefix, P06C uses **Check the code and network**. The rehearsal says "Can't find the other device. Check its code and network." Both leave the invitation available.

Only the Node check exercises the original prompt text, both setup orders, the transition to three words, and repeated Enter without approval. It uses the unchanged P06B script with a simulated document and clock. Note that the script ran on macOS only because the Linux guest lacked Node. Actual keyboard focus, paste, accessibility, and first-time operator acceptance require separate trials.

## Isolated Linux Traffic

**Run the wire check only in the designated disposable Linux guest.** A system responder can publish the computer's name or use other interfaces. The lab constructs the complete multicast DNS (mDNS) message itself and uses fresh network namespaces so that no physical interface or shared responder participates.

1. Prepare a private copy of the seven Linux inputs so that test discovery imports only the reviewed fixture. From `lab/discovery`, create a manifest with `shasum -a 256 *.py prompts.json > SHA256SUMS` and keep its SHA-256 separately. Transfer only those inputs and the manifest (`SHA256SUMS`) to a fresh guest directory. Use CPython 3.12 or later for `unshare` and `setns`, iproute2 for the virtual links, and util-linux for the outer namespace.
2. In that directory, set `MANIFEST_SHA256` to the recorded digest. Check the inputs and run the offline tests first so a source mismatch or missing prerequisite stops the trial before privileged setup.

   ```sh
   set -eu
   umask 077
   printf '%s  SHA256SUMS\n' "$MANIFEST_SHA256" | sha256sum -c -
   sha256sum -c SHA256SUMS
   /usr/bin/python3 --version
   /usr/bin/openssl version
   /usr/bin/python3 -I -S -B -m unittest discover -s . -v
   ```

3. Run the harness under a separate network namespace because the guest requires privileges to create virtual Ethernet pairs and observe frames. Stop if isolation is unavailable. Never substitute a LAN interface. The harness creates two additional unnamed namespaces per case, with a selected pair and an unused pair. The kernel releases the links when the processes and namespace handles close. The outer timeout bounds setup and cleanup independently of lookup time.

   ```sh
   sudo -n unshare -n -- /usr/bin/timeout -k 5s 55s /usr/bin/python3 -I -S -B wire.py
   ```

4. Keep the input hashes, versions, exit status, and count summaries so the result can be traced to the reviewed files. Expect exit 0, all four summaries, and zero external attempts, unexpected packets, capture drops, control frames on other interfaces (`other_control`), and audited storage attempts. Discard the private copy after verification. Do not retain packet bodies, codes, private inputs, or keys.

| Case | Discovery Sends (IPv4 and IPv6 Combined) | Observed UDP Copies | Check |
| --- | ---: | ---: | --- |
| `both` | 14 | 28 | On each family, scan for occupied prefixes, announce, browse, answer, perform a separate numeric request and response for the same listing, and withdraw on simulated claim |
| `manual` | 4 | 8 | One request and reply per family, with no mDNS sockets or group joins |
| `inviter` | 6 | 12 | Scan, announce, and withdraw on shutdown with no joining listener |
| `joiner` | 2 | 4 | Browse once per family with no inviter, then cancel |

The two copies are the outgoing and incoming frames on the virtual link. A passive observer remains at each end during single-peer cases. Each observer checks all interfaces, limits collection to 256 frames, and rejects capture loss. The observer counts link control traffic separately because the kernel generates it even without a discovery peer. Control frames on the selected interface include address resolution, neighbor discovery, and multicast group management. Require silence on the unused link because even a group membership report could indicate that the wrong interface was selected. The harness uses one-second socket timeouts, 100 ms observation windows, a final 150 ms quiet period, and a 45-second process alarm. These short waits bound an isolated trial with known peers. Note that the lone peers withdraw or cancel immediately, so this check cannot establish silence over an entire invitation window.

## Record and Lookup Limits

- Require ten ASCII digits with a valid Luhn check after removing ordinary spaces. Limit the draft to 64 characters to bound normalization. Reject provider prefixes locally. Only `000` through `099` can start a lookup.
- Generate the 16-byte invitation ID, six independent private digits, temporary public key, synthetic contribution, instance label, and host label afresh on each issuance. The owner fixes expiry at the current whole Unix second plus 300. Elapsed time including sleep and the wall clock can only shorten the window. Both boundaries reject equality. An uncertain wake or clock rollback invalidates the listing.
- Browse `_pc-pair._udp.local.` on the selected interface. Filter locally so the browse question needs no digits. The fixed, uncompressed response contains one PTR, one SRV, one TXT string (`pc=` followed by the 60 public bytes), and one A or AAAA record. A one-second cache lifetime limits stale listings. Zero signals withdrawal. Additional records, aliases, duplicate fields, and other layouts fail the exact format check. Note that the lab accepts only its own DNS-SD layout.
- For **Enter address**, use a numeric address and lookup port on the selected link. Send `02` (one byte) followed by the three ASCII prefix digits. Require one response from that socket. The advertised pairing port can differ, but a different IP cannot redirect the joiner. Reject self, non-unicast, off-link, wrong-family, scoped, mapped, and link-local IPv6 routes. IPv4 link-local requires a directly connected link-local source.
- Both paths reconstruct version, prefix, ID, expiry, temporary key, family, IP, and pairing port in network order (67 or 79 bytes). Merge routes only for identical first 60 bytes. An inviter treats any valid listing without a withdrawal as occupied because a clock difference can hide a conflict. A joiner requires an expiry 1 to 300 whole seconds ahead. A conflict requires a new invitation or explicit numeric selection. Note that a still-unexpired reply can outlive a lost withdrawal. Only the exact live listing can be consumed at the inviter.
- Allow one outstanding lookup and no retry. One 15-second budget covers all inputs. Count malformed and unrelated datagrams within the 128-input limit and reject payloads over 512 bytes. Retain at most eight distinct matches after filtering. Each repeat of the same decoded multicast record spends one input without occupying another slot or refreshing either deadline. The opaque DNS labels do not participate in route selection. A second numeric response fails. Overflow invalidates the whole lookup because a later answer can conflict.
- Bound inviter processing in each rolling second to 128 inputs per path on the selected link. Separate queues keep unrelated multicast traffic from spending the manual budget. Limit the combined replies to eight per interface and two per source over the same interval, including across families and reissues. Only the eight most recent admitted replies can contribute source addresses.
- Dispatch each multicast datagram once because `reply` (questions) and `conflict` (listings) charge the same queue. Passing every datagram to both would halve the input allowance. Note that a burst can exhaust the queue and hide a conflict from the inviter until a later listing arrives. The code can remain visible. A joiner receiving both listings still stops and offers **Enter address**. Silence does not establish uniqueness.

## Evidence Limits

The CPython audit hook checks `sendto`, `sendmsg`, `connect`, and name lookup events before the socket operation so an absent default route cannot mask a failed attempt. It also rejects named write opens (except the null device), directory and link creation, rename, removal, truncation, and SQLite connections. Note that the hook covers these Python events only. It cannot attest to native calls inside helpers.

A separate encoder reconstructs the expected public bytes from the generated record and names. The observer compares the entire packet payload, all DNS records, both directions, addresses, ports, and hop limits. An offline control supplies distinct fixed draws for the invitation ID, both labels, temporary key, contribution, and private digits. It checks the actual announcement, both answers, and withdrawal against independent values so a private value substituted into a public field fails even if the layout is correct.

The four Linux cases exercise outgoing link selection and the listed exchanges. Each address family uses its own invitation and lookup. Combining IPv4 and IPv6 routes for one invitation remains untested. The occupied prefix, wrong incoming link or source, redirects, conflict, malformed input, overflow, clock offsets, stale replies, and withdrawal on cancel, expiry, or reissue are simulated. Cancelling discards the lookup and its buffered results. Note that a late datagram delivered to another lookup on the same socket can still suggest a route. The four-byte request has no attempt identifier. The harness runs one manual lookup per client socket. A live implementation should isolate successive lookups and must check the exact active invitation before a claim.

No physical network, system DNS-SD service, password exchange, durable attempt budget, peer database, or grant path is tested. Keep P06F review and two-computer acceptance separate.
