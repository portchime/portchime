# Relay Checks

The relay fixture runs a private HTTPS relay on loopback so that the desktop session transport can be tested without Internet access.

## Automated Checks

Run the fixture separately because the server enables additional iroh features. The `relay-tests` feature lets the fixture supply an ephemeral trust root for a numeric loopback address. The CLI and the standard `Route::Anywhere` constructors always use the default roots.

```sh
rustup run 1.100.1 cargo test --release --frozen -p portchime-relay-tests --features relay -- --nocapture
```

- The host accepts a direct session while the relay is down. Note that if the initial probes fail, iroh waits 20 to 26 seconds between network reports. The host can therefore take about 26 seconds to find the relay after it returns.
- A client waits up to 10 seconds for relay registration. If no home relay has been selected, the client requests another network report every three seconds. The fixture delays HTTPS startup by four seconds to check recovery within one dial, and delays registration by five seconds in a separate test to confirm that registration can finish undisturbed.
- The fixture verifies the relay's TLS group separately from the peer handshake because the two connections negotiate independently. It checks a hybrid relay, a classical-only relay, and an untrusted certificate.
- A client without a UDP socket echoes over the same connection before and after a relay restart. With UDP available on both ends, a separate connection starts through the relay, selects a direct path, and echoes after the relay stops.

## Two-Mac Trial

Use the signed build and disposable profiles already paired on the same Wi-Fi. The examples use `./host` and `./client` in the respective working directories, a host labeled `laptop` on the client, and a grant for `web` at `127.0.0.1:8080`. The host profile must be bound to the current directory's `portchime.yaml`. Run each command from the same directory on its Mac so that the paths refer to the same profiles.

Note that the manual check contacts iroh's US East relay. The relay sees device IDs, IP addresses, the protocol name, timing, and traffic volume. Use throwaway identities and a disposable service for that reason.

1. On the host, serve a marker from a temporary directory so that the check cannot expose files in the working directory.

   ```sh
   web=$(mktemp -d)
   printf 'Portchime trial\n' > "$web/index.html"
   python3 -m http.server 8080 --bind 127.0.0.1 --directory "$web"
   ```

2. In another host terminal, bind the session listener to the Wi-Fi address so that the first run can switch to a direct path. Note that the examples assume Wi-Fi is `en0`. Use `networksetup -listallhardwareports` to identify the interface if it differs.

   ```sh
   portchime --profile ./host host run --session "$(ipconfig getifaddr en0):43773" \
     --relay https://use1-1.relay.n0.iroh.link./
   ```

3. In a third host terminal, watch the selected path while the client opens the service. Wait for `Relay connected.` before the first dial. That line describes the host's connection to the relay. The device line reports the path in use (`Direct`, `Relayed`, or `Direct and relayed` when different sessions use both).

   ```sh
   while true
   do
     portchime --profile ./host status
     sleep 1
   done
   ```

4. On the client, supply only the relay URL for the host and bind a local UDP socket so that iroh can try a direct path. In a second client terminal, run the request below to confirm the service works. Record the device line after 30 seconds because a switch to UDP can occur between status samples.

   ```sh
   portchime --profile ./client open laptop web --route https://use1-1.relay.n0.iroh.link./ \
     --bind "$(ipconfig getifaddr en0)" --listen 127.0.0.1:48080
   ```

   ```sh
   curl --noproxy '*' --max-time 10 http://127.0.0.1:48080/
   ```

5. Stop the forward with Control-C, move the client to a phone hotspot, and repeat step 4 so that the client binds its new address. Record the device line and check for the same marker. Two private IPv4 networks will generally stay relayed because the alpha does not discover public UDP addresses.

6. Stop the forward and omit `--bind` to force a relay path for the recovery trial. Leave this command running through the network change so that the client can reconnect without trying to bind the old Wi-Fi address. Repeat the request in step 4 and record the time to the first successful reply.

   ```sh
   portchime --profile ./client open laptop web --route https://use1-1.relay.n0.iroh.link./ \
     --listen 127.0.0.1:48080
   ```

7. To check loss of the host address separately, leave the relay-only client running and move the host to a different network. Confirm the original address is gone with `ipconfig getifaddr en0`, watch the host's relay and device lines, and repeat the request. Keep the host running for this check so that a restart cannot mask a failure. Once the trial is complete, run `portchime --profile ./host host stop` and stop the forward, status loop, and HTTP server with Control-C.
