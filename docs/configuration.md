# Configuring and pointing clients at via-maris

`via-maris` is a single Go program built from the standard library alone. The gateway reads one JSON file, named as its only argument. [`config.example.json`](../config.example.json) carries every field. A configuration with an unknown field or one that fails validation stops the gateway at startup. `via-maris recheck <recheck.json>` runs the re-check instead, as [The re-check](#the-re-check) describes, `via-maris egress-observe <egress-observe.json>` the egress observer, as [The egress observer](#the-egress-observer) describes, `via-maris hold-lag <hold-lag.json> [YYYY-MM]` the monthly report, as [The hold-lag report](#the-hold-lag-report) describes, `via-maris clamp-dependabot <dependabot-clamp.json>` the Dependabot lockfile clamp, as [Clamping Dependabot lockfiles](#clamping-dependabot-lockfiles) describes, and `via-maris web-proxy <web-proxy.json>` the forward proxy for web reads, as [The web proxy](#the-web-proxy) describes.

```
go test ./...
docker build -t via-maris .
docker run -p 8480:8480 -v "$PWD/config.json:/etc/via-maris/config.json:ro" via-maris
```

Each merge to `main` that changes more than documentation publishes `ghcr.io/mvdatacenter/via-maris:<tag>`, where `<tag>` is the highest `vMAJOR.MINOR.PATCH` tag with its patch number raised by one. The release workflow tags the merged commit with it, builds the image with it as the version that `/healthz` and `/metrics` report, and signs the image with cosign keyless signing. Each tag orders above the one before it, so an image updater that selects `vMAJOR.MINOR.PATCH` tags by semantic version moves to each new one. The package is public, so pulling the image or checking its signature needs no login. This checks the signature:

```
cosign verify ghcr.io/mvdatacenter/via-maris:<tag> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/mvdatacenter/via-maris/\.github/workflows/release\.yml@refs/(heads/main$|tags/v)'
```

Tags up to `v0.1.9` were published from a tag pushed by hand and are signed for `refs/tags/v…`, and later tags for `refs/heads/main`; the expression above accepts both.

## Sections

- `listen`: the address to serve on, `:8480` in the example.
- `advisories`: where the OSV per-ecosystem `all.zip` exports are read from. `refresh` sets how often they are re-read. `maxAge` sets how old the loaded data may be before every checked request is refused.
- `inUse`: an object in an S3-compatible store that lists the versions already in use, shaped `{"generated": "<RFC 3339>", "ecosystems": {"npm": {"<package>": ["<version>"]}}}`. The re-check writes it. A version inside the hold is served when it fixes an advisory against a version in that list. `maxAge` bounds how stale the object may be.
- `records`: where decision records are uploaded, as NDJSON batches under `prefix`. A record is written to stdout for every decision. A record of a version whose publication time the check read carries that time as `published`, so it stays known after the upstream removes the version. For a Go module that time is when the module proxy first served the version, which the gateway reads from the Go index for the last hold and an hour, so a Go version first served before then carries none. Once the oldest unshipped record is older than `maxUnshipped`, every request is answered 503.
- `upstreams`: one entry per registry fronted, served under `/<name>/`.
- `byName` (optional): serves one PyPI upstream under the host names of its `url` and `files`, as [PyPI by its own names](#pypi-by-its-own-names) describes. `listen` is the TLS listener's address, `upstream` names the PyPI upstream, and `cert`, `key` and `ca` are the files holding the leaf certificate, its key and the CA certificate that signed it. `npm` (optional) serves one npm upstream on the same listener, as [npm by its own names](#npm-by-its-own-names) describes: `upstream` names it, `hosts` lists the names it answers, and `cert`, `key` and `ca` are its own. `maven` (optional) serves Maven upstreams, SDK listings and held pinned files on the same listener, as [Maven and pinned files by their own names](#maven-and-pinned-files-by-their-own-names) describes.

The access keys for both stores are read from the environment variables the store names. A store's endpoint is given either as `endpoint` or, when it carries a value kept out of the configuration such as an account id, as `endpointEnv`, the environment variable that holds it.

## Upstream policy

- `hold`: the release-age hold. A version published more recently than this is refused.
- `advisories`: `malicious` refuses versions that a `MAL-` advisory lists. `all` refuses a version that any advisory lists.
- `held` (files upstreams alone): a directory the gateway fetches and verifies each pinned file into when it starts, and serves it from, as [Maven and pinned files by their own names](#maven-and-pinned-files-by-their-own-names) describes. Without it, a pinned file is fetched and verified on each request.
- `indexSnapshot` (Go upstreams alone, optional): an absolute path where the gateway keeps its Go index window across restarts. The gateway reads the window, from `index` over the last `hold` and an hour, before it serves Go. Without a snapshot it reads the whole window on every start. With one it writes the window there once the window has loaded and every 10 minutes after that, through a temporary file it renames over the last. A start then reads the index only from where the snapshot ends. A snapshot that is missing, cut short, or whose window starts later than the current one (a longer `hold` since it was written) is not used, and the whole window is read. Put it on a volume that outlives the gateway's process.
- `exceptions`: admit one version through the hold. Each exception names the package, version, a reason, the review that approved it, and an `expires` date. It applies only until that date, and to the hold alone: the advisory check still refuses a malicious version.
- `hosts` (apt upstreams alone): host names the main listener serves this upstream under, as [apt by its own names](#apt-by-its-own-names) describes. Each is a lower-case DNS name with no port, and no two upstreams list the same one.

## Clients

With the gateway at `http://via-maris:8480` and the upstream names from the example:

| Client | Setting |
| --- | --- |
| npm | `registry=http://via-maris:8480/npm/` |
| pip, uv | `index-url = http://via-maris:8480/pypi/simple/` |
| go | `GOPROXY=http://via-maris:8480/go` (the go command reaches the checksum database through the same proxy) |
| Maven, Gradle | `http://via-maris:8480/central` as the repository URL |
| apt | `deb http://via-maris:8480/apt/ubuntu <suite> main` |
| files | `http://via-maris:8480/files/<pinned name>` |

The checks differ by front end:

- **npm, PyPI, Go and Maven** are checked one version at a time.
- **apt** is served from a dated archive snapshot taken one hold back.
- **files** serves only names that are pinned to a SHA-256 digest.

## apt by its own names

A container image's apt sources name the archive's own hosts, such as `http://archive.ubuntu.com/ubuntu` and `http://security.ubuntu.com/ubuntu` in `ubuntu:24.04`, and a `docker build` runs apt against those sources rather than the build machine's. An apt upstream's `hosts` lets those installs reach the snapshot with the image unchanged. A request on the main listener whose `Host` names one of them, with or without a port, is served as the `/<name>/` path is, with the path starting at the archive: `GET /ubuntu/dists/noble/InRelease` with `Host: archive.ubuntu.com` reads the same file as `GET /apt/ubuntu/dists/noble/InRelease`. The same paths are refused under both, and a request naming any other host is answered by the upstream paths as before. Ubuntu's archive and its security pockets are both in `snapshot.ubuntu.com`'s `ubuntu` archive, so one upstream serves both names.

apt fetches these sources over plain HTTP on port 80, so the names reach the gateway by resolving them to an address that forwards port 80 to the main listener, such as a Kubernetes Service port 80 whose target is the main listener's port. apt checks every suite's signature against the image's own keyring, so serving the files from the gateway adds no trust.

## PyPI by its own names

A uv lockfile records the index it was resolved at and each file's URL, so a lock resolved at `pypi.org` names `pypi.org` and `files.pythonhosted.org` whatever index the machine installing it is set to. `byName` lets those installs reach the check with the lock unchanged. The gateway answers TLS for the two host names of the upstream's `url` and `files` and serves them as the upstream does:

- `/simple/<project>/` on the index host is the simple index, with refused files yanked with their reason and every file URL left on the files host.
- `/pypi/<project>/json` and `/pypi/<project>/<version>/json` on the index host are the JSON API, with each refused file's `yanked` set and its `yanked_reason` naming why.
- Every path on the files host is checked as the `/<name>/files/` path is: the package and version are read from the wheel or sdist file name and the file is served only when the project's index lists it.

A client reaches it in either of two ways:

- **By resolving the names to the gateway.** A host entry, or a pod's `hostAliases`, maps both names to the address that serves `byName.listen` on port 443.
- **Through `CONNECT`.** With the main listener as its HTTPS proxy, a client asks for `CONNECT pypi.org:443` or `CONNECT files.pythonhosted.org:443`, and the tunnel is answered by the same TLS server. A `CONNECT` to any other host or port is refused with 403 and recorded.

| Client | Setting |
| --- | --- |
| uv | `HTTPS_PROXY=http://via-maris:8480`, `SSL_CERT_FILE=<bundle with the CA>` and `UV_SYSTEM_CERTS=1` |
| pip | `proxy = http://via-maris:8480` and `cert = <bundle with the CA>` in `pip.conf`, with no index |

Every client that installs through `byName` trusts the CA in `ca`, so that CA should carry name constraints permitting the two host names alone. The gateway reads the leaf, key and CA from files and checks them on each handshake, so a certificate manager that replaces them on renewal needs no restart. A pair that fails to load leaves the previous one in use. Until a pair has loaded, `/healthz` reports the TLS certificate as not ready and the listener refuses handshakes. The listener speaks HTTP/1.1 alone, so a refusal reaches pip in the status line.

## npm by its own names

npm and yarn lockfiles record each tarball's full URL, and yarn 1 fetches that URL as written whatever registry it is set to. A lock resolved at the public registry names `registry.npmjs.org` or `registry.yarnpkg.com`. `byName.npm` lets those installs reach the check with the lock unchanged. `hosts` must include the host of the upstream's `url`. The names are served on the `byName.listen` port, and reached either through a host entry or through `CONNECT`, as the PyPI names are. Each handshake is given the certificate for its server name.

- `/<package>` is the packument, rewritten as the `/<name>/` path rewrites it, except that each tarball URL is left as the upstream lists it.
- `/<package>/-/<file>.tgz` is checked as the `/<name>/` tarball path is, and is served only when a version of the package lists that file.
- Every other path is answered as the `/<name>/` path answers it.

| Client | Setting |
| --- | --- |
| npm, yarn 1 | `https-proxy=http://via-maris:8480`, `noproxy=npm.pkg.github.com` and `cafile=<bundle with the CA>` in `~/.npmrc`, with no `registry` |
| a pod or runner whose `hostAliases` map the names | `npm_config_cafile=<bundle with the CA>` |

The npm `ca` should carry name constraints permitting the npm hosts alone, so a key that leaks signs nothing but them.

## Maven and pinned files by their own names

A Gradle build names its repositories and its wrapper's distribution by URL, in `settings.gradle.kts` and `gradle-wrapper.properties`, files it shares with every machine that builds it. `byName.maven` lets those builds reach the check with both files unchanged. It answers TLS for the host of each Maven upstream in `upstreams`, of each URL in `listings`, and of each pinned file of the `files` upstream, with its own `cert`, `key` and `ca`. Those names are reached through a host entry or through `CONNECT`, as the PyPI names are. A path is served by the first of these that matches it:

- **A path under a Maven upstream's `url`** is checked as the `/<name>/` path is. Each request is checked as the package `<group>:<artifact>`, OSV's name for it, at the version its directory names.
  - `maven-metadata.xml` lists only the versions that are served, because Maven metadata has no field for a reason. `<latest>` and `<release>` naming a refused version move to the newest served version, and the `.md5`, `.sha1`, `.sha256` and `.sha512` files beside it are computed over the rewritten bytes.
  - Every other file in a version's directory is checked as that version, and a file whose name does not start with `<artifact>-<version>` is refused.
  - A version is dated by the `Last-Modified` of its `.pom`, read once with a `HEAD` and kept in memory. A `.pom` that gives no time is refused.
  - A version the upstream lacks is answered with the upstream's 404, so the build tries its next repository. A 403 would end the build's search.
  - Versions are compared in Maven's own ordering, the one OSV writes its Maven ranges in.
- **A pinned file's own URL path**, on its own host, is served from the `files` upstream's `held` directory. Every other path on that host is refused.
- **An `.xml` file under a `listings` URL** is served as fetched. An Android SDK listing names each package archive with the SHA-1 that `sdkmanager` and the Android Gradle Plugin verify, and it carries no code. Every other file under it is served only when it is pinned.

Every other path on these names is refused with 403, naming it. Gradle prints the status line's reason phrase and not the body, so the listener, which speaks HTTP/1.1 alone, writes each refusal as the reason phrase as well as the body: `Received status code 403 from server: via-maris refused org.jetbrains.kotlin:kotlin-stdlib@2.4.21: published 2026-10-08T07:57:54Z, inside the 720h0m0s release-age hold until 2026-11-07T07:57:54Z`.

The `files` upstream must have `held`. The gateway fetches each pinned file into that directory when it starts, following redirects, and keeps it only when its bytes hash to the pin, so a client never waits on the upstream. A file not held yet is refused, naming its last fetch's error, and the fetch is retried after a minute, the wait doubling after each failed retry up to an hour, so a wrong pin is not downloaded in full every minute. Once every pinned file is held, the files the configuration no longer pins are removed from the directory. A file already in the directory from an earlier start is kept when it hashes to its pin. The directory holds only what can be fetched again, so an `emptyDir` volume is enough. Its size limit should allow twice the pinned files' total size, because a changed pin is fetched in full before the file it replaces is removed.

| Client | Setting |
| --- | --- |
| Gradle on a workstation | `systemProp.https.proxyHost=localhost`, `systemProp.https.proxyPort=<port of the main listener>`, `systemProp.javax.net.ssl.trustStore=<a copy of the JDK's cacerts with the CA imported>` and `systemProp.javax.net.ssl.trustStorePassword` in `~/.gradle/gradle.properties` |
| a pod or runner whose `hostAliases` map the names | the trust store lines alone |

A JVM ignores `SSL_CERT_FILE` and trusts its own `cacerts`, so the trust store is how Gradle trusts the CA. The Maven `ca` should carry name constraints permitting the Maven names alone.

`TestGradleBuildThroughTheMavenNames` runs an Android build's Gradle wrapper and `settings.gradle.kts` from `testdata/gradle`, as that build commits them, against the real Maven Central, Google Maven and Gradle distribution host. It needs Docker and the network, so it runs only with `VIA_MARIS_GRADLE_IMAGE` set to the Gradle image to run them in. `VIA_MARIS_GRADLE_HOST` gives the address a container reaches the test at when that is not Docker's `host-gateway`, and the test listens on port 443.

## Operating

- `GET /healthz` names what is not ready: an ecosystem's advisory data, a Go index, the record upload, or with `byName` the TLS certificate and, with `byName.npm` or `byName.maven`, the npm or Maven TLS certificate. It answers 503 while one of them takes every request out: the record upload, a TLS certificate, advisory data that has not loaded since the start, or nothing left that an upstream can serve. A Go index still reading its window, or one ecosystem's advisory data or Go index gone stale, refuses that ecosystem's requests alone, so `/healthz` answers 200 `ready, refusing for <parts>` and the other ecosystems are served. Advisory data loads within a minute of a start, so a rollout still waits for it, while a Go index window can take half an hour to read. A pinned file not yet held does not make the gateway unready, because its upstream can be down while every other front end serves. A stale in-use set only stops fix releases from passing the hold, so the gateway stays ready.
- `GET /metrics` serves Prometheus text. With `byName`, `via_maris_tls_expiry_timestamp_seconds` gives the leaf's and the CA's expiry as Unix time, labelled `certificate="leaf"` and `certificate="ca"` (and `certificate="npm-leaf"` and `certificate="npm-ca"` with `byName.npm`, and `certificate="maven-leaf"` and `certificate="maven-ca"` with `byName.maven`), and 0 before a pair has loaded. `via_maris_pinned_unheld` counts, for each files upstream with `held`, the pinned files not yet held. `via_maris_ready{part}` is 1 for each ecosystem's advisory data (`part="npm advisories"`) and each Go index (`part="go index"`) that is ready and 0 for one that is not, and `via_maris_in_service` is 0 while `/healthz` answers 503, so an alert sees a part that is refusing its ecosystem while the gateway stays ready. `via_maris_upstream_response_seconds{host}` is a histogram of how long each file streamed from an upstream waited for that upstream's response headers, labelled with the configured host; a client reading slowly leaves it unchanged. The two series a workstation's reports set are under "Workstation route reports" below.
- `POST /workstation-route` takes a workstation's report on its package-gateway settings, as "Workstation route reports" below describes.
- `GET /verdicts/<upstream>/<package>` returns each version of an npm package with the gateway's verdict (`served`, `reason`, `published`, upstream tarball metadata and dependencies), evaluated through the same check path as tarball downloads. It answers 503 when advisory data is not usable or decision records are behind.

A refused version is answered 403, with the refusal reason in the response.

On 2026-11-25 wheels from files.pythonhosted.org arrived through the gateway at 5 KB/s, while the same node fetched them at 27 MB/s on connections of its own. The gateway's upstream client then spoke HTTP/2, which carries every download from a host on one TCP connection, and that connection had slowed. The upstream client now speaks HTTP/1.1 alone, so each download in flight has a connection of its own, and a slow connection slows only the download on it.

## The re-check

`via-maris recheck <recheck.json>` makes one pass and exits, so a scheduler runs it on an interval. [`recheck.example.json`](../recheck.example.json) carries every field. A pass:

1. Loads the OSV exports for each of `ecosystems` from `advisories.source`, the same exports the gateway reads.
2. Mints an installation token for the GitHub App that `github` names, asking for Contents read alone. The App's id, installation id and PEM private key are read from the environment variables the section names.
3. Downloads the default branch of every repository the installation reaches under `github.owner`, leaving out archived ones, into a directory of its own under `workDir`, which it removes when it ends. Only regular files and directories are written.
4. Runs the OSV-Scanner binary at `osvScanner` over them to list every locked package version. OSV-Scanner's own vulnerability matching is switched off. The versions are matched against the exports by the gateway's own check, so a lockfile entry is judged exactly as an install of it would be.
5. Posts one `LockedVersionListedMalicious` alert per repository, lockfile, package, version and advisory to `alertmanager`, at severity `critical`. Each alert ends `alertFor` after the pass, so it stays firing while every pass finds the version and resolves once passes stop finding it. `alertFor` should exceed the interval between passes. With `alertmanagerTokenFile`, an absolute path, each post carries that file's content as a bearer token. The file is read again at every post, so a token its writer replaces, such as a Kubernetes projected ServiceAccount token, is picked up without a restart. A file missing or empty when the configuration loads is refused there, and one that goes missing or empty later fails that post rather than posting without the token. The token goes over whatever scheme `alertmanager` names, so over `http` anyone on the path can read it and replay it until it expires: use `https`, or keep `http` to a path only the scheduler and Alertmanager share, such as a Kubernetes Service inside one cluster, with a short-lived token bound to Alertmanager's audience.
6. Writes the in-use set to `inUse`: every locked version, and every version the gateway served within `servedWindow`, read from the decision records under `records`. Only records uploaded since the last pass are read, starting `records.overlap` earlier to catch a slow upload. When the previous set is missing or cannot be parsed, the whole window is read again; when the store cannot be reached, the pass fails. The set is stamped with the time the pass started. Just before the write the pass reads the set's ETag again, and the write itself is conditional on that ETag, so when two passes overlap, the one that read an older set fails rather than replacing a newer one. Garage v2.4.1 does not apply those conditions: run against it, a PUT with a stale `If-Match` and a second PUT with `If-None-Match: *` both replaced the object. There a write landing between the re-read and the pass's own write still wins. What it replaced is back after the next pass, because each set holds everything up to the records position it names and the next pass reads the records again from there. A scheduler runs one pass at a time, so the set does not step back in between.

Any failure exits non-zero and leaves the previous set in place, where the gateway's `inUse.maxAge` reads its age. The image carries OSV-Scanner at `/osv-scanner`. Neither binary has a writable directory of its own, so `workDir` must be a mounted writable volume.

## The egress observer

`via-maris egress-observe <egress-observe.json>` counts what Cilium egress policies observed with `enableDefaultDeny.egress: false` would refuse once enforced. [`egress-observe.example.json`](../egress-observe.example.json) carries every field: `listen` for `/metrics`, `relay` for Hubble's relay as `host:port`, `policies`, one CiliumNetworkPolicy per namespace, and `serviceCIDRs`, the cluster's Service address ranges.

It runs in a pod and reads each policy from the API server as the pod's service account. A Role that names the policy by `resourceNames` is enough: the observer lists and watches with the field selector `metadata.name=<policy>`, which such a grant requires, and applies each change the watch reports. When the API server ends a watch, the observer lists the policy again and watches from there. It reads the policy's `spec.endpointSelector.matchLabels` and the `rules.dns` of every `spec.egress[].toPorts[]`, and refuses a policy with `specs` or a selector with `matchExpressions`.

It follows the relay over gRPC on unencrypted HTTP/2 for the policy verdicts and L7 records of each namespace's pods, keeps the events of pods the policy selects, and counts two kinds:

- `dns`: a DNS request whose name none of the policy's DNS rules matches, matched as Cilium matches `matchName` and `matchPattern`. Enforced, it gets Cilium's DNS reject answer. A single-label name, such as `redis.`, is not counted. With a pod's `ndots:5` search path, a short name is tried under each search domain first, and the bare form is the resolver's last try after every other try has failed. No cluster or LAN host answers it, so refusing it changes no outcome.
- `connection`: an egress connection whose policy verdict names `allow-any-egress`, the rule Cilium adds when default deny is off. Enforced, it is dropped. It is labelled with the destination's DNS name, or its address when it has none. A connection to an address inside `serviceCIDRs` is not counted. Cilium translates a connection to a port a Service serves to a backend before the policy reads it, so its verdict names the backend and the rule that allows it. Only a connection to a port the Service does not serve keeps the ClusterIP, which Cilium knows as `world`, and it reaches nothing with or without the policy. A DNS rule that lists a name allows the lookup, not the connection, so a connection to a listed name outside the cluster, such as a `**.lan` host, is still counted. Without `serviceCIDRs`, connections to a ClusterIP are counted.

`GET /metrics` serves `via_maris_egress_unlisted_total{policy_namespace,kind,destination}` and `via_maris_egress_lost_events_total{source}`. `policy_namespace` names the namespace a policy covers; it is not `namespace` because a Kubernetes pod scrape sets `namespace` to the observer's own and moves the exported value to `exported_namespace`. Each namespace and kind holds at most 4096 destinations. A destination with no event for 8 days, longer than a 7-day reading looks back, gives its slot to the next new one, and that is logged. When every slot has had an event in the last 8 days, a further destination is counted under `destination="other"` and logged, so `other` grows only while more destinations are active than a reading can name. The table for one namespace holds at most 8192 names and takes about 4.2 MiB at the 253-byte DNS name limit, and its part of a scrape about 2.7 MiB. The `other` series exists for every namespace and kind from the start, so each namespace shows before its first event.

The lost-events counter holds the events the relay reports lost, labelled with where Cilium dropped them, by the `LostEventSource` names in Cilium v1.19.0's `api/v1/flow/flow.proto`: `PERF_EVENT_RING_BUFFER` (the agent fell behind the datapath), `OBSERVER_EVENTS_QUEUE` (Hubble's events queue was full), `HUBBLE_RING_BUFFER` (a reader fell behind Hubble's ring buffer) or `UNKNOWN_LOST_EVENT_SOURCE`. A source value past those four, such as one a later Cilium adds, is counted under `source="other"`, so the label never holds more than five values. All five show from the start at 0.

The observer exits non-zero when the relay stream ends or sends a message it cannot parse, or when a policy is deleted, cannot be read, or changes to one it refuses, so each shows as the observer down.

## The web proxy

`via-maris web-proxy <web-proxy.json>` is a logged forward proxy for machines that read the open web but must fetch packages only through the gateway. It serves every web read except registries, tool downloads, and cluster, LAN and private destinations. [`web-proxy.example.json`](../web-proxy.example.json) carries every field: `listen`, the proxy's address (`:3128`); `metricsListen`, a separate address for `/metrics` and `/healthz`; `gatewayConfig`, the path of the gateway's own configuration; `unfrontedRegistries`, the path of the file below; and `refusalNote`, optional, the text that ends each refusal (`packages come through via-maris` when left out).

It accepts two request forms: `CONNECT host:443`, and an absolute-form `http://` request to port 80. Any other port, scheme or request form is refused, so it carries no SSH, SMTP or database protocol. It decides each host in this order and refuses at the first match:

1. an address literal, IPv4 or IPv6, including a name whose last label is numeric, such as `127.1` or `0x7f000001`;
2. a single-label name, which only a search domain resolves;
3. a name under `.cluster.local`, `.svc`, `.local`, `.lan`, `.internal`, `.invalid`, `.localhost` or `.home.arpa`;
4. a registry or tool-download host, from the refused set below;
5. a name that resolves to any address that is not global unicast: private, loopback, link-local, CGNAT (`100.64.0.0/10`), unique-local, unspecified (`0.0.0.0/8`, `::`), multicast, reserved (`240.0.0.0/4`), IETF protocol assignments (`192.0.0.0/24`), benchmarking (`198.18.0.0/15`), documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), Teredo (`2001::/32`) or 6to4 (`2002::/16`).

Steps 1 to 4 decide by the name alone, so a refused name is never looked up. The proxy resolves an admitted name itself, as a fully qualified name so the machine's search domains are not tried, and dials only the addresses it checked, so a name that resolves elsewhere a moment later still reaches the checked address. Host names are compared lower-case with any trailing dot removed.

A refusal answers 403 with `via-maris web-proxy: refused <host>: <reason>; <refusalNote>`. curl prints that body for an `http://` request. For a `CONNECT`, most clients print only the 403 status, and the reason is in the proxy's log. After a `CONNECT` is answered 200, the proxy reads the client's TLS ClientHello and closes the connection when its server name differs from the `CONNECT` host, or when the tunnel does not open with TLS, so a tunnel opened to an admitted name cannot name a refused one in the clear. The client sees an unexpected end of file, and the reason is in the log and the counter. A ClientHello carrying Encrypted Client Hello names the provider's public name instead of the site. When that outer name differs from the `CONNECT` host, the proxy runs it through steps 1 to 4 and closes the tunnel as `sni_mismatch` at a match, so the outer name cannot be a registry or a private name. Otherwise the tunnel is served to the checked `CONNECT` host and logged with the outer name. The name inside is encrypted, which is the same limit as a registry sharing a CDN with an admitted name, below. A client that cannot take the 200, does not finish its ClientHello within 10 seconds of it, or closes the tunnel before finishing it is counted as `failed`/`client_error`, not as a refusal. A tunnel, or an `http://` connection upgraded to another protocol, that carries no byte either way for 10 minutes is closed. On shutdown the proxy closes every open tunnel and upgraded connection before it waits up to 20 seconds for `http://` reads to finish, so each one writes its log line; a read still running at 20 seconds is cut off, logged, and the proxy still exits 0. A request that arrives after shutdown begins, before the proxy stops accepting connections, is answered 503 and counted as `failed`/`shutdown`. A name that does not resolve, or an address that cannot be reached, is answered 502. An `http://` response cut off after its headers is logged and counted as `failed`/`upstream_error`, and an `http://` connection upgraded to another protocol is counted in both byte fields until it closes.

The refused set is derived at start from two files. From the gateway's configuration it takes the host of every upstream's `url`, `files`, `index` and `sumdb`, every apt upstream's `hosts`, every pinned file's `url`, and every name the by-name front ends answer: `byName.npm.hosts` and the hosts of `byName.maven.listings`. The gateway's file is parsed strictly, as the gateway parses it, but not validated, so the proxy needs none of the gateway's store keys. [`unfronted-registries.example.json`](../unfronted-registries.example.json) is the second file. It names each registry or download host that no upstream fronts, with the route its content takes instead:

```json
{"registries": [{"host": "quay.io", "route": "a registry the image mirror does not front yet"}]}
```

Each `host` is a lower-case DNS name of two labels or more, listed once, and each `route` is required; the route is quoted in the refusal. A host both files name is refused once, with the gateway's reason. A proxy that cannot read or parse either file, or derives an empty set, exits non-zero instead of serving, because a proxy with nothing to refuse would carry every registry. A change to either file takes effect at the next start.

A refusal by host name does not see inside a tunnel. A copy of a package at a general host, such as a CDN or a mirror, is served. So is a registry that shares a CDN with an admitted name, reached by opening the tunnel under the admitted name and sending the registry's `Host` header. And a request to any served host can carry data out. What the proxy stops is a configured client: every registry an installer names by default, every registry a lockfile records, and every download host in the set.

Each request writes one JSON line to standard output with `time`, `client`, `method`, `host`, `verdict`, `reason`, `detail`, `bytes_up`, `bytes_down` and `ms`. A tunnel's line is written when the tunnel closes. `GET /metrics` on `metricsListen` serves `via_maris_web_requests_total{verdict,reason}`, where `verdict` is `served`, `refused` or `failed`, and `reason` is `connect`, `http`, `address_literal`, `single_label`, `private_name`, `private_address`, `sni_mismatch`, `not_tls`, `port`, `upstream_error`, `client_error` or `shutdown`. A registry refusal is counted under `reason="registry"` with the refused `host` as a third label, so the counter holds one series per verdict and reason and one per refused host. Every series exists at 0 from the start, each refused host's included, so a host's first refusal is an increase that `increase()` reads, not a series first seen at 1. `GET /healthz` answers 200 with the size of the refused set.

## The hold-lag report

`via-maris hold-lag <hold-lag.json> [YYYY-MM]` measures one calendar month and exits. Without a month it reads the month before the run, so a scheduler runs it on the first of each month. [`hold-lag.example.json`](../hold-lag.example.json) carries every field: `gateway`, the path of the gateway's own configuration; `goWindow`; `alertmanager`; `alertmanagerTokenFile`, optional, which sends a bearer token with each post as the re-check does; and `alertFor`. From the gateway's file it reads only `advisories.source`, `records` and `upstreams`, so it needs the records store's key alone. Each checked ecosystem's upstreams must share one hold, and that hold is what the report measures. `goWindow` must exceed the Go hold, so that a Go version first served before the window is known to have passed it.

For each of npm, PyPI, Maven and Go the run:

1. Reads the OSV export and takes every `MAL-` entry whose `published` falls in the month. Each version an entry names is listed at the earliest such entry. An entry that names its package by range alone dates nothing and is counted apart.
2. Dates each version's publication. npm uses the packument's `time`, PyPI the earliest `upload-time` among the version's files on the simple page, and Maven the `.pom`'s `Last-Modified`, trying the ecosystem's upstreams in order. For Go it reads `index.golang.org` from `goWindow` before the month to its head, keeping only the listed versions. Where none of those gives a time, the run uses the earliest `published` among the decision records the store holds. A Go version still missing that the proxy's `cached-only` path holds was first served before the window, so its lag is known only to be at least the time from the window's start to its listing. A version nothing dates is counted as undated. A version published after its listing was added to the entry later, and is counted apart.
3. Counts the dated versions whose lag passed the hold, which were still unlisted when it ended, and their share of the dated versions. The share is out of band when it passes 25% or falls below 15%. It also names the shortest whole number of days that leaves 20% or less unlisted, unless reaching it would pass a Go version's lower bound.

A month with fewer than 100 dated versions is thin: it is never out of band, and the report notes that PyPI's and Maven's holds follow npm's. Where Go's shortest hold is longer than its hold, the report notes that the gateway reads its Go index over the hold before it serves Go, so a longer hold lengthens the time a start refuses Go. Each ecosystem that is out of band gets one `ViaMarisHoldLagOutOfBand` alert, posted to `alertmanager` at severity `ticket` with its ecosystem and month as labels and ending `alertFor` after the run. Its description names the shortest hold and the `gateway` file that sets the hold. `alertFor` should run past the next month's report.

The report is written to stdout as JSON, with one log line per ecosystem. Any failure exits non-zero: a month that has not ended, an export, registry or store that cannot be read, or an alert Alertmanager refuses. A registry's 404 is not a failure, because it means the version is gone.

## Workstation route reports

A workstation reaches the gateway through settings its installer writes, and any other tool can rewrite one of them before the installer runs again. The workstation's own reporter reads them back each hour and posts the result as JSON to `POST /workstation-route`, on the same listener as the front ends:

```json
{"workstation": "dev-1", "settings": {"pip-proxy": 2, "npm-cafile": 0}}
```

`workstation` is 1 to 63 letters, digits, dots, underscores or hyphens, starting with a letter or digit. `settings` holds each setting the installer put in force, with the number of the workstation's reports in a row that have found it differing, 0 when it matches. The setting names are `uv-wrapper`, `pip-proxy`, `pip-cert`, `npm-https-proxy`, `npm-cafile` and `gradle-block`. The run is counted on the workstation, so it survives a gateway restart. A report is answered 204. A body over 4096 bytes, holding more than one JSON object, or with another field, another setting name or a count outside 0 to 1048576 is answered 400 with the reason.

`GET /metrics` serves each workstation's last report: `via_maris_workstation_route_report_timestamp_seconds{workstation}`, the Unix time it arrived, and `via_maris_workstation_route_differing_reports{workstation,setting}` for each setting it named. A setting the last report left out has no series. The gateway holds reports from at most 256 workstations. A report from a further one drops the report that arrived longest ago, and the drop is logged. Each report that names a differing setting is logged with the setting and its count.

The reports are held in memory, so a restart drops them until each workstation's next report. Nothing authenticates a report: anything that reaches the listener can post one under any workstation's name, so the series record what was reported under a name, not that the named workstation sent it. A forged report can make a name's series read clean or drifted until that workstation's next report replaces it. A flood of more than 256 invented names keeps dropping held reports, so the invented names fill the series and a real workstation's series is gone until its next report. Refusing new names at the bound would instead let 256 posts lock out every workstation that had not yet reported until the gateway restarted.

## Clamping Dependabot lockfiles

Dependabot's npm `cooldown` holds back only the direct dependency a pull request bumps; regenerating the lockfile resolves transitive ranges to the newest public versions, which can fall inside the gateway's release-age hold. `via-maris clamp-dependabot <dependabot-clamp.json>` runs one stateless pass and exits, so a scheduler runs it on an interval. [`dependabot-clamp.example.json`](../dependabot-clamp.example.json) carries every field: `gateway` (the gateway's HTTP base URL), `upstream` (the npm upstream name), `github` (`api`, `owner`, `appIdEnv`, `installationIdEnv`, `privateKeyEnv`), `maxWritesPerPass` (positive integer cap on commits, merges, comments, and branch resets per pass), and `rebaseWaitHours` (how many hours a conflicting pull request that carries only Dependabot's commits, and that the pass cannot merge, may go with no change to its head before the pass fails; 24 when left out).

A pass:

1. Mints a GitHub App installation token scoped to `contents: write` and `pull_requests: write`.
2. Scans open pull requests across non-archived repositories under `github.owner` where the author is `dependabot[bot]`, the head repository matches the base repository, every changed file is `package.json`, `yarn.lock`, or `package-lock.json`, and at least one `yarn.lock` (v1) or `package-lock.json` (v2 or v3) changed.
3. Reads each pull request's merge state. GitHub answers `mergeable: null` while it computes that state, which it does again after the head or the base moves ([GitHub Docs, Get a pull request](https://docs.github.com/en/rest/pulls/pulls#get-a-pull-request)), so a pull request read that way is left for a later pass, which reads the computed answer. A pull request that conflicts with its base is not clamped in that pass. When the conflicting branch's commits are Dependabot's followed only by this job's own commits (bot-authored, opening with the clamp or merge commit headline), the pass resets the branch to Dependabot's last commit with a forced ref update, so the next pass reads Dependabot's own change against the moved base. A reset that lands just after a Dependabot rebase puts back Dependabot's older commit, which Dependabot rebases again. When the conflicting branch carries only Dependabot's commits, the pass merges the base into it itself, because Dependabot rebuilds a branch only in its own scheduled update runs, and rejects `@dependabot rebase` from a GitHub App ("Sorry, only users with push access can use that command."). It reads the merge base and the base branch's tip from the compare API, and settles each changed file entry by entry against the merge base: a `package.json` or `package-lock.json` key by key, recursing into objects, and a `yarn.lock` entry by entry, keyed by each entry's selectors. An entry only one side changed takes that side's value, and new keys keep their place in the order. The merge commits only when every file settles that way. It leaves the branch for Dependabot when both sides changed one value, or one package's Yarn entries, differently; when a file is added or removed; when the merged lockfile leaves a dependency with no entry, or with an entry outside its range, where neither side's own copy does; or when the base branch's copy would not come back byte for byte from the form npm or Yarn writes. The merge commit has Dependabot's commit and the base tip as parents, and the base tree with the merged files over it. Its message carries `[dependabot skip]`, so Dependabot still force-pushes over it. The pass moves the branch to it with a non-force ref update, so a concurrent Dependabot push wins. The next pass clamps the merged pull request as any other. When a conflicting branch the pass cannot merge carries only Dependabot's commits and its head has not changed for more than `rebaseWaitHours`, the pass finishes the remaining pull requests and then exits non-zero naming each such pull request, so the scheduler records a failed run and alerts an operator instead of a stalled update going unnoticed. The head last changed at the later of its tip commit's committer date and the branch's last `head_ref_force_pushed` event. It moves with the head alone, so the comments that advance `updated_at` leave the wait running. A conflicting branch carrying any other commit is left as it is.
4. Fetches each pull request's base lockfile and head manifest and lockfile as raw data through the GitHub API — with no checkout and no script execution — and checks every entry of the head lockfile against `GET /verdicts/<upstream>/<package>`, including entries the pull request left as the base branch locks them, because a frozen install fetches every entry.
5. Leaves the pull request untouched when every locked version is served, logging why it was skipped.
6. When no served version satisfies a required direct or transitive semver range, or when a lockfile-only pull request (with no matching `package.json` change) would revert its locked versions back to the base branch, leaves the lockfile untouched and posts or updates one idempotent comment carrying `<!-- via-maris-clamp: head=<sha> -->` naming each blocking package, version, and refusal reason. A later pass seeing that marker for the same head SHA logs that it is already commented with the blocking reason(s) and takes no action.
7. When one or more locked entries (direct or transitive) are refused and a served version satisfies every required range, rebuilds the reachable lockfile entries deterministically — preferring the highest served version already locked on the base branch that satisfies the range (or the shared ranges of a grouped Yarn selector entry), and otherwise the highest served version from `/verdicts/` — pruning orphaned entries introduced only by the held version and preserving the lockfile's public registry host. It commits only the clamped lockfile(s) through the GitHub Git Data API using a non-force ref update (`force: false`), so a concurrent Dependabot rebase wins cleanly and is re-read on the next pass, and includes `[dependabot skip]` in the commit message so GitHub Dependabot keeps auto-rebasing and force-pushing over the clamp commit when the base branch moves ([GitHub Docs, Allowing Dependabot to rebase and force-push over extra commits](https://docs.github.com/en/code-security/dependabot/working-with-dependabot/managing-pull-requests-for-dependency-updates#allowing-dependabot-to-rebase-and-force-push-over-extra-commits)).

Every Dependabot pull request skipped during a pass is logged with its repository, number, and skip reason. Any gateway error (including 503 when advisories or decision records are unhealthy) or unexpected GitHub API error exits non-zero without writing further updates.
