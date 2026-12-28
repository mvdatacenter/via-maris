# via-maris

`via-maris` is a package gateway. Package managers fetch through it instead of straight from public registries, and it checks each version before serving it.

A version listed as malicious in published advisory data is refused, and so is a version younger than a configured release-age hold unless the configuration carries an exception for it. The refusal names the package, the version, and the advisory or age that refused it. When the gateway cannot run a check, the install is refused.

A Go upstream can also serve a [Terraform provider network mirror](docs/configuration.md#terraform-provider-network-mirror). It lists approved provider releases and checks each requested ZIP against both the current policy and its configured SHA-256 digest.

`via-maris recheck` checks lockfiles in an organization's repositories against current advisories and alerts on each version listed as malicious. It combines locked and recently served versions into the list of versions in use, so a fix for one of them passes the hold.

`via-maris egress-observe` counts unlisted DNS requests and outbound connections before and after Cilium starts enforcing an egress policy.

`via-maris hold-lag` reports each month how many malicious versions were still unlisted when each ecosystem's hold ended.

`via-maris clamp-dependabot` clamps held npm versions in open Dependabot pull requests' lockfiles back to versions the gateway serves.

`via-maris web-proxy` is a logged forward proxy for web reads that refuses every registry and tool-download host, and every cluster, LAN and private destination, so packages still come through the gateway.

The gateway keeps nothing that cannot be fetched again from upstream. Its behaviour comes entirely from configuration: the list of upstream registries it fronts and the policy applied to each.

The name comes from the Via Maris, the Way of the Sea, the ancient road from Egypt through Galilee to Damascus.

## Running it

`docker build -t via-maris .` builds the image. [docs/configuration.md](docs/configuration.md) covers running, configuring, and pointing package managers at it.

## License

`via-maris` is free software under the GNU Affero General Public License, version 3. See [LICENSE](LICENSE).

Copyright MV Data.

## Security

Report vulnerabilities privately as [SECURITY.md](SECURITY.md) describes, not in a public issue.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).
