# Setup

The one page anyone on your network can open. It sets up the device it is opened on, in two steps, then checks them.

1. **Trust the certificate.** Download silencio's root certificate, install it and turn on full trust.
2. **Use silencio for DNS.** Set the device's DNS server to silencio's address.

**Check it works** then tries a trusted connection to silencio by name, which only succeeds when both steps are done.

## Why the device doesn't complain

For a site in your rulesets, silencio answers the lookup with its own address and then stands in for the site (see [Live](live.md)). The device would refuse that twice over, but doesn't:

- **The lookup:** devices take what their DNS server says; they don't check it themselves.
- **The connection:** the device expects a certificate proving it reached the real site. silencio makes one for the site on the spot, signed by its root certificate, which the device trusts since step 1.

## When it doesn't work

- **Pinned apps** accept only the site's real certificate, so they refuse silencio's. Block them whole, which works at DNS, or leave them out of your rulesets.
- **Apps that ignore added certificates,** as many mobile apps do, can't be filtered either.
- **Devices that skip your DNS server** (private DNS, DNS over HTTPS, iCloud Private Relay) never get silencio's answer.
- **"This device isn't ready":** the certificate isn't installed or fully trusted, or the DNS server isn't silencio. Redo the step the page names.
- **"This device uses a different silencio":** its DNS server is another silencio. Use this one's address in step 2.
- **If silencio stops,** devices using it can't look up any site until it is back or you undo step 2.

More in the README's [Limits](../../README.md#limits).
