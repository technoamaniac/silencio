# Live

What silencio is doing right now, newest first. It starts empty each time silencio starts; nothing is kept. Tap a row for why it happened and which rule did it. **What these mean** on the page explains every label.

## Address lookups (DNS)

Before visiting a site, a device asks silencio, its DNS server, for the site's address. silencio answers in one of six ways:

| Label              | Which sites                                              | silencio's answer                                                    |
| ------------------ | -------------------------------------------------------- | -------------------------------------------------------------------- |
| passed on          | sites not in your rulesets                               | the real address, from your usual DNS; silencio never sees the visit |
| sent for filtering | sites in your rulesets                                   | its own address, so the device connects to silencio                  |
| site blocked       | sites a rule or remote list blocks whole                 | no address (`0.0.0.0`), so the device can't connect at all           |
| redirected         | sites a `$dnsrewrite` rule sends elsewhere               | the rule's site or address, so the device connects there instead     |
| bypassed           | sites in your rulesets, from a device bypassing silencio | the real address, so the device connects to the site unfiltered      |
| no answer          | any, when your usual DNS fails                           | none, so the device may not reach the site                           |

"Sent for filtering" blocks nothing by itself: it puts silencio in the middle, so it can decide request by request. Lookups are many, so only "site blocked", "redirected" and "bypassed" show until you turn the others on in **Show**.

## Web requests (HTTPS)

A device sent to silencio connects to it, thinking it is the site, and accepts it because of the certificate from [setup](setup.md). silencio reads each request, checks it against your rules and does one of four things:

| Label       | What happened                                                                                           |
| ----------- | ------------------------------------------------------------------------------------------------------- |
| cut off     | a blocking rule dropped the connection, so the app sees a network error; blocking rules default to this |
| emptied     | a blocking rule ending in `$redirect=nooptext` answered with an empty reply, so the app shows nothing   |
| cleaned     | silencio fetched the reply from the real site and removed ads or other parts from it                    |
| let through | no rule applied, or the cleaning rules found nothing, so the reply went through unchanged               |

## Common questions

- **A site I expected isn't here.** silencio only sees sites in your rulesets. Check one on the [Rulesets](rulesets.md) page.
- **"let through" where I expected a block.** No rule matched that request: compare its path with the rule's.
- **"cleaned" but the ad still shows.** It may come from another request, or the app cached it; reopen the app. If it persists, the ruleset needs updating.
- **Nothing from one device.** It isn't using silencio for DNS; see [Setup](setup.md).
- **Only "bypassed" from one device.** It is bypassing silencio, set on [Devices](devices.md) or [Overview](overview.md); its requests go straight to the sites, so they don't show.
- **Freeze** holds the list still while you read; new events wait above it.
