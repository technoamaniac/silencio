# Overview

What silencio did over the last 24 hours, 7 days or 30 days.

## The line under the title

- **Connected to the internet:** silencio's usual DNS server answers. If not, devices using silencio can't open any site.
- **Device certificate valid until:** when the root certificate devices installed in [setup](setup.md) expires.
- **Running for:** time since silencio last started.

## The numbers

Tap (i) beside a number for what it counts.

| Tile        | Counts                                                                                             |
| ----------- | -------------------------------------------------------------------------------------------------- |
| Blocked     | requests cut off or emptied, and lookups of sites blocked whole; the labels are in [Live](live.md) |
| Cleaned     | replies silencio removed something from                                                            |
| Let through | requests to sites in your rulesets that went through unchanged                                     |
| DNS lookups | every time a device asked silencio where a site is, for any site                                   |

The line below them says how many sites your rulesets name: the first three count only those.

The chart splits blocked, cleaned and let through by hour or day.

## Bypass filtering

The red shield beside the ranges lets every device go around silencio for 5 minutes, an hour or until you end it, as if it weren't there: nothing is blocked or cleaned. Use it to check whether silencio is behind something that broke. While it lasts, the shield is filled red and a red note on every page says until when; open the shield to **End bypass**. To bypass one device instead, use [Devices](devices.md).

## The lists

- **Most blocked sites** and **Devices with the most blocked.**
- **Most used rules:** the rules that matched the most requests, with their ruleset.

Counts are kept for 30 days; individual requests are never stored.
