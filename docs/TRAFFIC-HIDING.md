# Hiding traffic patterns

Someone who can watch the line between a device and its server (the Wi-Fi, the
internet provider) cannot read what is inside the tunnel. But every website has
its own rhythm of packet sizes, directions and bursts, and a program trained on
recordings of known websites can recognise which one was opened. This is called
website fingerprinting, and encryption alone does not prevent it.

**Settings > Hide traffic patterns** makes that harder. It is off by default,
because it costs data and speed. The app decides; the server follows by itself
once it runs 1.0.7 or newer. An older server ignores it, and then only what the
device sends is changed. The settings page says which of the two is the case.

## What it does

- **Two packet sizes.** Everything the server sends has the largest size. Short packets
  from the device, such as acknowledgements, all get one small size, the others the
  largest.
- **An even pace.** The server sends at 600 packets a second as long as something
  is going on: a real packet if it has one, an empty one if it has none, until a
  random budget is used up. *Strong* has twice the budget of *light*.
- **One answer for each packet.** The device sends one packet for each one it
  receives, real or empty, so its side says little new.
- A download that is larger than a page speeds up again and again. Its size shows
  anyway, and slowing it down would hide nothing.
- The first dozen packets of an activity get no empty ones, so that the small
  exchanges of a computer at rest cost nothing.

The idea of giving every page load the same shape is from RegulaTor (Holland and
Hopper, *RegulaTor: A Straightforward Website Fingerprinting Defense*, PoPETs
2022). Chimera's schedule is simpler and has not been studied by anyone else.

## What was measured

20 made-up websites, each a page with several rounds of parallel objects from 1 to
600 KB, were opened in random order through a real tunnel between isolated Linux
networks, over a simulated internet connection. Every packet on the line was
recorded, and a classifier (extremely randomised trees over sizes, counts, timing
and cumulative traffic) was trained on most visits and tested on the others.

| | Right website named | … if the end of loading is known too | Data per visit | Page loaded in |
| --- | --- | --- | --- | --- |
| Off | 92% | 93% | 710 KB | 1.2 s |
| Light | 32% | 35% | 1780 KB | 1.8 s |
| Strong | 12% | 19% | 2600 KB | 1.7 s |
| Guessing blindly | 5% | 5% | | |

The classifier knew exactly when each page was opened, and nothing else was going on in
the tunnel, both of which help it. There were six visits to each site. The numbers vary by
several percent from one recording to the next.

A 20 MiB download, which takes a fraction of a second in this lab without hiding, took
4 to 6 seconds with it. Uploads of the same size reached 30 to 75 Mbit/s. A call or a game
is held up by up to a tenth of a second in its first four seconds, then hardly at all. A
computer at rest used no more data than without hiding.

## What it does not do

- It does not make anyone invisible. The classifier is still right more often than by
  chance, and a better one, such as a deep neural network trained on more recordings,
  can do better than the one used here.
- Large pages, and large requests that the device sends, can still stand out.
- It does not hide that a VPN is used, when the device is online, how much is
  downloaded in total, or for how long.
- It does not hide anything from the server, or from the websites.
- Real websites were not tested, only made-up ones.
