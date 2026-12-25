# chimera.dev/configengine

Backend-neutral configuration for Chimera.

- `profile` is the typed profile model: interface and peer settings, the
  Chimera feature switches, carrier, Autopilot and post-quantum settings, key
  generation, and `EngineConfiguration`, which turns a profile into the Morph
  and Genome device configuration.
- `ordinarypolicy` decides whether an ordinary session may start, without
  looking at backend grammar, keys or the tunnel itself.
- `transactionpolicy` checks the order of endpoint changes in a configuration
  update and holds staged values until they are committed.

Parsing the AmneziaWG profile format and writing UAPI commands live in the
adapter (`integration/awg/configcompat`); this module never imports a
backend. Licensed under Apache-2.0.
