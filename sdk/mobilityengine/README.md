# Chimera Mobility Engine

Independent Go module: `chimera.dev/mobilityengine`.

This module owns mobility admission and state policy, including endpoint
configuration, hop/probe/automatic-operation admission, runtime arbitration,
scheduler state, mobility transitions, and CHP1 frame policy.

The device adapter retains concrete endpoint handles, sockets, encrypted packet
submission, locks, and physical timer execution.

Local `replace` directives in this source checkout are for workspace development.
Publishable manifests must resolve immutable foundation-module versions and must
not depend on local filesystem replacements.
