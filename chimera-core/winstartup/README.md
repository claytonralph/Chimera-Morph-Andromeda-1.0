# chimera.dev/winstartup

Checks used by the Windows full tunnel: `VerifyLocalLockdownInterface`
confirms that the expected firewall lockdown is in place for the tunnel's
interface, and `Monitor` keeps re-checking it while the tunnel is up so a
removed policy is reported instead of going unnoticed. Installing the policy
is done by `transport/netguard` and `transport/platform`.

Licensed under Apache-2.0.
