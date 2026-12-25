# Private enrolment files

Module `chimera.dev/platform/configstorefs`. On Windows it reads and creates
the files of offline enrolment (`chimera ordinary-identity` and
`chimera ordinary-profile`): the device's private key and its profile. Each
file is created in a private, fixed-drive NTFS directory whose protected
DACL grants access only to the current user, SYSTEM and Administrators;
reparse points and multi-link files are refused, writes are flushed, and
reads are bounded. On Linux the same commands use owner-only (0600) files in
owner-only (0700) directories through the Go standard library.

Run `go test ./...` from this directory; the Windows tests run on Windows.
