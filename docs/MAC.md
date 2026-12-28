# Chimera on a Mac

For macOS 13 or later, on Apple and Intel processors.

## Install

1. Download `chimera-VERSION-macos-universal.dmg` from the
   [releases page](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases)
   and open it.
2. Drag **Chimera** onto **Applications**.
3. Open Chimera from Applications. macOS says that it cannot check the app,
   because Chimera is not registered with Apple. Close that window. Then open
   **System Settings > Privacy & Security**, scroll down to the line about
   Chimera and choose **Open Anyway**. This is needed once per version.
4. Enter your password when macOS asks. The VPN and its kill switch need
   administrator rights. macOS asks for the password; Chimera never sees it.
5. The Chimera page opens in your browser. Import your device profile under
   **Servers**, or set up a new server there, then press **ON**.

To check the download first, compare the output of
`shasum -a 256 chimera-VERSION-macos-universal.dmg` with `SHA256SUMS` on the
releases page.

## Good to know

- Closing the page does not turn the VPN off. Press **OFF**, or quit Chimera
  under **Settings**. Opening Chimera again shows the page again.
- While the VPN is on, other devices in your home (printers, shared folders,
  AirDrop) cannot be reached. The kill switch blocks everything outside the
  tunnel, as it does on Windows and Linux.
- Another VPN, or a program that filters the network, can get in the way. Turn
  it off first.
- Connections that Safari and Apple's own programs had open before ON are cut
  by macOS, but each can still send a last packet to the website it was
  connected to. Close Safari before pressing ON if that matters to you.

## If the internet does not come back

After a crash the kill switch stays, so that nothing leaks. Open Chimera and
press **ON** to reconnect or **Restore internet** to go back to normal.
Restarting the Mac also removes it. From Terminal:

```sh
sudo /Applications/Chimera.app/Contents/MacOS/Chimera recover
```

## Update and remove

To update, press **OFF**, quit Chimera under **Settings**, and drag the new version over the old one.
Servers and settings stay.

To remove it, switch off **Start Chimera with the computer** under
**Settings**, quit, and drag Chimera from Applications to the Trash. Saved
servers are in `/var/root/Library/Application Support/Chimera`; to delete them
too:

```sh
sudo rm -r "/var/root/Library/Application Support/Chimera" /var/db/chimera
```

## What has been tested

Every version runs on GitHub's Macs with Apple and Intel processors, against
two real Chimera servers in a small Linux machine beside the Mac; see
[release qualification](RELEASE-QUALIFICATION.md). It has not been tried by us
on a Mac at home, or with a server across the internet. If something does not
work, please open an issue and say which macOS version you use.
