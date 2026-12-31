# Chimera on Android

For Android 8 or later.

## Install

1. On the phone, open the
   [releases page](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases)
   and download `chimera-VERSION-android.apk`.
2. Open the file. Android asks whether your browser may install apps. Allow
   it, go back, and choose **Install**. Google Play Protect may warn that it
   does not know the app: Chimera is not in the Play Store.
3. Open **Chimera**.

To check the download, compare its SHA-256 with `SHA256SUMS` on the releases
page.

## Add your server

Every device needs a profile of its own. Three ways:

- **The phone sets itself up.** On the phone: **Servers > Set up a new
  server**. Enter the address and password of your server, also if Chimera
  runs on it already. The phone is added to it.
- **QR code.** On a computer with Chimera: **Servers > Set up a new server**,
  with "phone" as the name of the device. Then choose that new profile and press
  **Show as QR code**. On the phone: **Servers > Scan QR code**. The computer
  shows several pictures in turn; hold the phone still until it has them all.
- **A file.** On the server, `sudo bash chimera-setup.sh add-client phone`
  makes a profile. Copy it to the phone and open it under **Servers > Import a
  profile**.

Then press **ON**. The first time, Android asks whether Chimera may set up a
VPN. Choose **OK**.

## The strongest protection

While the VPN is on, nothing goes past it, also when the connection to your
server is lost. But if Android closes Chimera, the phone goes back to its
normal internet. To prevent that:

1. Under **Settings**, press **Android VPN settings**.
2. Press the gear beside Chimera.
3. Switch on **Always-on VPN** and **Block connections without VPN**.

Android then also turns the VPN on by itself when the phone starts, and there
is no internet at all while the VPN is off. Switch both off again if you want
to use the internet without the VPN.

If the app is ended while the VPN is on, by an error or by Android, it comes
back by itself within seconds. With both switches on, the internet stays
blocked until then.

A few things go past every VPN on Android, with these switches as well:
Android's own check whether a network has internet, some traffic of your mobile
provider, such as calls over Wi-Fi, and, in the seconds after a VPN app was
ended, the names of websites that programs look up.

## Good to know

- Closing the page does not turn the VPN off. Press **OFF** on the page or in
  the notification.
- Some phones close apps to save the battery. If the VPN goes off by itself,
  allow Chimera to run in the background in Android's battery settings.
- Only one VPN can be on at a time. Turning on another one turns Chimera off.

## Update and remove

Install the new version over the old one. Servers and settings stay. To remove
Chimera, uninstall it like any app; this deletes its servers from the phone.

## What has been tested

Every version runs on emulated phones with Android 11 and 15 against real
Chimera servers in a lab, including the scan of a profile with an emulated
camera; see [release qualification](RELEASE-QUALIFICATION.md). We have not tried
it on a real phone yet. If something does not work, please open an issue with
the phone's model and Android version.

If the page stays empty or says "Checking Connection" on an older phone, update
**Android System WebView** in the Play Store.

## The key of the releases (for the maintainer)

Android installs an update only if it is signed with the same key as the
installed app. The key is made once and kept in two places: as the secret
`ANDROID_KEYSTORE_B64` of the GitHub repository, and as a private backup file.
Without it, users would have to remove the app before every update. To make
one with OpenSSL:

```sh
openssl req -x509 -newkey rsa:4096 -sha256 -nodes -days 20000 -subj "/CN=Chimera" -keyout k.pem -out c.pem
openssl pkcs12 -export -name chimera -inkey k.pem -in c.pem -passout pass:chimera -out chimera-android-key.p12
openssl base64 -A -in chimera-android-key.p12 -out chimera-android-key.txt
```

The text in `chimera-android-key.txt` is the secret. Keep the `.p12` file, and
delete the others. The password is not a secret; the file is.
