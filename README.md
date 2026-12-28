<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/allodial-key-name-dark.svg">
    <img src="docs/logo/allodial-key-name.svg" alt="Allodial Key" height="72">
  </picture>
</h1>

Allodial Key is an online identity that you own, made to replace the email address your accounts
depend on now. It's one seed that you write down as 12 or 24 words, and the keys to all of your
accounts come from it.

Today anyone who gets into your email can reset your passwords, and the company that runs the
address can close it. With a key, the account only changes hands if you sign for it.

The seed stays on a small signing device that you can make from an $8 board. It shows you what
you're signing and waits for you to press a button. Your computer and phone get a lesser key that
signs you in every day. If one of them is stolen, you use the device to replace that key.

![One seed gives every key. Owner keys and device-only passwords stay on the device. The everyday key goes to the computer and the phone.](docs/drawings/keys.svg)

**This is new and nobody outside the project has reviewed it. Don't use it for anything important
yet.**


## What it does

- Signs you in at sites that take the key. None do yet, so there's a [protocol](docs/PROTOCOL.md)
  for them and a site to test with.
- Makes [passwords](docs/PASSWORDS.md) from the seed for the sites you use now. A browser extension
  or the [Android app](docs/PHONE.md) fills them in.
- Makes [passkeys](docs/PASSKEYS.md) on the device, for Chrome and Brave.
- Puts a key of yours above the server's on a [Bluesky account](docs/PUBLIC.md), so you can take the
  account back.
- Runs an [inbox](docs/INBOX.md) that only your key can open, on your own server. This one is
  experimental.


## Trying it

There's no release yet, so you have to [build it](docs/BUILDING.md). It's tested on Linux with a
LilyGO T-Display. The [app](host/README.md) also works without a board, but then the seed is on your
computer and malware could copy it. Don't flash this onto an official Jade.


## What's missing

Passwords and passkeys have only been tested on sites made for testing, and the Bluesky part with
made-up accounts. The Android app has mostly been run on an emulator. The firmware builds for
[other boards](docs/BUILDING.md#boards), and the app's tests pass on macOS and Windows, but nobody
has tried those with a real board. There's no iPhone app.


## More to read

[Why it exists](docs/PROJECT.md), [how it's designed](docs/DESIGN.md) and [what happens if something
is stolen](docs/THREATS.md).


## License

This is a fork of Blockstream's Jade under the same terms. The whole is GPL v3 ([COPYING](COPYING)),
and Blockstream's original files are MIT ([LICENSE](LICENSE)). It isn't affiliated with Blockstream.
