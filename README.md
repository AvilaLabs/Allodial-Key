<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/allodial-key-name-dark.svg">
    <img src="docs/logo/allodial-key-name.svg" alt="Allodial Key" height="72">
  </picture>
</h1>

Allodial Key is an online identity that you own, meant to replace the email address your accounts
depend on now. It's one key, written down as 12 or 24 words, and the keys to all of your accounts
come from it.

Almost every account you have began with a form that asked for your email address. If you forget the
password, the site sends a link there. So whoever can open the mailbox can take the account, however
good the password was, and the company that runs the mailbox can close it.

With a key, you give the site a public key where your email address would have been. When you come
back, the site sends you something to sign and checks your signature with it. There's no reset link,
because there's nothing for the site to reset.

Any website can accept a key. It doesn't have to register anywhere, pay anyone or ask us, and if
this project disappeared, the site would go on working. No website does it yet. The first programs
that open with a key are our own, in [Allodial Suite](https://github.com/AvilaLabs/Allodial-Suite).

> [!WARNING]
> Allodial Key is new, and nobody outside the project has reviewed it. There's no release yet. Don't
> put anything on it that you can't afford to lose.


## The words are the key

People usually take the words for a password that opens a key kept somewhere else. There's no other
place. Every key is calculated from the words, so if your computer and phone are gone, you type the
words again and have all of your keys back. The list of sites where you have accounts isn't in the
words, so keep a copy of that.

It also means that nobody can help you if you lose the words, and that somebody who finds them can
take your accounts. No website, no shop and nobody who writes to you ever needs them.


## Two kinds of keys

To sign in every day, your computer has to have a key. But computers get stolen, and some of the
programs on them are bad. So there are two kinds.

![One seed gives every key. Owner keys and device-only passwords stay on the device. The everyday key goes to the computer and the phone.](docs/drawings/keys.svg)

The **everyday key** is on your computer and phone. It signs you in, and it can't give your account
to anybody else.

The **owner key** decides whose account it is. You need it to make an account, and to replace an
everyday key that was stolen.

It's like having some money in your pocket and the rest in a safe. A thief with your laptop can sign
in as you for a while. They can't keep you out, because for that they'd need the owner key.


## Where the key is kept

You can begin with the app alone. It makes the words on your computer, and we call that a **hot
seed**. It's fine for trying things out, but a bad program on the computer could copy it.

For the long term, use a **signing device**. It's a small computer with a screen and two buttons
that does nothing but hold the key, and you can make one from an inexpensive board. It shows you
what you're about to sign and waits until you press a button. If you began with a hot seed, let the
device make new words, and the app moves your accounts over to them.


## What works today

| Part | How far it is |
|---|---|
| Signing in with a key | The [protocol](docs/PROTOCOL.md) and a website to test it with |
| [Passwords](docs/PASSWORDS.md) for the sites you use now | Calculated from your key and filled in by a browser extension or the [Android app](docs/PHONE.md). Not tested on real sites |
| [Passkeys](docs/PASSKEYS.md) | Made on the device or from a seed on your computer, for Chrome and Brave, and for Chrome on Android with the device or, as a weaker kind, without. Not tested on real sites |
| [Bluesky](docs/PUBLIC.md) | Your key stands above the server's, so you can take the account back. Tested with made-up accounts |
| [Inbox](docs/INBOX.md) that only your key opens | Experimental, on your own server |
| Computers | Used on Linux. On macOS and Windows only the automatic tests have run |
| Phones | Android, mostly tested on an emulator. There's no iPhone app |
| Signing device | Tested on a LilyGO T-Display. The software builds for [other boards](docs/BUILDING.md#boards) too |


## Trying it

You have to build it yourself for now, and [Building](docs/BUILDING.md) goes through it. The
[app](host/README.md) works without a board. Never flash this onto an official Blockstream Jade.


## More to read

- [Why it exists](docs/PROJECT.md) and what others do about the same problem
- [How it's designed](docs/DESIGN.md), with the keys and signatures
- [What happens if something is stolen](docs/THREATS.md)


## License

This is a fork of Blockstream's Jade under the same terms. The whole is GPL v3 ([COPYING](COPYING)),
and Blockstream's original files are MIT ([LICENSE](LICENSE)). It isn't affiliated with Blockstream.

The word *allodial* comes from property law. Allodial land was owned outright, with no lord above
the owner.
