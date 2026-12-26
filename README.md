<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/allodial-key-name-dark.svg">
    <img src="docs/logo/allodial-key-name.svg" alt="Allodial Key" height="72">
  </picture>
</h1>

Allodial Key brings Bitcoin's way of holding a secret to online accounts.

A cheap board generates a seed and backs it up as words. It shows in plain words
what it's about to sign, and the key never leaves it. Bitcoin hardware wallets
guard coins this way. This one guards identity and recovery, the two jobs email
does for almost every account today.

Allodial land is held outright, with no lord above it. Most accounts sit under an
email provider, and whoever controls the mailbox can reset everything behind it.
An allodial key has nothing above it. The seed words are the only way back in.


## How it works

**Owner keys** stay on the device and handle the big actions, like signing up or
replacing a key.

**Everyday keys** live on the computer and handle sign-ins, so the device can stay
in a drawer. If the computer is stolen, one owner action replaces them.

Every site sees a different key and stores nothing worth stealing. One seed is
enough, and a set such as 2 of 3 works too. It only uses cryptography Bitcoin
uses.


## The inbox

Most sites will keep sending password resets by email, so an email inbox that
only the key opens is in the works. It has no password, and mail is sealed to the
key as it arrives. It's optional, and the key doesn't depend on it.


## Status

Early and experimental. It runs on a LilyGO T-Display and on a desktop emulator.
It hasn't been audited, no site supports it yet, and it shouldn't hold anything
that matters.


## More

- [The project](docs/PROJECT.md), what it's for and what's been decided
- [Design](docs/DESIGN.md) and [protocol](docs/PROTOCOL.md)
- [Threats](docs/THREATS.md), who can do what
- [The inbox](docs/INBOX.md)
- [Building and flashing](docs/BUILDING.md)
- [The computer's side](host/README.md)


## License

Forked from Blockstream's Jade, under the same terms. The collection is GPL v3
([COPYING](COPYING)) and Blockstream's original files are MIT
([LICENSE](LICENSE)). Not affiliated with Blockstream. Never flash this onto an
official Jade.
