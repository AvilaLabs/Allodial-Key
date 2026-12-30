"""What the setup says.  In a text, [[shown|term]] or [[term]] is a word with a definition: the window underlines it with
dots and shows the definition above it.  HELP is what the question mark opens at each step."""

import re

TERMS = {
    'board': 'A small, cheap circuit board with a screen and buttons, sold for hobby projects. It becomes an Allodial '
             'Key once this software is on it.',
    'firmware': 'The software that runs on the device itself. Installing it replaces whatever was on the board.',
    'seed': 'One very large random number that every key is made from. Whoever has it is the owner, and nobody can '
            'reset or reissue it.',
    'seed words': 'The seed written as 12 or 24 ordinary words. They rebuild every key on a new device.',
    'passphrase': 'An extra secret of your own on top of the words. The words alone then open nothing, and a forgotten '
                  'passphrase cannot be recovered.',
    '2 of 3': 'Three seeds, any two of which act for you. One lost or stolen seed is then neither a loss nor a theft.',
    'PIN': 'Six digits entered on the device itself, never on the computer. Three wrong tries erase the device; the '
           'seed words bring it back.',
    'unlock secret': 'A random secret the device gives this computer. The device needs it and the PIN together, so a '
                     'thief with the device alone cannot try PINs.',
    'passkey': 'A key for one site, which the site asks for in place of a password. The device makes it and signs with it, or the seed on this computer does.',
    'everyday key': 'A key this computer keeps for ordinary sign-ins, so the device can stay in a drawer. It can be '
                    'replaced at any time with the device.',
    'public record': 'A public list that says which server an account is at and which keys control it. Every change to it is '
                     'signed, and stays visible to everyone.',
    'server': 'The computer that has the account and its posts, such as one of Bluesky\'s. It holds keys to the account too, so '
              'that it can work for you from day to day.',
    'keyring': "The computer's own locked store for passwords. It opens when you log in.",
    'pairing file': 'A small file with the unlock secret made for the other computer. It works once, and is erased when '
                    'the other computer opens it.',
    'device only': 'Made on the device and handed over one at a time, each after an approval on its screen. A program that '
                   'takes over this computer cannot get at the others.',
    'sealed': 'Encrypted with a key that comes from the everyday key. The file is unreadable without it, and the device '
              'can always give that key again.',
    'inbox server': 'A small program that takes in mail for a domain and keeps it encrypted until this computer fetches it. '
                    'It cannot read what it keeps.',
    'claim code': 'The server prints it once, when it is first started. Whoever enters it first owns the inbox.',
    'Tor': 'A network that hides from the server where this computer is, and from the internet provider which server it '
           'talks to. It has to be running on this computer already. Tor Browser will do, while it is open.',
    'password of the seed': 'It was chosen when the seed was put on this computer. It keeps the seed from somebody who only gets '
                            'at the files, but not from a program that is there while it is typed.',
    'emergency copy': 'The same words on a second sheet, kept in another place, in case the first one burns or is lost.',
}

HELP = {
    'hot': [
        ('Why is a device better?', 'A computer runs many programs, and any one of them that is bad can watch the password being '
                                    'typed and take the seed. A device shows what it signs on its own screen and never gives '
                                    'the seed out.'),
        ('What does the password protect from?', 'From somebody who gets at the files of this computer, such as from a stolen '
                                                 'disk. The longer it is, the better. It does not help against a program that '
                                                 'watches this computer.'),
        ('I forgot the password', 'Enter the words again, and give the seed a new one. Without the words, nothing brings the '
                                  'accounts back.'),
        ('Can I use the words on a second computer?', 'No. Two copies would not know of each other\'s accounts, and either can be '
                                                      'broken into. A device can serve several computers.'),
        ('What happens when I move to a device?', 'The device makes a new seed of its own. Every place that has an account is '
                                                  'told to take the device\'s keys from then on, and the passwords made with '
                                                  'the old everyday key are marked for changing.'),
    ],
    'device': [
        ('When does the device have to be plugged in?', 'To connect a computer, to sign up somewhere new, '
                                                        'and to approve anything serious, such as a new everyday '
                                                        'key. Ordinary sign-ins need only this computer.'),
        ('Can the pairing file be stolen?', 'It opens nothing without the device and the PIN. But whoever copied it '
                                            'and then stole the device could start on the PIN, so carry it on a USB '
                                            'stick and do not send it by email.'),
        ('How do I sign in at a site?', 'Leave this app open and choose the key at the site. The question appears here, '
                                         'and the browser goes on by itself after the answer.'),
        ('A computer was lost or stolen', 'Remove it here, so that it can no longer unlock the device. Then '
                                          'replace the everyday key further down, tell the places listed there, and '
                                          'change the passwords the app marks.'),
        ('I want another seed', 'Choose Replace seed in the device\'s Options. This page then notices it and goes through '
                                'the rest. The device keeps the old seed until it is removed there too.'),
        ('Is my paper right?', 'Choose Device and then Check paper in the device\'s Options, and type in the words from the paper. It '
                               'tells you if they are the ones it has. Never type them into a computer for that.'),
        ('This computer lost its secret', 'Connect it again from another connected computer. If there is none, set '
                                          'the device up again from its seed words.'),
        ('Is new software safe to install?', 'What comes from GitHub has to be signed with the key this app knows, or it '
                                             'is refused. It never replaces a newer version with an older one.'),
        ('I changed the PIN', 'Changing it on the device disconnects every computer but the one it was unlocked '
                              'with. Add the others again.'),
    ],
    'passwords': [
        ('Where are the passwords kept?', 'Nowhere. Each one is worked out anew from the everyday key and the name of the '
                                          'site, so there is no vault to steal or to lose.'),
        ('What if the list is lost?', 'Add the same sites again and the same passwords come back. One that was changed '
                                      'since is under It doesn\'t work, at the site\'s entry. A copy avoids '
                                      'that. Backup, at the bottom of the page, makes one.'),
        ('How do I come from another password manager?', 'Choose Move from another app at the bottom of the page. It takes the names of '
                                                        'the sites from the old one, and you change them one by one.'),
        ('How does the list get to my phone or another computer?', 'The device carries it. Whenever it is unlocked here, the two '
                                                                   'lists become the same. Then plug it in there.'),
        ('What if this computer is stolen?', 'Whoever gets past its login can make every password here but the device-only '
                                             'ones. Replace the everyday key on the Device page, and this page marks the sites to change.'),
        ('Can a false site get a password?', 'Yes, if it is pasted there, and then only the password of the site it was '
                                             'copied for. The browser extension fills in at the right address only. '
                                             'The Device page has it, under In the browser.'),
        ('A password does not work', 'Perhaps it was changed on another computer, or a change was never finished. Choose '
                                     'It doesn\'t work, and the app shows the others that the site could have.'),
        ('A site refuses a new password', 'Some allow no dashes, or no more than 16 characters. Choose The site won\'t accept it, '
                                        'and then a kind that it takes.'),
        ('Two accounts at one site', 'Add the site twice, with a different name to sign in with. Each gets its own '
                                     'password.'),
        ('How long does a copied one stay?', '30 seconds. A few programs that keep a clipboard history may still '
                                             'have it after that.'),
    ],
    'inbox': [
        ('What do I need for one?', 'A domain, and a computer that is always on for the server. docs/INBOX.md goes through '
                                    'setting it up.'),
        ('What does the device do?', 'It approves what only the owner may do, such as opening a new address or releasing '
                                     'a held message. Reading takes only this computer.'),
        ('Where is my mail?', 'On this computer, encrypted with a key made from the everyday key. The server gives it out '
                              'and can delete it, but cannot read it.'),
        ('Can the inbox get at my other keys?', 'It is a program of its own, and the app hands it the key of its own '
                                                'domain only. That limits what a fault in it can do. It is no wall against '
                                                'a program that has taken over this computer.'),
        ('Can I send mail?', 'Not yet. This is for receiving, such as the messages sites send at sign-up.'),
    ],
    'accounts': [
        ('What does this protect from?', 'From losing the account. If its server shuts you out, is broken into or closes, the '
                                         'device can still say where the account is and which keys control it.'),
        ('What does it not do?', 'It does not stop the server from posting as you, and it does not save the posts. It also does not '
                                 'sign you in. Bluesky goes on with the password it has.'),
        ('How long do I have?', 'A change the server makes can be undone for 72 hours. This app looks every few hours while it is '
                                'open, so open it now and then.'),
        ('Why does it need my password?', 'Only once. The server has to sign the first change, and it asks for the password and '
                                          'for a code that it sends by email. Neither is kept.'),
        ('Who can see it?', 'The record is public. Anyone can see that the account has another key in control, but not that it is '
                            'yours, or what else that device has keys for.'),
        ('Moving to another server', 'The device can sign that. This app cannot carry the posts over yet.'),
    ],
    'welcome': [
        ('What is this for?', 'Signing in and proving who you are, without a password and without a company in '
                              'between. The inbox uses it now, and websites can add it.'),
        ('Is it a Bitcoin wallet?', 'No. It works like one, and holds an identity instead of coins. Use separate seed '
                                    'words for the two.'),
        ('What does it cost?', 'Only the board. The software is free, and there is no account.'),
    ],
    'board': [
        ('My board is not listed', 'It cannot be set up from here yet. The list of boards the software was written '
                                   'for is in the project\'s README.'),
        ('It is plugged in but not found', 'Many USB cables only charge. Try another one, and plug it straight into '
                                           'the computer.'),
        ('The computer says no permission', 'On Linux the port belongs to a group, often called dialout. Add your '
                                            'user to it, then log out and in again.'),
    ],
    'install': [
        ('Can this break the board?', 'If it stops half way, start it again. A board that belongs to a locked product, '
                                      'such as an official Jade, is refused and left unchanged.'),
        ('What is erased?', 'Everything on the board. Nothing on this computer.'),
    ],
    'seed': [
        ('One seed or 2 of 3?', 'One seed kept safely on paper suits most people. 2 of 3 suits anyone who can keep '
                                'three papers in different places.'),
        ('Are twelve words enough?', 'Yes, they are beyond guessing. Twenty-four are offered under Advanced Setup.'),
        ('What is rolling a die for?', 'The device makes good random numbers by itself. Anyone who would rather not take '
                                       'that on trust can choose Advanced Setup and mix in rolls of an ordinary die, 50 '
                                       'for twelve words. The seed is then unguessable even if the device\'s own numbers '
                                       'were not.'),
        ('Why can\'t I type or print the words here?', 'A computer that has seen the words can lose them. They belong '
                                                       'on the device and on paper only.'),
        ('I already have words', 'Choose Restore Seed on the device and enter them there.'),
    ],
    'done': [
        ('What if the device breaks?', 'Set up another one with the same seed words. Every key comes back.'),
        ('What if this computer is lost?', 'Restore the seed words on a device, connect it to a new computer, and '
                                           'replace the everyday key.'),
        ('What if I lose the words?', 'While the device works, it can move everything to a new seed. With both gone, '
                                      'nothing brings the keys back.'),
    ],
}

STEPS = {
    'welcome': ('Set up a signing device',
                'It holds your keys the way a Bitcoin hardware wallet does. They all come from one [[seed]], and '
                'nobody has it but you.',
                ['A supported [[board]] and its USB cable', 'A pen and paper', 'Somewhere private, with no camera on '
                                                                               'the paper']),
    'board': ('Connect the board', 'Choose the [[board]], then plug it into this computer.', []),
    'install': ('Install the software', 'This puts the [[firmware]] on the board and erases everything else on it.', []),
    'seed': ('Continue on the device',
             'The rest happens on its own screen, so this computer never sees the [[seed words]] or the [[PIN]]. '
             'On the T-Display the two buttons move, and both together select.',
             ['Choose One seed, or [[2 of 3]]', 'Choose Begin Setup, then Create New Seed',
              'Write the words down in order, pick the ones it asks for, then type them back if you like', 'Choose a [[PIN]] and enter it twice']),
    'done': ('The key is ready',
             'This computer now holds an [[unlock secret]] for the device, in its [[keyring]].',
             ['Put the paper somewhere safe, and think about an [[emergency copy]]',
              'Unplug the device whenever it is not needed']),
}

DEVICE = {      # the device's page, by what it finds
    'none': ('Plug in the device', 'Connect the Allodial Key to this computer with its USB cable.'),
    'off': ('Started without devices', 'This copy of the app was started with --no-device, so it does not look for one, whatever is plugged in.'),
    'choose': ('Which device?', 'More than one is plugged in.'),
    'looking': ('Looking at the device', ''),
    'updating': ('Installing the new version', 'The key and the settings stay on the device.'),
    'used': ('Another program is using the device', 'Finish there first, then try again.'),
    'denied': ('This user may not use the port',
               'On Linux the port belongs to a group, often called dialout. Add this user to it, then log out and in '
               'again.'),
    'silent': ('The device does not answer', 'It may not have the software on it yet, or it may need to be unplugged '
                                             'and plugged in again.'),
    'stuck': ('The device could not be looked at', ''),        # why is said below, and it may be something on this computer
    'blank': ('This device has no key yet', 'Set it up to make a [[seed]], or to restore one from its '
                                            '[[seed words]].'),
    'strange': ('This computer does not know the device',
                'Do not enter a PIN on it now. If it is yours, a connected computer can add this one. It makes a '
                '[[pairing file]] to bring here.'),
    'locked': ('The device is locked', 'It opens with the [[PIN]], entered on the device, and this computer\'s '
                                       '[[unlock secret]].'),
    'here': ('The seed is on this computer', 'There is no device yet. What the owner signs takes the [[password of the seed]], '
                                             'and ordinary sign-ins only the [[everyday key]].'),
    'unlocked': ('The device is unlocked', 'It locks again by itself when it is left alone, or when it is unplugged.'),
}
PASSWORDS = {   # the passwords page, by its state
    'looking': ('Passwords', ''),
    'list': ('Passwords', 'Every site gets a strong one of its own, made from the [[seed]]. Only this list of names is '
                          'kept, [[sealed]] on this computer.'),
    'nokey': ('Passwords', 'They are made from the [[everyday key]], which is not on this computer yet.'),
    'earlier': ('Passwords', 'This list was [[sealed]] with an earlier [[everyday key]]. The device can give it again.'),
    'damaged': ('Passwords', 'The list on this computer cannot be opened.'),
}
LIST_ASIDE = ('The list on this computer could not be read, so the app went on without it. What the device or a copy had is here again. '
              'What you changed after that is missing. The old file is still in the app\'s folder, as sites.damaged.')
BACKUP = 'Your [[seed]] words bring back every key, but not this list. Keep a copy of it. It is encrypted and your words open it, so it can lie anywhere.'
BACKUP_FOLDER = 'Pick a folder, such as one on a USB stick or one that syncs. The app saves a new copy there after every change. Whoever runs that folder sees that it is from this app, its size, when it changes and how often you replaced your [[everyday key]], but no site.'
BACKUP_PAPER = 'Print it and keep it with your words. It has the list as it is today, so print it again after a while.'
MOVE = ('Export your passwords from the old app or browser as a CSV file and pick that file here. Only the names of the sites and what you '
        'sign in with are taken. Then change the password at one site after the other, and keep the old app until you are through.')
TO_MOVE = 'It still has its old password, which is in your old app.'
MOVING = ('Sign in with the old password, change it there to this one, and then say so here. If the change page does not open, look for '
          'it in the settings of your account.')
ADDED = 'For a new account, sign up with this password. If the account is there already, change its password at the site to this one.'
PASSKEY = 'A [[passkey]]. The site keeps no secret of it, and only your seed can sign in there. Removing it here does not remove it at the site.'
PASSKEY_WEAK = ('A [[passkey]] made without the device, from the [[everyday key]]. Whoever opens your phone or this computer can sign in there with it. If the '
                'site has one of your device too, this one still opens the account.')
PASSKEY_OLD = 'It was made from a seed or an everyday key that has been replaced. Make a new [[passkey]] at the site, and take this one away there.'
BROWSER = 'An extension fills the passwords in, or signs in with the key where a site takes it, and only at the right address.'
BROWSER_FOLDER = 'It is added in the browser itself, once, from this folder:'
BROWSER_PASSKEYS = ('A second extension makes passkeys from your seed, for sites that take one. It answers in the place of the browser for '
                    'every site, and never sees a page.')
BROWSER_STEPS = {       # by kind of browser
    'chromium': 'Open chrome://extensions, turn on Developer mode, choose Load unpacked, and pick the folder.',
    'firefox': 'Open about:debugging, choose This Firefox, then Load Temporary Add-on, and pick manifest.json in the folder. '
               'Firefox forgets it when it closes.',
}
INBOX_OFFER = 'Mail at a domain of your own, which only this key opens. It needs an [[inbox server]] that is already running.'
INBOX_TOR = 'Go through [[Tor]]'
INBOX = {       # the inbox's page, by its state
    'none': ('Add an inbox', 'It reads mail from an [[inbox server]] of your own. A new server gives out a [[claim code]], and '
                             'one that is yours already needs none.'),
    'starting': ('{domain}', 'Starting.'),
    'running': ('{domain}', 'It opens in the browser, and fetches new mail for as long as this app is open.'),
    'stopped': ('{domain}', 'It is not running.'),
}
ACCOUNTS_OFFER = ('A Bluesky account belongs to its [[server]] as much as to you. With a key of this device in its [[public record]], '
                  'you can take it back from there.')
ACCOUNTS = {    # the page for public accounts: with nothing going on, and by the step of protecting one
    '': 'The device has a key to each of these that ranks above the [[server|server]]\'s. You only need it if something goes wrong.',
    'name': 'Its name at Bluesky, or at another service that works with it.',
    'key': 'The device makes a key for {name} alone. Approve it there.',
    'password': 'Now the [[server]] has to put that key in the [[public record]], and asks for the account\'s main password. It goes to '
                '{server} and is not kept here.',
    'step': 'This account has a second step. {server} has sent a code for it by email.',
    'code': '{server} has sent a code by email. With it the device\'s key goes in the [[public record]], above all others.',
}
CHANGES = {     # what is not as its owner left it
    'server': 'It is at another server now, {server}.', 'service': 'A service besides the server was added, changed or taken away.',
    'name': 'Its name is {name} now.', 'names': 'Another name was added or taken away.',
    'posts': 'Its posts are signed with another key now.', 'methods': 'A key for something other than posts was added, changed or taken away.',
    'keys': 'Other keys control it now.', 'closed': 'It was closed.', 'opened': 'It was closed, and is open again.',
    'written': 'Its record was written again with nothing changed.',
}
CAN_UNDO = 'If that was not you, the device can undo it until {until}.'
CAN_UNDO_PART = ('If that was not you, part of it is too old to undo. Until {until} the device can go back to how the record was on '
                 '{then}, at {there}.')
CANNOT_UNDO = 'That was on {when}. If it was not you, it is too late to undo it with this device.'
BLIND = ('There is something in this version that the device cannot read, and the device can do nothing more for this account while '
         'it is there.')
BLIND_NOW = 'So undo it, also if you made the change yourself, and make it again without that.'
FINAL = 'A key that was above the device\'s can still take this back until {final}. After that the device is safely first.'
ACCOUNTS_BEFORE = ('This device had a key in the record before, and somebody took it out. Go on only if {server} is the server you '
                   'want the account to be at.')
STANDS = {
    'below': 'Another key ranks above the device\'s, so whoever has that one can undo what you do.',
    'out': 'The device\'s key is not in the record any more, and this no longer protects the account.',
    'other': 'The device\'s key there was replaced, with its own signature. If you did that with another computer, check it here with '
             'the device. If not, somebody has your seed.',
    'older': 'The directory shows an older record than it did before. It may have a fault, or somebody may be hiding a change.',
    'closed': 'It was closed.',
}
DEVICE_ONLY = 'Make it [[device only]], for a bank and the like'
CHANGE = ('Set the new password at the site, where it may ask for the old one too. Then come back and say it is done. If you changed it '
          'on another computer already, just say which one the site has.')
TRIES = ('These are the other passwords this site could have, the likeliest first. Try them one at a time, as a site may lock you out after '
         'too many wrong ones. The app tries nothing by itself. If none of them works, have the site reset your password and choose '
         'Change password here.')
EVERYDAY = 'The [[everyday key]] lets this computer sign in without the device, and makes most passwords.'
DEVICE_TOO = 'The device has to approve it too.'
LOOK = "This site isn't in your list. It may still have your old key."
LOOK_ADDRESS = 'The app asks the site directly and not through your browser, so the site sees the address of this computer.'
LOOK_TOR = 'The app asks the site directly and not through your browser. It goes through Tor.'
LOOKED = {
    'old': 'This site still has an earlier key of yours. Whoever has that key can sign in there. Give it the new one now.',
    'listed': 'This site has your newest key. It is in your list now.',
    'unsure': 'This site has an account with your key in it, but it can\'t be shown to be yours. Anybody can make one like that, because '
              'your public keys are no secret. Nothing was changed.',
    'none': "This site doesn't know your key.",
    'higher': 'This site says it has a newer key of yours than this computer knows. If you replaced your key on another computer, bring '
              'this one up to date on the Device page first. Nothing was changed.',
    'told': 'This site has your newest key now. The old one doesn\'t open anything there any more.'}
LOOK_SHOWS = 'Look for an earlier key at'
LOOK_NO_ANSWER = "{} didn't answer, or not in a way this app understands. So it isn't known whether it has your old key."
WAYS = ("A site may also let you in without your key, with a password or a code by email for example. Then whoever has those gets in too. You "
        "can have a site allow no way in but your keys. If you lose your words after that, the account is gone. The site can't give it "
        "back, and neither can we.")
WAYS_ADDRESS = 'The app asks the site directly and not through your browser, so the site sees the address of this computer.'
WAYS_TOR = 'The app asks the site directly and not through your browser. It goes through Tor.'
WAYS_STAND = {
    'allowed': 'This site may have other ways into your account.',
    'early': 'This account had another way in before you added your key. Until {0} the site keeps it, and whoever knows it can take your key '
             'off again. So change a password that somebody may know. From {0} you can allow no other way in.',
    'none': "Only your keys open this account. That's what the site has accepted. Nobody can force it to keep to that."}
WAYS_PAPER = {
    'device': 'First show that you have your words. On the device choose Options, Device, Check paper, and type them in there. If you '
              'have several seeds, do that for each one that has a paper.',
    'here': 'First show that you have your words. Type them here from your paper.'}
WAYS_NOT_TYPED = "The words haven't been typed on the device since it was unlocked, or not those of every seed."
WAYS_NO_ANSWER = "{} didn't answer, or not in a way this app understands. So it isn't known how this stands there."
WAYS_NOT_THERE = "{} doesn't offer this. It can still let you in in other ways, a password or a code by email for example."
WAYS_REFUSED = '{} has not taken this: {}. It stands there as it did before.'
WAYS_WORDS_FIRST = 'Show first that you have your words.'
WAYS_OTHER_WORDS = 'These are the words of another seed.'
WAYS_SHOWS = 'Allow no other way in at', 'Allow other ways in again at'
PASSWORD_TOO = 'It also takes the password of the seed on this computer.'
APPROVE = {     # what a site asks for: the question, and what it means
    'signin': ('Sign in to {site}?', 'This takes the [[everyday key]] on this computer, and not the device.'),
    'key': ('Give {site} its encryption key?', 'With it the site can open and change everything it encrypts for you, now and later. If you replace the '
            '[[everyday key]], that protects only what it encrypts with the new one. It cannot sign in anywhere with it. Say yes only if you chose this there just now.'),
    'program': ('Give the program {program} its encryption key?', 'With it the program can open and change everything it encrypts for you, now '
                'and later. If you replace the [[everyday key]], that protects only what it encrypts with the new one. It cannot sign in anywhere with it. Any program on this computer can call itself '
                '{program}, so say yes only if you started it just now.'),
    'lock': ('Give Allodial Suite the key of the file \u201c{label}\u201d?', 'With it this computer can open the file. A key that was given out once '
             'cannot be taken back. If somebody else may have it, unlock the file there and lock it again. ' + DEVICE_TOO),
    'list': ('Show the program allodial-suite your list of sites?', 'It gets the name of each site, the name you sign in with, when its password '
             'was last changed and whether it is a passkey, and it keeps a sealed copy that only this app can open. It gets no password and '
             'cannot make one. After this it can ask again without a question, until you take that back on the Passwords page or replace the '
             '[[everyday key]]. A program that got the encryption key of allodial-suite before can ask for the list too.'),
    'signup': ('Register at {site}?', 'It gets a key made for this site alone, so two sites cannot tell that they know the '
                                      'same person. ' + DEVICE_TOO),
    'contact': ('Give {site} the address {address}?', 'It can then write to that address. ' + DEVICE_TOO),
    'forget': ('Take back the address from {site}?', 'It then has none to write to. ' + DEVICE_TOO),
}
UNPROVED = ('This did not come from a program that may ask for it, or it was used before or took too long. Start it again in that program. If '
            'this comes up each time, have the program ask for its encryption key again.')
ERRAND = {      # what the program that shows the list sent somebody here for
    'get': 'You came from allodial-suite for this password. Show it or copy it.',
    'add': 'You came from allodial-suite to add a site.',
    'change': 'You came from allodial-suite to change this password. Choose Change password.',
    'other': 'You came from allodial-suite because this password does not work. Choose It doesn\'t work.',
    'rename': 'You came from allodial-suite to change the name you sign in with here. Choose Change the name.',
    'remove': 'You came from allodial-suite to take this out of the list. Choose Remove.',
}
SHOWS = 'The program allodial-suite may see this list, without the passwords.'
GIVEN = ('A program that encrypts with a key from here goes on with the old one until you give it the new one. Do that soon after.')
GIVEN_HERE = (' Programs that encrypt with a key from here go on with the old one until you give them the new one. Do that soon, and before you '
              'give this computer away, because the device can no longer make the old ones.')
REPLACE = ('This is for when a computer that had the [[everyday key]] was lost or broken into. The device makes a new one '
           'for this computer. Each place that takes the key is then told, and the passwords made with the old one are '
           'marked for changing. ' + GIVEN)
REPLACE_FAR = (' This app never learned the number of the key on the computer you had before. So the new one skips to number 17, which is '
               'past any that one is likely to have had.')
HOT_REPLACE = ('This is for when somebody may have the [[everyday key]] and not the [[seed]]. If this computer was broken into, the '
               'seed may be gone too: move to a device then, without delay. Each place that takes the key is told of the '
               'new one, and the passwords made with the old one are marked for changing. ' + GIVEN)
TELL_TOR = 'Go through [[Tor]]'
ONION_SITE = '{} is an onion address. Open it in Tor Browser yourself: another browser might ask a name server for it.'
TELL_OTHER_WAY = 'Whether to go through Tor was changed in another window. Nothing was sent. Look at it, then try again.'
SPREAD = ('If somebody may have the old key, give them all the new one now. Otherwise spread it. Places told on the same '
          'evening could work out that one person has an account at each. The device signs for all of them at once either '
          'way, and each place takes the old key until it is told.')
SEED_REPLACED = ('A [[seed]] was replaced on the device. This computer still uses a key made from the old one. Continue here for a '
                 'new [[everyday key]], and for the list of what else has to change. The old seed stays on the device '
                 'until that is done. If you locked files in Allodial Suite, unlock them there and lock them again before it goes.' + GIVEN_HERE)
OTHER_SEED = ('This device has another [[seed]] than the one this computer knew. If a word or the [[passphrase]] was entered '
              'wrongly, set the device up again with the right ones. If the seed is new on purpose, continue here, and '
              'the passwords made with the old one are marked for changing.' + GIVEN_HERE)
SEEDS_ADDED = ('[[Seeds|seed]] were added on the device. Continue here for a new [[everyday key]] from all of them. Then each place is '
               'told to take the new seeds too, and until it is, the first ones alone still act for the account there. ' + GIVEN)
HOT_WARNING = ('The keys are on this computer. Whoever breaks into it can take every account for good, and nobody can give '
               'them back. A device is strongly recommended.')
HOT_EVERYDAY = 'The [[everyday key]] lets this computer sign in without the password of the seed, and makes the passwords.'
HOT_NEEDS = 'This needs a device.'
HOT_PHONE = ('A phone can sign you in and make your passwords. It gets the [[everyday key]] from this computer, and the seed stays here. It '
             'cannot make an account, replace a key or make a password that only a device can make.')
HOT_PHONE_NEXT = ('Make sure that nobody else can see this screen. On the phone, open the Allodial Key app, choose I have no device and '
                  'then My computer has the key, and hold it to this code. The code goes away after two minutes.')
HOT_PHONE_LAST = ('Type these characters on the phone. They open the code it has just read, and nothing else.')
HOT_PHONE_LONG = (' The list of sites is too long for the code. Save a copy of it on the Passwords page and open that on the phone.')
HOT_WAITS = 'This has to wait for the move to the device. Finish it on the Device page, or choose Not now there.'
HOT_MOVE = ('Every account goes over to the keys of this device. Its [[seed]] has to be new and made on the device, because the '
            'words from before have been on a computer. This computer gets a new [[everyday key]] first, and then each place '
            'is told.')
HOT_TWIN = ('This device has the same [[seed]] as this computer, where it may have been copied. Set the device up again with new '
            'words, made on the device itself.')
HOT_MOVING = ('Some accounts still answer to the [[seed]] on this computer. Move them soon: a thief who copied that seed earlier '
              'can move them first, and nobody can undo that.')
HOT_PASSKEYS = ('These [[passkey]]s were made with the old [[seed]], and it stays here until none is left. Sign in at each site with the old one, '
                'make a new one there, and take the old one away. If you don\'t need one any more, remove it on the Passwords page.')
HOT_ERASE = ('Every place listed here has moved or was left behind. An account that is not in the list, such as one made before the '
             'words were entered here, still needs the old [[seed]]. So does a file that you locked in Allodial Suite before, until you unlock it there and lock it again. '
             'After erasing the seed, only the words on paper bring it back.')
HOT = {         # starting without a device: the title, the text and the points of each step
    'warn': ('Start without a device',
             'The [[seed]] is then made and kept on this computer. It costs nothing, and can move to a device later.',
             ['Whoever breaks into this computer can take every account for good',
              'Nobody can give an account back, or stop the thief',
              'A device keeps the seed where no program can reach it. It is strongly recommended']),
    'words': ('Write these words down', 'On paper, in this order. Whoever has them owns every account, and without them a broken '
                                        'computer loses all of it. Do not photograph or save them.', []),
    'confirm': ('Check the paper', 'Enter these words from it.', []),
    'enter': ('Enter the words', 'All 12 or 24 of the [[seed words]], in order, with spaces between them. A [[passphrase]] cannot be '
                                 'used here.', []),
    'password': ('Choose a password', 'The [[seed]] is locked with it, and the app asks for it whenever the owner signs something. '
                                      'It protects from somebody who gets at the files, such as on a stolen disk. It does not '
                                      'protect from a bad program on this computer.', []),
}
ADD = ('Connect another computer',
       'The device asks for the PIN, then this computer writes a [[pairing file]]. Take it to the other computer, open '
       'this app there with the device plugged in, and choose Open pairing file.')
PHONE = ('The device asks for the PIN, then a code appears here for the phone to read. The code holds the phone\'s own '
         '[[unlock secret]], so do not let anybody take a picture of it. Without the device it opens nothing.')
PHONE_NEXT = ('On the phone, open the Allodial Key app, choose Connect there and hold it to this code. The phone\'s own camera '
              'app cannot use it. Then plug the device into the phone, which gets the [[everyday key]] and the list of sites from it. '
              'If the device stays dark, turn its plug over.')
CARRIED = {     # the list here and the one the device carries
    'never': 'Not synced with the device yet.',
    'same': 'Same list as on the device.',
    'changed': 'The device does not have the latest changes yet.',
    'software': 'The device\'s software is too old to carry the list.',
    'newer': 'The list on the device needs everyday key number {}.',
    'earlier': 'The list on the device needs an earlier everyday key.',
    'app': 'The list on the device is from a newer version of this app. Update this one, and replace that list only if that does not help.',
    'long': 'The list no longer fits on the device, which has room for about {} of these sites. The device keeps an older list. The whole one is '
            'only on this computer, so keep a copy of it, under Backup.',
    'later': 'The device takes no more changes for now. Sync again in ten minutes.',
    'closed': 'The device has a list that does not open here.',
}
CLOSED_LIST = ('The device has a list of sites that does not open with its key. The list may be from other seed words, or a word or a passphrase '
               'was entered wrongly on the device this time. Nothing was changed.')
CLOSED_FIRST = ('If you use a passphrase, enter it again on the device before you go on. With a wrong one the app makes other passwords than before.')
NOT_ITS_SEED = ('This device has another seed than this computer knows. If you use a passphrase, it may have been entered wrongly. The '
                'Device page in the app says more. Nothing was made.')
CONTINUE_FIRST = 'The seeds on the device have changed since this computer last used it. Continue on the Device page in the app first.'
SYNC_LATER = 'The device takes no more changes to its list for now. Nothing is lost. Sync again in ten minutes.'
KEY_GONE = ('That password was made from a seed that has since been replaced, with a key that neither this computer nor the device '
            'has. Use the site\'s own way to reset it.')
LOCK_SEEDS = ('This file was locked with seeds that are not here, or no longer here together. If one was replaced, the device needs to still have the '
              'old one.')
LOCK_SOFTWARE = 'The software on this device is from before files could be locked. Update it on the Device page.'
SEEDS_GONE = ('This password was made from seeds that the device does not have, or no longer has together. If you use a passphrase, it '
              'may have been entered wrongly. Otherwise use the site\'s own way to reset the password.')
NOT_CARRIED = ('This computer has its new key, but the device could not take the list with that number on it. Sync before you '
               'replace the key on another computer, or both could get the same number.')

MARK = re.compile(r'\[\[([^\]|]+)(?:\|([^\]]+))?\]\]')


SCREENS = {     # which of ui/screens to show with each step, and with each of its points
    'welcome': ['welcome'], 'board': [], 'install': [], 'seed': ['seeds', 'method', 'words', 'pin'], 'done': [],
}


def pieces(text: str) -> list:
    """The text as [(words, definition or None)]."""
    out, at = [], 0
    for m in MARK.finditer(text):
        if m.start() > at:
            out.append((text[at:m.start()], None))
        out.append((m[1], TERMS[m[2] or m[1]]))
        at = m.end()
    return out + ([(text[at:], None)] if at < len(text) else [])


def tokens(text: str) -> list:
    """The same, cut where a line may break: a list of words, each a list of pieces that stay together (a marked word
    is one piece however many words it has, and keeps the comma behind it)."""
    out, joined = [], False
    for shown, meaning in pieces(text):
        for i, part in enumerate([shown] if meaning else re.split(' +', shown)):
            if part:
                if joined and i == 0:
                    out[-1].append((part, meaning))
                else:
                    out.append([(part, meaning)])
            joined = bool(part)
    return out
