# ttp: TOTP Codes in the Shell

Generate two factor authentication codes that are compatible with
Google Authenticator (a.k.a. RFC6238 TOTP) from the shell.

## References

[RFC6238](https://tools.ietf.org/html/rfc6238)

## Installing

Download `ttp` and its checksum from the
[latest release](https://github.com/dterei/ttp/releases/latest), check
them, and install `ttp` somewhere on your path (e.g., `$HOME/bin`):

    curl -fsSLO https://github.com/dterei/ttp/releases/latest/download/ttp
    curl -fsSLO https://github.com/dterei/ttp/releases/latest/download/SHA256SUMS
    sha256sum -c SHA256SUMS       # on macOS: shasum -a 256 -c SHA256SUMS
    gh attestation verify ttp --repo dterei/ttp
    chmod +x ttp && mv ttp ~/bin/

The checksum catches a damaged download. The
[build attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations),
checked with the [GitHub CLI](https://cli.github.com/), proves the file
was built from this repository by its release workflow and not changed
since. Skip that step if you don't have `gh`.

`ttp` is a self-contained bash script; the TOTP code calculation
(base32 decoding, and HMAC with SHA-1, SHA-256 or SHA-512) is
implemented in bash itself.

### Required dependencies

| Dependency | Used for |
| --- | --- |
| bash | Running `ttp`. |
| [GnuPG](https://gnupg.org/) (`gpg`), 2.1 or later | Encrypting the stored keys with a passphrase. |
| `mkdir` | Creating the key directory. |
| `mv`, `rm` | Replacing a key file when saving or re-encrypting it. |
| `date` | Reading the current time, on bash older than 5.0 only. |

`mkdir`, `mv`, `rm` and `date` come with every Linux distribution and
macOS. gpg-agent, which comes with GnuPG, is used when gpg asks for
your passphrase, and not at all with `ttp -n` (see below). With GnuPG
2.1.11 and older, gpg can only ask for it if `gpg-agent.conf` has
`allow-loopback-pinentry` in it; `ttp -n` needs no such setting.

### Optional dependencies

`ttp` uses these if they are installed and works without them.

| Dependency | Used for | Without it |
| --- | --- | --- |
| `wl-copy` (from [wl-clipboard](https://github.com/bugaevc/wl-clipboard); Linux, Wayland) | Copying the code to the clipboard. | The code is printed, or copied with `xclip`/`xsel` if available. |
| `xclip` or `xsel` (Linux, X11) | Copying the code to the clipboard. | The code is printed. |
| `pbcopy` (built into macOS) | Copying the code to the clipboard. | The code is printed. |
| `zbarimg` (from [zbar](https://github.com/mchehab/zbar)) | `-c` and `-C`: reading QR codes from the screen (X11 only). | You type or paste in the key. |
| [`qrencode`](https://fukuchi.org/works/qrencode/) | `-v`: showing a key as a QR code. | `-v` doesn't work. |
| `display` (from [ImageMagick](https://imagemagick.org/)), `xv` or `xloadimage` | `-v`: showing the QR code in a window (X11 only). | The QR code is drawn in the terminal. |
| `sync` | Writing a new key file to disk before it replaces the old one. | A power cut just after saving a key could lose it. |
| `stty` | Turning the terminal's echo back on if you interrupt a passphrase prompt (gpg doesn't, and neither does bash older than 4.4). | You type `stty echo` yourself. |
| `gsettings` (GNOME) | Warning you if GNOME is set to cache your GPG passphrase indefinitely. | The check is skipped. |

`sync` and `stty` also come with every Linux distribution and macOS.

## Using

* `ttp [-n] [-x]` _service_ - get token for _service_
* `ttp -[x]c` _service_ - record seed for new _service_
* `ttp [-n] -[x]v` _service_ - view qrcode for _service_
* `ttp -[x]r` _service_ - re-encrypt _service_'s key with current settings
* `ttp -[x]R` - re-encrypt all keys with current settings and one new passphrase
* `ttp -[x]C` - import all keys from a Google Authenticator export
* `ttp -l` - list services setup
* `ttp --version` - print the version of `ttp`
* `ttp --completion bash|zsh` - print a tab completion script for your shell

Codes are copied to the clipboard you paste from with Ctrl-V (or
Cmd-V on macOS) when a clipboard tool is available. Adding `x` to a flag
(`-x`, `-xc`, `-xv`, `-xr`, `-xR`, `-xC`) disables use of the clipboard,
X11 and Wayland even when they are available: codes are printed, keys
are typed or pasted in, and QR codes are drawn in the terminal. On
macOS, `ttp` copies codes with `pbcopy` and otherwise works as with
`x`, whatever X11 programs are installed.

For a code, and for `-v`, gpg asks for your passphrase, on the
terminal. It asks through gpg-agent, which can remember a passphrase and
answer with it the next time: for ten minutes after it was last used,
and two hours at most, unless you have set it otherwise. Whether it
remembers this one depends on the versions of GnuPG and its libraries
on your system. Where it does (GnuPG 2.5.24 on macOS, for one), a second
`ttp github` soon after the first doesn't ask, and neither does
`ttp -v github`, which shows the key itself.

With `-n` first (`ttp -n github`, `ttp -n -x github`, `ttp -n -v
github`), `ttp` asks for the passphrase itself and hands it straight to
gpg. gpg-agent is then not used at all, so nothing can remember the
passphrase, and it is asked for every time; and it works where
gpg-agent can't be started. `ttp` also reads a passphrase a little
differently from gpg's own prompt, which turns a tab into a space,
drops control characters, takes a question mark alone for a request
for help, and takes no passphrase longer than 255 bytes (501 with
GnuPG 2.1); with GnuPG 2.2 and older it also drops, in some locales,
those of macOS among them, parts of many characters that aren't ASCII.
If your passphrase is one that gpg's prompt wouldn't take as you type
it, a key that `ttp` saved may open only with `-n`; `ttp` says so when
it saves a key under a passphrase with a tab or a control character in
it, one longer than 255 bytes, or a question mark alone. The other
modes (`-r`, `-R`, `-c` and `-C`) always ask as `-n` does, as they
check the passphrase or use it more than once.
`ttp`'s own prompt is on the terminal wherever its output and messages
are sent, so it still shows with `ttp -n -x github 2> /dev/null`.

If a code has 5 seconds or less left, `ttp` says so, since a code
pasted that late can arrive after it has expired. Many sites accept a
code for a little while after that, but if one is rejected, run `ttp`
again for the next code.

All your keys share one passphrase. The first key you add asks for it
twice; after that, `ttp -c` and `ttp -C` ask once and check it opens
your newest key, so a typo can't save a key you can't open. A mistake
there gets two more tries.

Keys are encrypted with AES-256, and your passphrase is hashed with
SHA-512 as many times as gpg allows. Keys saved by older versions of
`ttp`, or with older gpg, may use weaker settings, and ones saved with
gpg before 2.1 have no integrity check: `ttp -l`, and getting a code,
warn about these. `ttp -r` _service_ re-encrypts one with the current
settings, keeping its passphrase, and only replaces the key file once
the new one is written.

If a key file has been damaged or changed since it was saved, `ttp` says
that it couldn't decrypt it, and stops, rather than give a code, even
where `gpg.conf` has gpg go on with such a file (`ignore-mdc-error`).
For the same reason it won't open a key file that has no integrity
check, other than those old ones from gpg before 2.1; it says how gpg
can still get the key out of one. Nor does it save one: if a setting in
`gpg.conf`, such as `rfc2440`, has gpg leave the check out, `ttp` says
so and keeps nothing. Damage near the start of a key file gpg can't
tell from a wrong passphrase, so of such a file `ttp` says that your
passphrase doesn't open it.

Nor will `ttp` use a file that isn't made up as a key file is, of one
message encrypted with a passphrase and nothing else. From other files
gpg can give a key whatever passphrase you typed: it decrypts what is
also encrypted to your public key with your private key, and copies out
what isn't encrypted at all. While a file that `ttp` won't use, a
damaged one, or one that holds no valid key is the newest in your key
directory, `ttp -c` and `ttp -C` save nothing, as they check your
passphrase against the newest key there: move the file away.

`ttp -R` re-encrypts every key at once, and is how to change your
passphrase. Keys saved by older versions of `ttp` may each have their
own passphrase; `ttp -R` gives them all the same one. It asks for your current
passphrase and a new one (which can be the same), then tries each key
with every passphrase that has worked so far. It only asks about a key
that none of them open, so you type each old passphrase once; leave the
answer empty to skip that key. Keys that are skipped, or can't be
re-encrypted, are left as they were and listed at the end, and running
`ttp -R` again is safe.

Service names are used as file names, so they can't contain `/` or
control characters, or start with `-` or `.`. (`ttp` 1.2 could save a
key under a name with a control character in it, from a QR code or a
file with Windows line endings. Such a key still works, and Tab
completion types its name, but it is easier renamed:
`cd "${XDG_CONFIG_HOME:-$HOME/.config}/ttp" && mv $'github\r.gpg' github.gpg`.)

Wherever `ttp` shows a name or an account's label on the terminal, a
character that would act on the terminal is shown as `?`, and so are
the commonest of the characters that don't show at all; `ttp -l` prints
names as they are when its output goes to a program or a file. In a
locale that isn't UTF-8 `ttp` can't take the terminal for a UTF-8 one,
and shows `?` for many characters beyond ASCII too. On most systems
that is so when `LANG` is unset or `C`, and also when it names a locale
the system hasn't got, as can happen over `ssh` or in a container:
`locale -a` lists the ones it has. The names themselves are not changed.

A key can be a base32 secret or an `otpauth://totp/` URI, such as the
ones in QR codes. URIs may set `digits` (1 to 10), `period`, and
`algorithm`: `SHA1` (the default), `SHA256` or `SHA512`.

### Tab completion

`ttp` can complete service names and flags when you press Tab. Add one
line to your shell's startup file:

    # ~/.bashrc
    eval "$(ttp --completion bash)"

    # ~/.zshrc, after compinit
    source <(ttp --completion zsh)

Completion lists the files in your key directory; it doesn't decrypt
anything or ask for your passphrase.

### Importing from Google Authenticator

In Google Authenticator, choose "Transfer accounts", then "Export
accounts". The app shows one or more QR codes, each holding several
accounts. Run `ttp -C` with the QR codes on screen (this needs X11 and
`zbarimg`), or paste their `otpauth-migration://` URIs when asked. For
each account, `ttp` suggests a name made from its issuer, such as
`github`: press Enter to use it, type another name, or answer `n` to
skip the account. It then asks for your keys' passphrase (twice, if
these are your first keys).

A terminal only takes so long a line (1024 characters on macOS), and
the URI of a large export is longer. If `ttp` says an export is bad,
pipe it in rather than paste it:

    pbpaste | ttp -C                        # macOS
    wl-paste | ttp -C                       # Linux, Wayland
    xclip -o -selection clipboard | ttp -C  # Linux, X11

`ttp -C < file` works too. What is piped in or read from a file is read
to its end, empty lines and all, and is what `ttp` imports, whatever QR
codes are on screen; the questions are still asked on the terminal.

`ttp` imports nothing from an export it can't read, so one that was cut
short isn't taken for a smaller one. A cut that falls just after an
account leaves an export that can be read, but without its end, where
Google Authenticator says how many parts there are: pasted at the
terminal, such an export is refused too. Piped in or read from the
screen it is imported, as another program may have written it that
way, and `ttp` says so: check that all its keys are there. When an
export is split over several QR codes, `ttp` says which part each one
is: import them all before removing anything from your phone.

To import a single account, run `ttp -c` _service_ with the QR code on
screen, and answer `y` when `ttp` asks about that account, or paste the
code's URI at the key prompt.

Counter-based (HOTP) accounts are skipped, and accounts using MD5 are
rejected.

## Get involved!

We are happy to receive bug reports, fixes, documentation enhancements,
and other improvements.

Please report bugs via the
[github issue tracker](https://github.com/dterei/ttp/issues).

Master [git repository](https://github.com/dterei/ttp):

* `git clone https://github.com/dterei/ttp.git`

### Running the tests

    bash test/run-tests.sh

The tests need only bash and gpg, and leave your keys alone: they use a
temporary directory and their own GnuPG home. If
[`oathtool`](https://www.nongnu.org/oath-toolkit/) is installed, they
also check `ttp`'s codes against it; if zsh is, its tab completion; and
if python3 is, what `ttp` does on a real terminal, which
`test/terminal.py` gives them.
They run `ttp` with whichever bash runs the test script, so
`/bin/bash test/run-tests.sh` on macOS tests the system's bash 3.2.

For every pull request, GitHub Actions runs the tests on Linux and macOS,
with each bash release from 3.2 to 5.3, and with the older GnuPG of four
Ubuntu releases (2.1.11, 2.2.4, 2.2.19 and 2.2.27), and runs
[ShellCheck](https://www.shellcheck.net/) on the scripts.

## Authors

David Terei.

## Acknowledgments

`ttp` is a fork of [`ga`](https://github.com/scslab/ga), written by
David Mazières.

## License

Copyright 2014-2015 David Mazières.
Copyright 2026 David Terei.

`ttp` is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free
Software Foundation, either version 3 of the License, or (at your
option) any later version. See [COPYING](COPYING) for the full text.

This program comes with ABSOLUTELY NO WARRANTY. This program REDUCES
YOUR SECURITY by making two-factor authentication not really two
factor. You may decide using this program is useful where the
alternative is only one factor authentication, but that is your
decision alone. The author DOES NOT REPRESENT THIS SOFTWARE AS MORE
SECURE THAN ANY ALTERNATIVE; it most likely is less secure.
