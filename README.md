# netdns

[![Support netdns on Ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/sickl8)

Runs a command in Termux with its DNS lookups to `localhost:53` answered by
Android's own resolver (`netd`), so they follow the phone's Private DNS setting.
No root needed.

It is for Linux binaries (static Go, musl, etc.) that read `resolv.conf` and
expect a DNS server on port 53, which Android apps aren't allowed to open.

## Install

In Termux:

    curl -fsSL https://raw.githubusercontent.com/sickl8/netdns/main/install.sh | bash

It downloads and builds `netdns`, then asks:

- which DNS lookups should go through Android: all of them, only localhost,
  localhost and Google, or addresses you type
- whether every new bash session should use it automatically

It backs up `~/.bashrc` and any existing settings before changing them. Run it again
to change your answers. To remove `netdns`, add `-s -- --uninstall` after `bash`.

To choose which DNS server Android uses, go to Android's Settings and search for
"Private DNS".

## Use

If you chose automatic start, open a new session and use Termux as usual. Otherwise:

    netdns COMMAND [ARGS...]

With automatic start:

- For a normal shell in the same session, for example to use `proot` or `strace`,
  type `exit 99`. Starting `bash` again isn't enough: everything started inside
  `netdns` stays inside it.
- If `netdns` is missing or can't start, you get a normal shell.
- Scripts that don't start from a shell, such as Termux:Boot and Termux:Widget,
  aren't covered. Put `netdns` in front of the command there.

<details>
<summary>Set it up by hand</summary>

    clang -O2 -Wall -Wextra -o netdns netdns.c
    cp netdns $PREFIX/bin/
    mkdir -p ~/.config
    echo '*' > ~/.config/netdns.conf    # every DNS server, not just localhost

For automatic start, put this at the top of `~/.bashrc`:

```bash
# Run interactive shells inside netdns. "exit 99" drops to a normal shell.
if [[ $- == *i* && -z ${NETDNS:-} ]] && command -v netdns >/dev/null; then
    NETDNS=1 netdns bash
    rc=$?
    # 99: you asked for a normal shell. 125: netdns couldn't start.
    [[ $rc == 99 || $rc == 125 ]] || exit $rc
    unset rc
fi
```

</details>

## Redirecting other DNS servers

Some programs ignore `resolv.conf` and always ask a fixed server such as Google's
8.8.8.8. Use `-d` to choose which servers to answer for, with an address, a quoted
glob or `localhost`:

    netdns -d 8.8.8.8 -d 8.8.4.4 COMMAND
    netdns -d '8.8.*' -d '2001:4860:*' COMMAND
    netdns -d localhost -d 8.8.8.8 COMMAND
    netdns -d '*' COMMAND                        # every DNS server, localhost included

`-d` replaces the default, so add `-d localhost` if you still want localhost.

To make it permanent, list them in `~/.config/netdns.conf` (or
`$XDG_CONFIG_HOME/netdns.conf`, if you have that variable set), separated by spaces,
commas or new lines:

    localhost
    # Google
    8.8.8.8 8.8.4.4
    2001:4860:4860::*

The first of these that lists any address is used, on its own: `-d`, the config
file, localhost. `-c FILE` reads another file instead of the usual one, so
`-c /dev/null` goes back to localhost.

IPv6 globs match the short lowercase form of an address, such as
`2001:4860:4860::8888`.

## How it works

It listens on a random local port and passes raw DNS queries to `netd`.
Using seccomp and ptrace, it intercepts only `connect`, `sendto`, `sendmsg` and
`sendmmsg`, and points anything aimed at port 53 of a chosen address to itself.
Other system calls run at normal speed.

## Why not just use proot?

`proot -p` can also get around the port 53 restriction, by moving ports below 1024
up by 2000. If all you need is DNS, `netdns` is a better fit:

- **It includes the DNS part.** `proot` only moves the port. You would still have to
  run your own DNS server there that passes queries to `netd`.
- **It's faster.** Both use ptrace, which pauses a program at chosen system calls.
  `proot` has to handle every call that takes a file path, because its main job is
  changing how the filesystem looks. `netdns` handles only four network calls.
- **It changes less.** File paths and all other ports are left alone.
- **It can redirect other servers,** such as 8.8.8.8. `proot -p` only changes the
  port, not the address.

Approximate times on one phone (Galaxy S21), which vary from run to run:

| | Plain | netdns | proot -p |
|---|---|---|---|
| 20,000 file checks | 0.2 s | 0.2 s | 1.4 s |
| 200 program launches | 1.7 s | 2.0 s | 5.7 s |

Use `proot` if you need what it's made for: a different root filesystem, bind
mounts or fake root.

## Limits

- aarch64 only; tested on one phone (Android 15, kernel 5.4).
- `proot`, `strace` and debuggers don't work inside it, and it can't run inside
  `proot` or another `netdns`.
- Only plain DNS on port 53 is redirected, not a program's own DNS over HTTPS or TLS.
- Programs see the redirected address (127.0.0.1 and a random port) as the server.
- If the command leaves something running in the background, a helper process stays
  until that exits. Killing the helper kills it too.

## License

[MIT](LICENSE)
