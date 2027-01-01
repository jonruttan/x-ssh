# x-ssh

<p align="center"><img src="docs/bitwise-banner.svg" alt="x-ssh, with Bitwise the owl" width="100%"></p>

SSH on [x-lang](https://github.com/jonruttan/x-lang), as a lang bundle:
OpenSSH's client, server and key tool, scp, SFTP's client and server, and
the authentication agent.  It has had no independent review; see
[Security](#security).

    x -l ssh -- PROGRAM [ARGS]

The first operand names the program, by OpenSSH's name:

    sshd          the server
    ssh           the client
    ssh-keygen    the key tool
    scp           secure copy
    sftp          secure file transfer
    sftp-server   the SFTP server
    ssh-agent     the authentication agent
    ssh-add       adds keys to the agent

Each takes OpenSSH's options and reads OpenSSH's configuration files.
The ciphers, digests and key exchange are x-lang codecs, written in x
and compiled, so the bundle runs where nothing but the kernel and x are
installed (x-os).  OpenSSH's and Dropbear's clients and servers are what
it is tested against.

## Served

Every end speaks curve25519-sha256 and OpenSSH's ciphers, in its order:
chacha20-poly1305@openssh.com, aes128-ctr, aes192-ctr, aes256-ctr,
aes128-gcm@openssh.com and aes256-gcm@openssh.com, the CTR ciphers with
hmac-sha2-256 or hmac-sha2-512, their -etm@openssh.com forms first;
and zlib@openssh.com compression, once a user is in, at either end.
The key exchange is strict when the peer offers it (OpenSSH's
`kex-strict-c-v00@openssh.com` and `kex-strict-s-v00@openssh.com`, its
answer to Terrapin): KEXINIT the first packet, nothing else until
NEWKEYS, and the sequence numbers back to 0 after it, a peer that
breaks it given up in OpenSSH's words.
Authentication is by publickey and password, and from the client also
keyboard-interactive (RFC 4256), with one session a
connection: a command, or a shell on a terminal.  Keys and signatures:
ssh-ed25519, RSA (rsa-sha2-256 and -512) and ECDSA (nistp256, nistp384,
nistp521), for host keys and user keys, at either end.

- `ssh`: a command run on a host, or with none a shell, its output and
  exit status, with the client's standard input carried to it.  A
  terminal is asked for as RequestTTY says -- by default for a shell
  when standard input is one, `-t` for a command too, `-T` never -- with
  TERM, the window and the local terminal's modes; the local terminal
  is raw for the session, a
  resize is sent on, and `~.` at a line's start ends the connection (`-e`
  or EscapeChar names another character, or none).
  The configuration is
  ssh_config(5)'s: `-o` options, then `~/.ssh/config` (or `-F`'s file),
  then `/etc/ssh/ssh_config`, the first value holding, with `Host` and
  `Match` blocks and `Include`.  Each flag stands for its keyword: `-p`
  Port, `-l` User, `-i` IdentityFile, `-L` LocalForward, `-R`
  RemoteForward, `-D` DynamicForward, `-J` ProxyJump, `-g` GatewayPorts,
  `-N` SessionType none, `-s` SessionType
  subsystem (the command its name), `-n` StdinNull, `-A` and `-a`
  ForwardAgent,
  `-q` and `-v` LogLevel, `-c` Ciphers, `-m` MACs, `-C` Compression, `-4` and `-6`
  AddressFamily, `-b` BindAddress, `-e`
  EscapeChar, `-f` ForkAfterAuthentication (and StdinNull: once
  authenticated the connection goes on in the background); `-E` appends
  the log to a file and `-y` sends it to the system log; `-Q` prints the
  algorithms served of a kind; `-W host:port`
  carries standard input and
  output through the server, as a ProxyCommand wants; `-G` prints the
  settings in force.  ProxyCommand's command is run by the user's shell,
  the connection on its standard input and output; ProxyJump is made the
  command OpenSSH makes of it, `ssh` run to the last hop with `-W`, the
  hops before it its `-J`, `-F`'s file passed on.  DynamicForward is a
  SOCKS proxy, SOCKS 4, 4a and 5 without authentication, each connection
  a channel to where it asks; a RemoteForward (or `-R`) given only
  `[bind_address:]port` is the same proxy at the server's end, each
  connection the server opens asking by SOCKS where it goes, where
  PermitRemoteOpen allows.  Either end of a local or remote forward may
  be a Unix socket, a field holding `/` its path, as OpenSSH reads
  them (streamlocal); a socket listened on is made under
  StreamLocalBindMask, an old one in its place removed first under
  StreamLocalBindUnlink.  Connection sharing is OpenSSH's, its
  multiplexing protocol either end: under ControlMaster (`-M`, `-MM`
  ask) the connection listens on ControlPath (`-S`; its `%` tokens and
  `%C` expanded) for other clients, OpenSSH's or this one, each
  session or `-W` forward carried on a channel of its own, the
  descriptors the client passes its input and output, ask and autoask
  confirmed by SSH_ASKPASS, and the forwards they ask for listened for
  or asked of the server; under ControlPersist the master goes on in
  the background once its own session ends, this client its first
  passenger, until it has been idle that long.  A client finding a
  master there has it carry its forwards and then its session, under
  `-N` too, or its `-W`, the exit status the master sends its own;
  `-O check`, `exit`, `stop`, `forward` and `cancel` ask the master,
  and `-O conninfo` and `channels` print its words on the connection
  and its open channels, as OpenSSH's master words them.
  `-O proxy` puts the control connection in OpenSSH's proxy mode, the
  connection protocol itself carried over it, unpadded and in the
  clear: the client's session, forwards and `-W` run over it as over a
  connection of their own, the master numbering each proxy client's
  channels apart from the others' and passing on the connections the
  server opens for its `-R` forwards.
  Served keywords: Hostname, Port, User,
  IdentityFile (`~/.ssh/id_rsa`, `id_ecdsa` and `id_ed25519` by default;
  OpenSSH's or Dropbear's key files, a key under a passphrase among
  them), IdentityAgent (SSH_AUTH_SOCK by default; the agent's keys
  offered first, as OpenSSH orders them), CertificateFile (a user
  certificate, offered first; one at PATH-cert.pub beside a key file is
  offered after its key, as OpenSSH offers it), IdentitiesOnly, ForwardAgent
  (yes for IdentityAgent's socket, or a socket of its own),
  StrictHostKeyChecking,
  UserKnownHostsFile,
  GlobalKnownHostsFile, RevokedHostKeys (files of public keys, a line
  each, or KRLs), HostKeyAlias,
  BatchMode,
  KbdInteractiveAuthentication (ChallengeResponseAuthentication its old
  name), KbdInteractiveDevices, PasswordAuthentication,
  PubkeyAuthentication, NumberOfPasswordPrompts, LocalForward,
  RemoteForward, DynamicForward, PermitRemoteOpen, GatewayPorts, ClearAllForwardings,
  StreamLocalBindMask, StreamLocalBindUnlink, ControlMaster, ControlPath,
  ControlPersist,
  ServerAliveInterval,
  ServerAliveCountMax, ChannelTimeout (`global=`), SendEnv, SetEnv,
  RemoteCommand, ProxyCommand, ProxyJump, SessionType, StdinNull,
  LogLevel, Ciphers, MACs, Compression, IgnoreUnknown, AddressFamily,
  BindAddress, EscapeChar, ForkAfterAuthentication,
  SyslogFacility, KnownHostsCommand (run without a shell before the key
  exchange and once the server's key is in, its output read as
  known_hosts lines).  A host's addresses, IPv4 and IPv6, are tried in
  the resolver's order until one connects; a forward without an address
  listens on the loopback in each family.  A new
  host is asked about at the terminal under StrictHostKeyChecking ask,
  as OpenSSH asks; a changed key is always refused, and so is a key an
  `@revoked` line names for the host, or a RevokedHostKeys file names,
  each in OpenSSH's words.  A host certificate
  is taken when an `@cert-authority` line names its CA for the host and
  it is a host certificate, valid now, with a principal matching the
  host; otherwise its plain key is checked, as OpenSSH checks it.  A password is asked
  at the terminal with echo off, or of SSH_ASKPASS as
  SSH_ASKPASS_REQUIRE says.  A key under a passphrase is offered by its
  public half, and its passphrase asked the same way only once the server
  would take it; an empty answer, or BatchMode, passes the key over.
  Keyboard-interactive comes between keys and a password, as OpenSSH
  orders them: up to NumberOfPasswordPrompts tries, each of the
  server's prompts asked as `(user@host) prompt` the same way, echoed
  when the server says so, its name and instruction written first.
- `sshd`: the server, for the user it runs as, or, run as root, for any
  user in `/etc/passwd`: that user's authorized_keys, and the
  connection, once in, the user's -- initgroups, setgid, setuid, and
  USER, LOGNAME, HOME and SHELL from the entry.  The configuration is
  sshd_config(5)'s: `-o` options, then `/etc/ssh/sshd_config` (or `-f`'s
  file), with `Include`; `-h` adds a HostKey, `-p` a Port in place of the
  file's, `-4` and `-6` AddressFamily.  Served keywords: Port,
  AddressFamily, ListenAddress (every interface in each family by
  default), HostKey (Ed25519, RSA
  or ECDSA, one of each type, OpenSSH's or Dropbear's file; one under a
  passphrase is refused, as OpenSSH's sshd refuses it), HostCertificate
  (each beside the host key it certifies, offered under its
  -cert-v01@openssh.com algorithms), PidFile,
  AuthorizedKeysFile (each line's options held to as OpenSSH's sshd
  holds them: command, from, no-pty, no-port-forwarding,
  no-agent-forwarding, restrict and pty, expiry-time, permitopen and
  permitlisten (a forward refused logged in OpenSSH's words), and
  cert-authority with principals, a certificate its CA signed letting
  its user in; environment read and passed over; a line with tunnel
  lets no one in), AuthorizedKeysCommand (when no file's line lets a
  key in: split and its %C, %D, %U, %u, %h, %t, %f and %k expanded as
  OpenSSH's sshd does, run as AuthorizedKeysCommandUser from a path
  root owns that no one else may write, its standard error the log's,
  its output read as an authorized_keys file and taken on an exit
  status of 0), TrustedUserCAKeys (a user certificate its CA signed
  lets its user in when a principal is the user's name, as OpenSSH's sshd checks it, its force-command, source-address and
  permit-pty, -port-forwarding and -agent-forwarding extensions held to,
  each refusal logged in OpenSSH's words),
  AuthorizedPrincipalsFile and AuthorizedPrincipalsCommand (once
  either is set, a principal a line names stands in place of the user's
  name, the line's options held to as authorized_keys's are; the file
  expanded as AuthorizedKeysFile's is, and globbed; the command split
  and its %C, %D, %U, %u, %h, %t, %T, %f, %F, %k, %K, %i and %s expanded
  as OpenSSH's sshd does, run as AuthorizedPrincipalsCommandUser from a
  path root owns that no one else may write, its output read as the
  file's lines and taken on an exit status of 0), RevokedKeys (files of public
  keys, a line each: a key named, or a certificate whose key or CA is,
  is refused, logged as OpenSSH logs it; or KRLs, which revoke keys,
  their hashes, and certificates by serial or key id), PubkeyAcceptedAlgorithms,
  HostKeyAlgorithms,
  Ciphers, MACs, Compression (yes, delayed or no),
  PasswordAuthentication (checked against
  `/etc/shadow` with crypt(3)'s
  DES, `$1$`, `$5$` or `$6$`), PubkeyAuthentication,
  PermitEmptyPasswords, PermitRootLogin, MaxAuthTries,
  AllowTcpForwarding, AllowAgentForwarding (the session's SSH_AUTH_SOCK
  a socket in a private /tmp/ssh-* directory, each connection to it
  carried to the client's agent), DisableForwarding, GatewayPorts,
  ClientAliveInterval, ClientAliveCountMax, ChannelTimeout (`global=`),
  AcceptEnv, Subsystem (`internal-sftp`, served in a child of the
  server, or a command run under the user's shell), SyslogFacility,
  LogLevel, AllowUsers, DenyUsers, AllowGroups and DenyGroups (a user's
  name, case kept, and after an @ the client's address; a user's groups
  by getgrouplist; checked before any key or password, as OpenSSH's
  sshd checks them), ForceCommand (in place of the command asked, and of
  a key's command=, the one asked kept as SSH_ORIGINAL_COMMAND;
  internal-sftp served only for a subsystem).  A keyword that would
  restrict who gets in -- Match, ChrootDirectory and the like -- is
  refused rather than passed over; an algorithm list that leaves out the one
  served is refused.  Without `-D` it detaches, writing its PidFile; the
  log goes to syslog as `sshd`, or to standard error under `-e`, to a
  file under `-E`; `-d` serves one connection in the foreground; `-t`
  tests the configuration and `-T` prints it.  Each connection is served
  by a forked child, in the user's home directory; a command runs under
  the user's shell, and a session that asks for a terminal gets a
  pseudo-terminal with its TERM, window and modes, resized as the client's
  is, its shell interactive on it.  `git
  clone` over it works.
- `ssh-keygen`: `-t ed25519|ecdsa|rsa [-b bits] [-f FILE] [-C comment]
  [-N passphrase]` makes a key in OpenSSH's format -- ECDSA on 256
  bits, the default, 384 or 521, RSA on 3072, the default, or 1024 to
  16384 -- sealed under the passphrase as OpenSSH seals it
  (aes256-ctr under bcrypt-pbkdf, `-a`
  rounds, 16 by default), and says so with its fingerprint and
  randomart; `-y` prints a key file's public line, `-l` its fingerprint
  (`-v` its randomart), for Ed25519, RSA and ECDSA keys; `-p` rewrites
  a key file in OpenSSH's format under a new passphrase or none (`-P`
  the old, `-N` the new, asked at the terminal when not given), which
  turns a Dropbear key into one; `-A` makes the RSA, ECDSA and Ed25519
  host keys a server reads by default; `-F` and `-R` find and remove a
  host in known_hosts; `-s CA_KEY` certifies each public key named, as
  OpenSSH's ssh-keygen does, writing FILE-cert.pub: a user certificate,
  or a host one under `-h`, with `-I`'s key id, `-n`'s principals, `-V`'s
  validity (`from:to` or `+span`, each side relative, absolute in the
  local zone or UTC, `always` or `forever`), `-z`'s serial (`+N` counting
  up) and `-O`'s options, refusals in its words; `-k -f KRL` writes a
  key revocation list byte for byte as OpenSSH's does from files of keys
  and KRL specifications (`serial:`, `id:`, `key:`, `sha1:`, `sha256:`,
  `hash:`), `-s` the CA or `none`, `-z` its version, `-C` its comment, `-u`
  adding to it; `-Q -f KRL` checks keys against one, `-l` printing it.
- `scp`: files to and from a host, over SFTP by default, as OpenSSH's
  scp (`-s`), or in the original protocol (`-O`).  As the client it
  spawns the ssh program (`-S`, default `ssh`) with OpenSSH's options and
  passes on `-P`, `-i`, `-o`, `-F`, `-v`, `-4` and `-6`, `-r` walking directories
  and `-p` sending times; a copy between two remote hosts is carried
  through this one (`-3`, the default).  Over SFTP it asks for the sftp
  subsystem and says each failure in OpenSSH's words.  As the remote end
  (`-t`, `-f`, `-d`) it is what an OpenSSH `scp -O` reaches; OpenSSH's
  scp without `-O` reaches the SFTP server.
- `sftp`: SFTP version 3 from the client's end, as OpenSSH's sftp: the
  ssh program (`-S`, default `ssh`) spawned with OpenSSH's options and
  `-P`, `-i`, `-o`, `-F`, `-v`, `-4`, `-6` passed on, its subsystem `-s` (default
  `sftp`), or `-D`'s server run directly.  A destination is
  `[user@]host[:path]` or `sftp://[user@]host[:port][/path]`, a path to a
  file fetched.  Commands are read at the terminal or from `-b`'s file
  (`-` and `@` prefixes as OpenSSH's): cd, lcd, pwd, lpwd, ls (`-1alnrStf`),
  lls, get and put (`-p`, `-r`, globs), mkdir, lmkdir, rmdir, rm, rename,
  ln and symlink, chmod, chown, chgrp, df (`-h`), version, `!`, help,
  bye.  `-B` and `-R` set the request size and how many are in flight.
- `sftp-server`: SFTP version 3, as OpenSSH's sftp-server serves it, on
  standard input and output: files read and written at any offset,
  attributes and `ls -l` lines, directories, renames, links, and the
  extensions OpenSSH's sftp and scp ask for (posix-rename, statvfs,
  fstatvfs, hardlink, fsync, limits, expand-path, copy-data,
  home-directory, users-groups-by-id).  `-d` names the directory to start in (`%d` the home
  directory, `%u` the user), `-R` refuses every request that would change
  a file; `-e`, `-f` and `-l` are taken, and nothing is logged.
- `ssh-agent`: OpenSSH's agent protocol on a unix-domain socket (`-a`,
  by default `~/.ssh/agent/s.*`): keys and certificates added, listed,
  signed with, removed, and the agent locked under a password; a key's
  lifetime from ssh-add or `-t`.  It detaches and prints the variables'
  lines, sh's (`-s`) or csh's (`-c`, or a SHELL ending in csh); `-D`
  stays in the foreground, `-d` traces too; with a command it runs the
  command with the variables set and ends when it does; `-k` ends the
  agent SSH_AGENT_PID names.
- `ssh-add`: keys added to the agent SSH_AUTH_SOCK names, the files
  named or `~/.ssh/id_*`, a sealed one's passphrase asked for, and each
  file's certificate, `FILE-cert.pub`, added beside its key and removed
  with it; one past its end is passed over and one ending sooner lives
  until it ends.  `-t` their lifetime, `-k` keys alone, `-C`
  certificates alone, `-N` a certificate past its end added too, `-l`
  and `-L` the agent's keys, `-d` and `-D` removal, `-x` and `-X` the
  lock, `-q` quiet.  OpenSSH's agent and ssh-add work with either.
- `-V` on each but ssh-keygen, whose `-V` is a certificate's validity
  as OpenSSH's is, and `--help` from its option declaration.

The oracles in `tests/oracle/` are the live tests: `client.sh` drives
the client against a built Dropbear, `server.sh` drives the server with
Dropbear's and OpenSSH's clients, `scp.sh` runs scp from either end, and
`agent.sh` pairs ssh-agent and ssh-add with OpenSSH's and forwards the agent.
`sshd.sh` drives the client against OpenSSH's server, run unprivileged:
forwards, and Unix sockets at either end; `mux.sh` pairs its connection
sharing with OpenSSH's, either end the master; `ipv6.sh` runs either end
over `::1` beside OpenSSH's.
All but `sshd.sh`, `mux.sh` and `ipv6.sh` take a built Dropbear's directory.

`tests/linux/run.sh` is the Linux leg: password logins, which want a
shadow file and a known password, a root server's other users, and a
ControlMaster's descriptors passed on musl, and the client's
keyboard-interactive to OpenSSH's server built with PAM, run as root in
a container built from `tests/linux/Containerfile` at the declared
release, with Dropbear's and OpenSSH's clients as the oracles.

## Security

x-ssh has had no independent review.  Its tests show that it and
OpenSSH or Dropbear agree with each other, which is not evidence about a
peer that does not follow the protocol.  It is for a lab network, a
container or x-os; where a connection has to be relied on, use OpenSSH.

- **Timing.**  The ciphers, digests, key exchange and signatures are
  x-lang's codecs (`lib/x/codec`), and their arithmetic is not
  constant-time: `x25519.x`, `ed25519.x` and `ecdsa.x` say so of
  themselves, and no claim is made for RSA.  The ChaCha20-Poly1305 tag is
  compared over every byte.
- **Key exchange.**  curve25519-sha256 alone.  Another exchange is made
  when the other end starts one, and started as OpenSSH starts one: once
  a user is in, after `RekeyLimit`'s data or time, or by default after
  1 GB under ChaCha20-Poly1305 or 64 GB under AES.
- **The server.**  A connection is authenticated in the process that
  then becomes the user (`initgroups`, `setgid`, `setuid`); there is no
  privilege separation.  PermitRootLogin defaults to
  `prohibit-password` and MaxAuthTries to 6, as OpenSSH's do.  A
  password is checked against the passwd or shadow entry with x-lang's
  `Crypt`.
- **The client.**  A server's key is checked against known_hosts as
  StrictHostKeyChecking says, and a changed key is always refused.
  A certificate's CA signature is checked as it is read.
- **Random bytes** are read from `/dev/urandom`.
- **Not served:**
  security-key (`sk-`) key types,
  hostbased and GSSAPI authentication, keyboard-interactive at the
  server (OpenSSH's serves it only through PAM or BSD auth),
  and a proxy client's agent forwarding, which
  OpenSSH's master does not serve either.

## Install and test

It needs [x-lang](https://github.com/jonruttan/x-lang) at the release
`bundle.xon` declares.

    make install          # into <share>/bundles/ssh
    make test             # the spec suite
    make check            # the suite against tests/contract/known-failures.txt
    make card             # docs/card.md: its format and its rows

Set `X=/path/to/x` to use a particular x.

[docs/card.md](docs/card.md) is the card: each program's forms in
tables, and rows that `make card` runs, none of which needs a server.

## Layout

    bundle.xon            what the bundle is: name, dialect, required release, entry
    lib/ssh/run.x         the entry, ssh/run
    lib/ssh/base.x        the parts, assembled
    lib/ssh/bytes.x       the wire's encodings
    lib/ssh/transport.x   the transport layer, from either end: kex, the ciphers
    lib/ssh/session.x     the connection protocol, the client's side
    lib/ssh/mux.x         connection sharing: OpenSSH's multiplexing protocol
    lib/ssh/tty.x         a terminal's modes on the wire
    lib/ssh/config.x      ssh_config and sshd_config, as OpenSSH reads them
    lib/ssh/client.x      the client: settings, host keys, authentication, one command
    lib/ssh/server.x      the server: settings, authentication, commands, forwards
    lib/ssh/keys.x        key files, OpenSSH's (sealed or not) and Dropbear's
    lib/ssh/pubkey.x      public keys and their signatures
    lib/ssh/ask.x         secrets asked at the terminal or of SSH_ASKPASS
    lib/ssh/known.x       known_hosts
    lib/ssh/krl.x         key revocation lists, OpenSSH's KRLs
    lib/ssh/keygen.x      ssh-keygen
    lib/ssh/scp.x         scp, either end
    lib/ssh/sftp.x        SFTP, the server's end
    lib/ssh/sftp-client.x SFTP, the client's end
    lib/ssh/agent.x       ssh-agent and ssh-add, and the agent's protocol from the client's end
    lib/ssh/addr.x        addresses: a name's, in turn, and a forward's listeners
    lib/ssh/sys.x         the process: who it runs as, its children, its errors
    lib/ssh/cli.x         the command line: ssh-programs, ssh-plan, ssh-main
    tests/                the spec suite and its runner, gate, harness and oracles

## Licence

MIT No Attribution (MIT-0).
