# @weight 1

The command line.  The first operand names the program, by OpenSSH's
name.  Each program's options are one declaration: what --help prints
and what its line is parsed against.  ssh-plan turns a line into
(PROGRAM WHAT STATUS) without doing it.

## programs

### OpenSSH's names

```ssh
(write (List map (fn (_ n) (if (null? (ssh-program n)) () (first (ssh-program n))))
  (list "sshd" "ssh" "ssh-keygen" "scp" "sftp" "sftp-server" "ssh-agent" "ssh-add" "dropbear" "dbclient")))
```
---
    ('server 'client 'keygen 'scp 'sftp 'sftp-server 'agent 'add () ())

### no program lists the programs, status 1

```ssh
(display (first (rest (ssh-plan ()))))
```
---
```output
x-ssh v0.1.0
Run 'x -l ssh -- <program>' with one of these programs:
'sshd' - the server
'ssh' - the client
'ssh-keygen' - the key tool
'scp' - secure copy
'sftp' - secure file transfer
'sftp-server' - the SFTP server
'ssh-agent' - the authentication agent
'ssh-add' - adds keys to the agent
```

### an unknown program lists them too

```ssh
(write (List map (fn (_ l) (first (rest (rest (ssh-plan l))))) (list () (list "dropbear"))))
```
---
    (1 1)

## plan

### --help prints the program's declaration, status 0

```ssh
(def %hp (ssh-plan (list "ssh" "--help")))
(write (list (first (Str8 split "\n" (first (rest %hp)))) (first (rest (rest %hp)))))
```
---
    ("Usage: ssh [options] destination [command]" 0)

### -V names the version, status 0

```ssh
(write (ssh-plan (list "ssh" "-V")))
```
---
    ('client "x-ssh v0.1.0\n" 0)

### an option the program does not declare is refused, status 1

```ssh
(def %sp (ssh-plan (list "sshd" "-Q")))
(write (list (first %sp) (Str8 sub 0 17 (first (rest %sp))) (first (rest (rest %sp)))))
```
---
    ('server "Invalid option -Q" 1)

## the client

### its flags become the configuration lines they stand for, then -o's, then the destination's

```ssh
(write (first (rest (ssh-plan (list "ssh" "-p" "2222" "-i" "k" "-l" "me" "-N" "-g" "-L" "8080:h:80" "-R" "9:h:9"
                                    "-o" "ServerAliveInterval=5" "-v" "you@host")))))
```
---
    ('exec "host" () ("User \"me\"" "Port 2222" "IdentityFile \"k\"" "LocalForward 8080:h:80" "RemoteForward 9:h:9" "GatewayPorts yes" "SessionType none" "LogLevel DEBUG1" "ServerAliveInterval=5" "User \"you\"") () () #f () #f ())

### the command is the operands after the destination, joined

```ssh
(write (List take 2 (rest (first (rest (ssh-plan (list "ssh" "host" "echo" "hi" "there")))))))
```
---
    ("host" "echo hi there")

### an ssh:// destination carries its user and port; -W, -F and -G ride along

```ssh
(write (first (rest (ssh-plan (list "ssh" "-F" "none" "-W" "git.example:9418" "-G" "ssh://git@example.org:2200")))))
```
---
    ('exec "example.org" () ("User \"git\"" "Port 2200") "none" "git.example:9418" #t () #f ())

### no destination is the usage, status 255

```ssh
(write (first (rest (rest (ssh-plan (list "ssh" "-v"))))))
```
---
    255

### -s names a subsystem: the command is its name

```ssh
(write (first (rest (ssh-plan (list "ssh" "-s" "h" "sftp")))))
```
---
    ('exec "h" "sftp" ("SessionType subsystem") () () #f () #f ())

### -A and -a forward the agent and do not

```ssh
(write (List map (fn (_ f) (List ref 3 (first (rest (ssh-plan (list "ssh" f "h")))))) (list "-A" "-a")))
```
---
    (("ForwardAgent yes") ("ForwardAgent no"))

### -D is a DynamicForward and -J a ProxyJump, ahead of -o's

```ssh
(write (List ref 3 (first (rest (ssh-plan (list "ssh" "-J" "a,u@b:2" "-D" "1080" "-o" "ProxyCommand x" "h"))))))
```
---
    ("DynamicForward \"1080\"" "ProxyJump \"a,u@b:2\"" "ProxyCommand x")

### -J refused as OpenSSH refuses it: twice, after a -o ProxyCommand, unreadable; -D unreadable

```ssh
(write (List map (fn (_ l) (rest (ssh-plan l)))
  (list (list "ssh" "-J" "a" "-J" "b" "h") (list "ssh" "-oProxyCommand=x" "-J" "a" "h")
        (list "ssh" "-J" "a:x" "h") (list "ssh" "-D" "bad" "h"))))
```
---
    (("Only a single -J option is permitted (use commas to separate multiple jump hops)\r\n" 255) ("Cannot specify -J with ProxyCommand\r\n" 255) ("Invalid -J argument\r\n" 255) ("Bad dynamic forwarding specification 'bad'\n" 255))

### -M is ControlMaster yes, -MM ask; -S is ControlPath; -O's command rides along, one OpenSSH knows or refused as it refuses it

```ssh
(write (list (List ref 3 (first (rest (ssh-plan (list "ssh" "-M" "-S" "/s" "h")))))
             (List ref 3 (first (rest (ssh-plan (list "ssh" "-MM" "h")))))
             (List ref 9 (first (rest (ssh-plan (list "ssh" "-O" "check" "h")))))
             (rest (ssh-plan (list "ssh" "-O" "bogus" "h")))))
```
---
    (("ControlMaster yes" "ControlPath \"/s\"") ("ControlMaster ask") "check" ("Invalid multiplex command.\r\n" 255))

### -b, -e and -f are BindAddress, EscapeChar and ForkAfterAuthentication, -f with StdinNull; -E's file and -y ride along

```ssh
(write (first (rest (ssh-plan (list "ssh" "-b" "127.0.0.1" "-e" "^A" "-f" "-E" "log" "-y" "h" "true")))))
```
---
    ('exec "h" "true" ("BindAddress \"127.0.0.1\"" "EscapeChar \"^A\"" "ForkAfterAuthentication yes" "StdinNull yes") () () #f "log" #t ())

### sshd's -4 and -6 are AddressFamily too

```ssh
(write (List map (fn (_ a) (List ref 2 (first (rest (ssh-plan a))))) (list (list "sshd" "-4") (list "sshd" "-46" "-p" "22"))))
```
---
    (("AddressFamily inet") ("AddressFamily inet6" "Port 22"))

### an ssh:// destination whose host has colons is refused, as OpenSSH refuses it; a bare IPv6 address is a host

```ssh
(import ssh/cli ssh-destination)
(write (List map ssh-destination (list "::1" "u@fe80::1%en0" "ssh://[::1]:77" "ssh://::1" "ssh://u@h:77")))
```
---
    ((() "::1" ()) ("u" "fe80::1%en0" ()) () () ("u" "h" "77"))

### -4 and -6 are AddressFamily inet and inet6, the last given winning

```ssh
(write (List map (fn (_ a) (List ref 3 (first (rest (ssh-plan a)))))
         (list (list "ssh" "-4" "h") (list "ssh" "-46" "h") (list "ssh" "-6" "-4" "h") (list "ssh" "h"))))
```
---
    (("AddressFamily inet") ("AddressFamily inet6") ("AddressFamily inet") ())

### -Q answers what is served, before any destination; a query it does not know and a bad -e refused as OpenSSH refuses them

```ssh
(write (List map (fn (_ l) (rest (ssh-plan l)))
  (list (list "ssh" "-Q" "cipher-auth") (list "ssh" "-Q" "nope") (list "ssh" "-e" "ab" "h"))))
```
---
    ((('query ("chacha20-poly1305@openssh.com" "aes128-gcm@openssh.com" "aes256-gcm@openssh.com")) 0) ("Unsupported query \"nope\"\r\n" 255) ("Bad escape character 'ab'.\n" 255))

## the server

### its flags become configuration lines ahead of the file's; -d is debug, foreground and standard error

```ssh
(write (first (rest (ssh-plan (list "sshd" "-d" "-f" "/dev/null" "-h" "hk" "-p" "2222" "-o" "PermitRootLogin=yes")))))
```
---
    ('serve "/dev/null" ("LogLevel DEBUG1" "PermitRootLogin=yes" "HostKey \"hk\"" "Port 2222") (#t #t #t () #f #f))

### the defaults: /etc/ssh/sshd_config, detached, syslog; -D -e -E -t -T

```ssh
(write (list (first (rest (ssh-plan (list "sshd"))))
             (List ref 3 (first (rest (ssh-plan (list "sshd" "-D" "-e" "-E" "log" "-t" "-T")))))))
```
---
    (('serve "/etc/ssh/sshd_config" () (#f #f #f () #f #f)) (#t #f #t "log" #t #t))

## scp

### a copy: the operands, the ssh program, and what it is given, OpenSSH's set first; SFTP by default

```ssh
(write (ssh-plan (list "scp" "-p" "-P" "2222" "-i" "k" "-o" "BatchMode=yes" "a" "b" "h:dir")))
```
---
    ('scp ('copy ("a" "b" "h:dir") "ssh" ("-x" "-oPermitLocalCommand=no" "-oClearAllForwardings=yes" "-oRemoteCommand=none" "-oRequestTTY=no" "-oForwardAgent=no" "-o" "BatchMode=yes" "-p" "2222" "-i" "k") #t #f #t) 0)

### -t and -f are the remote ends; -r rides along to either; -O is the original protocol, -s SFTP

```ssh
(write (list (first (rest (ssh-plan (list "scp" "-t" "dir")))) (first (rest (ssh-plan (list "scp" "-rf" "a" "b"))))
             (List map (fn (_ f) (List ref 6 (first (rest (ssh-plan (list "scp" f "a" "h:b")))))) (list "-O" "-s"))))
```
---
    (('to ("dir") #f #f) ('from ("a" "b") #f #t) (#f #t))

### -3 is taken, the copy going through this host as it does anyway; -4 and -6 pass to ssh in the order given

```ssh
(write (List ref 3 (first (rest (ssh-plan (list "scp" "-3" "-6" "-4" "a" "h:b"))))))
```
---
    ("-x" "-oPermitLocalCommand=no" "-oClearAllForwardings=yes" "-oRemoteCommand=none" "-oRequestTTY=no" "-oForwardAgent=no" "-6" "-4")

### a target's host and path: an IPv6 address in brackets, as OpenSSH's scp reads it; a slash or nothing before the colon a local file

```ssh
(import ssh/scp ssh-scp-client)
(write (List map (eval (lit %remote) (module ssh/scp))
  (list "h:p" "me@h:" "[::1]:/p:q" "me@[fe80::1%en0]:p" "a@b@h:p" "::1:p" ":p" "./a:b" "a/[b]:c" "plain" "[::1]" "[h]:p")))
```
---
    ((() "h" "p") ("me" "h" ".") (() "::1" "/p:q") ("me" "fe80::1%en0" "p") ("a@b" "h" "p") () () () () () () (() "h" "p"))

## sftp

### a session: ssh's argv, OpenSSH's set first, ending in the subsystem; the path, the batch, -p -r -q, -B and -R

```ssh
(write (ssh-plan (list "sftp" "-P" "2222" "-i" "k" "-o" "BatchMode=yes" "-b" "cmds" "-B" "65536" "-R" "16" "-p" "-r" "-v" "me@h:dir")))
```
---
    ('sftp ('client ("ssh" "-x" "-oPermitLocalCommand=no" "-oClearAllForwardings=yes" "-oForwardAgent=no" "-v" "-o" "BatchMode=yes" "-p" "2222" "-i" "k" "-l" "me" "-s" "--" "h" "sftp") "dir" "cmds" (#t #t #f) 65536 16) 0)

### -4 and -6 pass to ssh

```ssh
(write (List ref 1 (first (rest (ssh-plan (list "sftp" "-4" "h"))))))
```
---
    ("ssh" "-x" "-oPermitLocalCommand=no" "-oClearAllForwardings=yes" "-oForwardAgent=no" "-4" "-s" "--" "h" "sftp")

### -D runs a server directly; -S names the ssh program and -s the subsystem; no destination is the usage

```ssh
(write (list (List map (fn (_ l) (first (rest (ssh-plan (pair "sftp" l))))) (list (list "-D" "/usr/libexec/sftp-server -e") (list "-S" "/opt/ssh" "-s" "other" "-q" "h")))
             (first (rest (rest (ssh-plan (list "sftp")))))))
```
---
    ((('client ("/bin/sh" "-c" "/usr/libexec/sftp-server -e") () () (#f #f #f) 32768 64) ('client ("/opt/ssh" "-x" "-oPermitLocalCommand=no" "-oClearAllForwardings=yes" "-oForwardAgent=no" "-s" "--" "h" "other") () () (#f #f #t) 32768 64)) 1)

### a destination: [user@]host[:path], a bracketed address, sftp://user@host:port/path

```ssh
(import ssh/sftp-client ssh-sftp-destination)
(write (List map ssh-sftp-destination (list "h" "me@h:dir" "sftp://me@h:2200/d" "[::1]:x" "sftp://[::1]:22/p" "a@b@h:p")))
```
---
    ((() "h" () ()) ("me" "h" () "dir") ("me" "h" "2200" "d") (() "::1" () "x") (() "::1" "22" "p") ("a@b" "h" () "p"))

## sftp-server

### -d's directory and -R; the log's options are taken; an operand is the usage

```ssh
(write (List map (fn (_ l) (def p (ssh-plan (pair "sftp-server" l))) (if (pair? (first (rest p))) (first (rest p)) (first (rest (rest p)))))
  (list () (list "-d" "%d/up" "-R") (list "-e" "-f" "AUTH" "-l" "INFO") (list "extra"))))
```
---
    (('serve () #f) ('serve "%d/up" #t) ('serve () #f) 1)

## ssh-agent

### the mode: a daemon, -D, -d, a command, -k; -a's socket, -t's lifetime, -s and -c

```ssh
(write (List map (fn (_ l) (first (rest (ssh-plan (pair "ssh-agent" l)))))
  (list (list "-s") (list "-c" "-D" "-a" "a.sock") (list "-s" "-d" "-t" "1h30m") (list "-s" "sh" "-c" "ssh-add -l") (list "-c" "-k"))))
```
---
    (('daemon #f () () ()) ('foreground #t "a.sock" () ()) ('debug #f () 5400 ()) ('command #f () () ("sh" "-c" "ssh-add -l")) ('kill #t () () ()))

### -c with -s, -d or -D with a command, and a lifetime that does not read are refused, status 1

```ssh
(write (List map (fn (_ l) (def p (ssh-plan (pair "ssh-agent" l))) (list (Str8 sub 0 6 (first (rest p))) (first (rest (rest p)))))
  (list (list "-c" "-s") (list "-D" "sh") (list "-t" "1x"))))
```
---
    (("Usage:" 1) ("Usage:" 1) ("Invali" 1))

### a lifetime as OpenSSH's convtime reads it

```ssh
(import ssh/agent ssh-agent-seconds)
(write (List map ssh-agent-seconds (list "90" "30m" "1h30m" "2d" "1w" "1H" "" "h" "1x" "1h1")))
```
---
    (90 1800 5400 172800 604800 3600 () () () 3601)

## ssh-add

### the action: add, -l, -L, -d, -D, -x, -X; the files, -t's lifetime, -q, -k or -C, and -N

```ssh
(write (List map (fn (_ l) (first (rest (ssh-plan (pair "ssh-add" l)))))
  (list () (list "-t" "30m" "k1" "k2") (list "-l") (list "-L") (list "-q" "-d" "k1") (list "-D") (list "-x") (list "-X")
        (list "-k" "k1") (list "-C" "-N" "k1") (list "-d" "-C" "k1"))))
```
---
    (('add () () #f () #f) ('add ("k1" "k2") 1800 #f () #f) ('list () () #f () #f) ('public () () #f () #f) ('delete ("k1") () #t () #f) ('delete-all () () #f () #f) ('lock () () #f () #f) ('unlock () () #f () #f) ('add ("k1") () #f 'key #f) ('add ("k1") () #f 'cert #t) ('delete ("k1") () #f 'cert #f))

## main

### what main writes and exits through is bound in its module

main exits the process, so a spec cannot call it; this holds the names it
reaches for, from inside the module, as main sees them.

```ssh
(write (List map (fn (_ s) (not (null? (eval s (module ssh/cli))))) (list (lit File) (lit Sys))))
```
---
    (#t #t)
