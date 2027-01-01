# sshd, the server
# @weight 2
# @timeout-scale 4

The server's settings, from configuration lines as OpenSSH reads them,
and its password check.  Serving -- the key exchange from the server's
end, publickey and password authentication under the settings, a command
on three pipes, direct-tcpip channels for a client's forwards and
listeners for its remote forwards, keepalives and the channel timeout,
the environment AcceptEnv takes, the background, the pidfile and the log
-- is proven live by tests/oracle/server.sh, with Dropbear's client,
OpenSSH's and git as the oracles.

## settings

### OpenSSH's defaults

```ssh
(import ssh/server ssh-server-settings)
; the listeners' order is the system's: they have a spec of their own
(display (Str8 join "\n" (List filter (fn (_ l) (null? (Str8 index-of "listenaddress" l)))
  (Str8 split "\n" ((eval (lit %print) (module ssh/server)) (ssh-server-settings ()))))))
```
---
```output
port 22
addressfamily any
hostkey /etc/ssh/ssh_host_rsa_key
hostkey /etc/ssh/ssh_host_ecdsa_key
hostkey /etc/ssh/ssh_host_ed25519_key
pidfile /var/run/sshd.pid
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2
authorizedkeyscommand none
authorizedkeyscommanduser none
passwordauthentication yes
pubkeyauthentication yes
pubkeyacceptedalgorithms ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256
forcecommand none
trustedusercakeys none
authorizedprincipalsfile none
authorizedprincipalscommand none
authorizedprincipalscommanduser none
revokedkeys none
ciphers chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com
macs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512
compression yes
hostkeyalgorithms ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256
permitemptypasswords no
permitrootlogin prohibit-password
allowtcpforwarding yes
gatewayports no
clientaliveinterval 0
clientalivecountmax 3
channeltimeout none
syslogfacility AUTH
loglevel INFO
maxauthtries 6
RekeyLimit 0 0
```

### the first value holds; a command-line Port stands in place of the file's

```ssh
(import ssh/server ssh-server-settings)
(import ssh/config ssh-config-options ssh-config-read)
(def %st (ssh-server-settings
  (List append (ssh-config-options (list "Port 2222" "PasswordAuthentication no"))
               (ssh-config-read "Port 22\nPort 23\nPasswordAuthentication yes\nListenAddress 127.0.0.1\nListenAddress [::1]:2200\nChannelTimeout global=5m\nClientAliveInterval 30\nAcceptEnv LANG LC_*\n" "f" () () () ""))))
(def %sg (fn (_ k) (rest (List find (fn (_ p) (eq? (first p) k)) %st))))
(write (List map %sg (list (lit ports) (lit listen) (lit password) (lit limits) (lit accept))))
```
---
    ((2222) (("127.0.0.1" . 2222) ("::1" . 2200)) #f (30 3 300) ("LANG" "LC_*"))

### listeners: every interface in each family, AddressFamily's alone, an address's own, one that does not read

The two families' order is the system's.

```ssh
(import ssh/server ssh-server-settings)
(import ssh/config ssh-config-options)
(def %ls (fn (_ opts)
  (guard (e (Str8 sub 0 21 (e msg)))
    (rest (List find (fn (_ p) (eq? (first p) (lit listen))) (ssh-server-settings (ssh-config-options opts)))))))
(def %all (%ls ()))
(def %each (List map %ls (list (list "AddressFamily inet") (list "AddressFamily inet6" "Port 1" "Port 2")
  (list "ListenAddress ::1" "ListenAddress [::1]:99" "ListenAddress 0.0.0.0")
  (list "AddressFamily inet" "ListenAddress ::1") (list "ListenAddress *"))))
; both families again, for the specs after
(def %after (%ls ()))
(write (list (List length %all)
  (List map (fn (_ h) (List any? (fn (_ l) (str=? (first l) h)) %all)) (list "0.0.0.0" "::"))
  %each))
```
---
    (2 (#t #t) ((("0.0.0.0" . 22)) (("::" . 1) ("::" . 2)) (("::1" . 22) ("::1" . 99) ("0.0.0.0" . 22)) "bad addr or host: ::1" "bad addr or host: * ("))

### a value OpenSSH refuses is refused in its words

```ssh
(import ssh/server ssh-server-settings)
(import ssh/config ssh-config-options)
(write (List map (fn (_ o) (guard (e (e msg)) (ssh-server-settings (ssh-config-options (list o)))))
  (list "Port ssh" "PermitRootLogin maybe" "Ciphers 3des-cbc" "ChannelTimeout session=5")))
```
---
    ("command-line: line 1: Badly formatted port number." "command-line: line 1: unsupported option \"maybe\"." "command-line: line 1: ciphers leaves out every algorithm served" "command-line: line 1: the channel timeout session=5 is not served; global= is")

### Subsystem lines: a name and its command, printed as -T prints them

internal-sftp's options are checked as the line is read; a name given
twice is refused in OpenSSH's words.

```ssh
(import ssh/server ssh-server-settings)
(import ssh/config ssh-config-options)
(def %subs (fn (_ ls) (guard (e (e msg)) (rest (List find (fn (_ p) (eq? (first p) (lit subsystems))) (ssh-server-settings (ssh-config-options ls)))))))
(write (list (%subs (list "Subsystem sftp internal-sftp -R" "Subsystem other /usr/libexec/sftp-server -l INFO"))
             (%subs (list "Subsystem sftp internal-sftp" "Subsystem sftp /bin/true"))
             (%subs (list "Subsystem sftp"))
             (%subs (list "Subsystem sftp internal-sftp -P read"))))
(newline)
(display (Str8 join "\n" (List filter (fn (_ l) (str=? (Str8 sub 0 9 l) "subsystem"))
  (Str8 split "\n" ((eval (lit %print) (module ssh/server)) (ssh-server-settings (ssh-config-options (list "Subsystem sftp internal-sftp -R"))))))))
```
---
```output
((("sftp" "internal-sftp" "-R") ("other" "/usr/libexec/sftp-server" "-l" "INFO")) "command-line: line 1: Subsystem 'sftp' already defined." "command-line: line 1: Missing subsystem command." "command-line: line 1: internal-sftp: -P is not served")
subsystem sftp internal-sftp -R
```

### authorized_keys files: %h, %u and %U, a relative one under the home directory

```ssh
(def %kf (eval (lit %key-files) (module ssh/server)))
(write (%kf (list ".ssh/authorized_keys" "/etc/ssh/keys/%u" "%h/k%%") "jon" "/home/jon"))
```
---
    ("/home/jon/.ssh/authorized_keys" "/etc/ssh/keys/jon" "/home/jon/k%")

### a certificate's source-address: addresses and CIDR blocks, refused when one does not read

An entry with host bits set past its length does not read, as OpenSSH's
addr_match_cidr_list has it; an IPv6 entry takes IPv6 addresses alone.

```ssh
(import ssh/config ssh-config-cidrs ssh-config-cidrs-take?)
(write (list (List map ssh-config-cidrs (list "127.0.0.0/8,10.1.2.3" "10.1.2.3/8" "::1/128" "300.1.1.1" "" "1.2.3.4/33" "::1/64" "::/129"))
  (List map (fn (_ ip) (ssh-config-cidrs-take? (ssh-config-cidrs "127.0.0.0/8,10.1.2.3,::1,2001:db8:8000::/33") ip))
    (list "127.0.0.1" "10.1.2.3" "10.1.2.4" "128.0.0.1" "::1" "::2" "2001:db8:8000::5" "2001:db8:7fff::5" "fe80::1%lo0"))))
```
---
    ((((2130706432 . 8) (167838211 . 32)) #f (((0 0 0 0 0 0 0 1) . 128)) #f #f #f #f #f) (#t #t #f #f #t #f #t #f #f))

### an IPv6 address as its eight groups, a zone left off; () for one that does not read

```ssh
(import ssh/config ssh-config-ipv6)
(write (List map ssh-config-ipv6 (list "::" "2001:DB8::ff00:42:8329" "1:2:3:4:5:6:7:8" "::ffff:10.1.2.3" "fe80::1%en0"
  "1::2::3" "1:2:3:4:5:6:7" "1:2:3:4:5:6:7:8:9" "1:2:3:4:5:6:7::8" ":1" "12345::" "g::" "::1.2.3" "")))
```
---
    ((0 0 0 0 0 0 0 0) (8193 3512 0 0 0 65280 66 33577) (1 2 3 4 5 6 7 8) (0 0 0 0 0 65535 2561 515) (65152 0 0 0 0 0 0 1) () () () () () () () () ())

### authorized_keys options: (FORCE FROM PRINCIPALS CA PTY PORT AGENT OPENS LISTENS EXPIRY), or the reason they do not read

Names read in any case; restrict turns off what pty and the rest may
turn back on; environment reads and is passed over; permitlisten's bare
port listens on any host; the earliest expiry-time holds; an option not
served lets no one in.

```ssh
(def %ko (eval (lit %key-options) (module ssh/server)))
(write (List map %ko
  (list "command=\"echo \\\"hi\\\"\",no-pty" "restrict,pty" "NO-AGENT-FORWARDING,from=\"10.0.0.0/8,!10.1.2.3\""
        "cert-authority,principals=\"a,b\"" "environment=\"A=b\"" "environment=\"=b\"" "tunnel=\"1\""
        "permitopen=\"h:1\",permitopen=\"[::1]:*\",permitlisten=\"8080\",permitlisten=\"localhost:22\""
        "expiry-time=\"20300101Z\",expiry-time=\"20250101Z\"" "permitopen=\"h\"" "permitopen=\"h:0\"" "permitlisten=\"[::1\"" "expiry-time=\"2030\""
        "bogus" "pty," "command=\"a\",command=\"b\"" "command=x" "command=\"x")))
```
---
    (("echo \"hi\"" () () #f #f #t #t () () ()) (() () () #f #t #f #f () () ()) (() "10.0.0.0/8,!10.1.2.3" () #f #t #t #f () () ()) (() () "a,b" #t #t #t #t () () ()) (() () () #f #t #t #t () () ()) "invalid environment string" "\"tunnel\" is not served" (() () () #f #t #t #t (("h" . 1) ("::1" . "*")) (("*" . 8080) ("localhost" . 22)) ()) (() () () #f #t #t #t () () 1735689600) "invalid permission port" "invalid permission port" "invalid permission hostname" "invalid expires time" "unknown key option" "unexpected end-of-options" "multiple \"command\" clauses" "missing start quote" "missing end quote")

### from=: addresses, CIDR blocks and patterns, ! refusing; () when an entry does not read

```ssh
(def %fo (eval (lit %from-ok?) (module ssh/server)))
(write (list (List map (fn (_ ip) (%fo "10.0.0.0/8,!10.1.2.3" ip)) (list "10.9.9.9" "10.1.2.3" "11.0.0.1"))
             (List map (fn (_ p) (%fo p "127.0.0.1")) (list "127.0.0.*" "!127.*,*" "127.0.0.1/33" "1?7.0.0.1" "" "127.0.0.2"))))
```
---
    ((#t #f #f) (#t #f () #t () #f))

### authorized principals: the first line naming a principal, (LOC . OPTIONS)

A `#` ends a line, and a line with a space within has its options
before the last one; a line whose options do not read is passed over.

```ssh
(def %pl (eval (lit %principals-line) (module ssh/server)))
(def %show (fn (_ r) (if (null? r) () (list (first r) (first (rest r)) (List ref 1 (rest r))))))
(write (List map (fn (_ t) (%show (%pl t "f" (list "alice" "ops"))))
  (list "bob\n  ops  # a comment\nalice"
        "# all\n\ncommand=\"/bin/x y\",from=\"10.*\" alice"
        "nope alice\nalice"
        "alice\tops"
        "x#alice")))
```
---
    (("f:2" () ()) ("f:3" "/bin/x y" "10.*") ("f:2" () ()) () ())

### AuthorizedPrincipalsCommand: split as argv_split splits it, written as argv_assemble writes it, its tokens expanded

```ssh
(def %as (eval (lit %argv-split) (module ssh/server)))
(def %aa (eval (lit %argv-assemble) (module ssh/server)))
(def %et (eval (lit %expand-tokens) (module ssh/server)))
(write (list (%as "/bin/cmd -a 'b c' \"d\\\"e\" f\\ g h\\x")
             (%as "/bin/cmd 'open")
             (%aa (list "/bin/cmd" "b c" "d\"e" "h\\x"))
             (%et "%u:%i:%%:%D." (list (pair "u" "jon") (pair "i" "id 1") (pair "D" "")))))
```
---
    (("/bin/cmd" "-a" "b c" "d\"e" "f g" "h\\x") () "/bin/cmd \"b c\" d\\\"e h\\\\x" "jon:id 1:%:.")

### AuthorizedPrincipalsCommand wants an absolute path, and AuthorizedPrincipalsCommandUser beside it

```ssh
(import ssh/server ssh-server-settings)
(import ssh/config ssh-config-options)
(def %ap
  (fn (_ ls)
    (guard (e (e msg))
      ((fn (_ st) (List map (fn (_ k) (rest (List find (fn (_ p) (eq? (first p) k)) st))) (list (lit principals-file) (lit principals-command) (lit principals-user))))
       (ssh-server-settings (ssh-config-options ls))))))
(write (list (%ap (list "AuthorizedPrincipalsFile /etc/ssh/principals/%u" "AuthorizedPrincipalsCommand /bin/echo \"a b\" %u" "AuthorizedPrincipalsCommandUser nobody"))
             (%ap (list "AuthorizedPrincipalsCommand none"))
             (%ap (list "AuthorizedPrincipalsCommand bin/echo"))
             (%ap (list "AuthorizedPrincipalsCommand /bin/echo"))))
```
---
    (("/etc/ssh/principals/%u" "/bin/echo \"a b\" %u" "nobody") (() () ()) "command-line: line 1: AuthorizedPrincipalsCommand must be an absolute path" "AuthorizedPrincipalsCommand set without AuthorizedPrincipalsCommandUser")

### AuthorizedKeysCommand wants the same; its output's lines are read as a file's

```ssh
(import ssh/server ssh-server-settings)
(import ssh/config ssh-config-options)
(def %kc
  (fn (_ ls)
    (guard (e (e msg))
      ((fn (_ st) (List map (fn (_ k) (rest (List find (fn (_ p) (eq? (first p) k)) st))) (list (lit keys-command) (lit keys-user))))
       (ssh-server-settings (ssh-config-options ls))))))
(def %klo (eval (lit %key-lines-of) (module ssh/server)))
(write (list (%kc (list "AuthorizedKeysCommand /bin/keys \"a b\" %u %k" "AuthorizedKeysCommandUser %u"))
             (%kc (list "AuthorizedKeysCommand none"))
             (%kc (list "AuthorizedKeysCommand keys"))
             (%kc (list "AuthorizedKeysCommand /bin/keys"))
             (%kc (list "AuthorizedKeysCommand /bin/keys" "AuthorizedKeysCommandUser \"\""))
             (%klo (list (pair "/bin/keys %u" "# c\n\nssh-ed25519 AAAA one\nno-pty ssh-rsa BBBB\nnope\n")))))
```
---
    (("/bin/keys \"a b\" %u %k" "%u") (() ()) "command-line: line 1: AuthorizedKeysCommand must be an absolute path" "AuthorizedKeysCommand set without AuthorizedKeysCommandUser" "command-line: line 1: missing AuthorizedKeysCommandUser argument." (("/bin/keys %u" 3 () "ssh-ed25519" "AAAA") ("/bin/keys %u" 4 "no-pty" "ssh-rsa" "BBBB")))

### AllowUsers, DenyUsers, AllowGroups and DenyGroups gather every line's patterns; ForceCommand the first line's, none none

```ssh
(import ssh/server ssh-server-settings)
(import ssh/config ssh-config-options)
(def %ac
  (fn (_ ls)
    (guard (e (e msg))
      ((fn (_ st) (List map (fn (_ k) (rest (List find (fn (_ p) (eq? (first p) k)) st)))
                    (list (lit allow-users) (lit deny-users) (lit allow-groups) (lit deny-groups) (lit force-command))))
       (ssh-server-settings (ssh-config-options ls))))))
(write (list (%ac (list "AllowUsers a b@10.0.0.0/8" "AllowUsers c" "DenyUsers d" "AllowGroups g,!h" "DenyGroups k"
                        "ForceCommand echo  \"x y\"" "ForceCommand echo second"))
             (%ac (list "ForceCommand none"))
             (%ac (list "AllowUsers a@10.0.0.1/8"))
             (%ac (list "AllowUsers \"\""))
             (%ac (list "DenyGroups \"\""))
             (%ac (list "AllowGroups # none"))))
```
---
    ((("a" "b@10.0.0.0/8" "c") ("d") ("g,!h") ("k") "echo  \"x y\"") (() () () () ()) "command-line: line 1: invalid AllowUsers pattern: \"a@10.0.0.1/8\"" "command-line: line 1: invalid AllowUsers pattern: \"\"" "command-line: line 1: empty DenyGroups pattern" "command-line: line 1: no AllowGroups specified")

### who is kept out, in OpenSSH's words: DenyUsers, then AllowUsers, then DenyGroups, then AllowGroups

```ssh
(def %refusal (eval (lit %refusal) (module ssh/server)))
(def %up (eval (lit %user-pattern?) (module ssh/server)))
(def me (Sys getpwuid (Sys getuid)))
(def user (rest (List find (fn (_ p) (eq? (first p) (lit name))) me)))
(def gid (rest (List find (fn (_ p) (eq? (first p) (lit gid))) me)))
(def s (fn (_ au du ag dg) (list (pair (lit allow-users) au) (pair (lit deny-users) du) (pair (lit allow-groups) ag) (pair (lit deny-groups) dg))))
(def r (fn (_ st) ((fn (_ w) (if (null? w) () (Str8 sub (+ (Str8 length user) 6) (- (Str8 length w) (Str8 length user) 6) w))) (%refusal st user gid "127.0.0.1"))))
(write (list (r (s () () () ()))
             (r (s (list user) () () ()))
             (r (s (list "x-ssh-nobody") () () ()))
             (r (s (list user) (list user) () ()))
             (r (s (list (Str8 append user "@10.0.0.0/8")) () () ()))
             (r (s () () (list "x-ssh-no-such-group") ()))
             (r (s () () (list "*") ()))
             (r (s () () () (list "*")))
             (List map (fn (_ p) (%up p "jon" "127.0.0.1")) (list "jon" "j*" "Jon" "jon@127.0.0.1" "jon@10.0.0.0/8" "jon@!127.0.0.1,*" "jon@127.0.0.*"))))
```
---
    (() () "from 127.0.0.1 not allowed because not listed in AllowUsers" "from 127.0.0.1 not allowed because listed in DenyUsers" "from 127.0.0.1 not allowed because not listed in AllowUsers" "from 127.0.0.1 not allowed because none of user's groups are listed in AllowGroups" () "from 127.0.0.1 not allowed because a group is listed in DenyGroups" (#t #t #f #t #f #f #t))

### a command root owns, in directories only root may write, is safe to run

```ssh
(def %up (eval (lit %unsafe-path) (module ssh/server)))
(def %dn (eval (lit %dirname) (module ssh/server)))
(import x/sys/file)
(write (list (%up "/bin/sh" (File stat "/bin/sh")) (%dn "/a/b") (%dn "/a")))
```
---
    (() "/a" "/")

### %U is the user's uid

```ssh
(def %kf (eval (lit %key-files) (module ssh/server)))
(import ssh/sys ssh-sys-me)
(write (str=? (first (%kf (list "/k/%U") (ssh-sys-me) "/h")) (Str8 append "/k/" ((prim-ref (lit convert) (lit to)) (Sys getuid) (Type named STRING) 10))))
```
---
    #t

## passwords

### crypt(3) of a password against a stored hash: DES, $1$, $5$, $6$; a locked or unknown one is ()

The hashes are x-lang's Crypt examples for "pw".

```ssh
(def %pw-crypt (eval (lit %crypt) (module ssh/server)))
(def %pw-stored
  (list "abzlUXK5ed5rs" "$1$saltsalt$6SNdNaZLKst2LlSm7oPPL1"
        "$5$saltsalt$0rl.MZtoLLPP3X0Rdl8riRnphIcAXJY27/aOAyK2hB5"
        "$6$saltsalt$pauPrmdmG4BTE9h2HPmywiw152IFch6BJCEsaY6D.PLTfpV8sqvXwWdyfsgVgozkYH9B80bAip/08R2BPH2xk/"))
(write (list (List map (fn (_ s) (str=? (%pw-crypt "pw" s) s)) %pw-stored)
             (str=? (%pw-crypt "px" (first %pw-stored)) (first %pw-stored))
             (%pw-crypt "pw" "!") (%pw-crypt "pw" "*") (%pw-crypt "pw" "$y$j9T$abc")))
```
---
    ((#t #t #t #t) #f () () ())
