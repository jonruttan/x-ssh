; # x-ssh -- SSH on x-lang
;
; ## lib/ssh/server.x -- the server: commands run for authenticated users
;
; @author [Jon Ruttan](jonruttan@gmail.com)
; @copyright 2026 Jon Ruttan
; @license MIT No Attribution (MIT-0)
;
; What OpenSSH's sshd does, for the user it runs as, or, run as root,
; for any user the passwd file names, the connection theirs once they
; are in: settle the
; configuration -- the command line's options, then sshd_config, the
; first value holding -- listen, take each connection in a process of its
; own, exchange keys under the host key, let the user in by an Ed25519,
; RSA or ECDSA key in an authorized_keys file, or a certificate a CA in
; TrustedUserCAKeys signed, or by the password in the
; shadow file, as PermitRootLogin and the rest allow, and run the
; command an "exec" asks for in the user's shell, its standard input the
; channel's data and its output the channel's, its exit status sent back.
; Forwarding is served both ways.  The key exchange is curve25519-sha256,
; the ciphers and MACs ssh/transport's, as Ciphers and MACs allow.  The
; log goes to syslog in OpenSSH's words, or to standard error.

(module ssh/server)

(import x/type/vector)
(import x/sys/socket)
(import x/sys/file)
(import x/sys/posix)
(import x/sys/proc)
(import x/sys/gc)
(import x/repl/term)
(import ssh/tty ssh-tty-modes-decode)
(import ssh/bytes ssh-out ssh-put-byte ssh-put-bool ssh-put-uint32 ssh-put-text ssh-put-string ssh-put-bytes ssh-put-names ssh-out-run
  ssh-in ssh-in-buf ssh-get-byte ssh-get-bool ssh-get-uint32 ssh-get-string ssh-get-bytes ssh-get-text ssh-copy)
(import ssh/transport ssh-open ssh-fd ssh-session-id ssh-pending? ssh-engines! ssh-exchange-versions! ssh-kex-server! ssh-random
  ssh-cipher-names ssh-mac-names ssh-algorithms! ssh-zlib ssh-compression!
  ssh-send-packet! ssh-take-packet! ssh-expect! ssh-msg-service-request ssh-msg-service-accept
  ssh-msg-userauth-request ssh-msg-userauth-failure ssh-msg-userauth-success ssh-msg-disconnect
  ssh-msg-global-request ssh-msg-request-success ssh-msg-request-failure
  ssh-clock-sent ssh-clock-recv ssh-clock-data ssh-clock-mark! ssh-clocks-start! ssh-wait-ms ssh-clocks! ssh-rekey-limits!)
(import ssh/keys ssh-identity-read-file ssh-key-wrong-passphrase)
(import x/codec/ed25519)
(import x/codec/crypt)
(import x/sys/syslog)
(import ssh/keygen ssh-key-fingerprint ssh-blob-fingerprint ssh-keygen-time)
(import ssh/pubkey ssh-pubkey-of ssh-pubkey-type ssh-pubkey-label ssh-pubkey-blob ssh-pubkey-algorithms ssh-pubkey-verify?
  ssh-pubkey-base64 ssh-pubkey-cert? ssh-pubkey-cert ssh-pubkey-plain ssh-cert-check ssh-pubkey-of-line
  ssh-identity-pubkey ssh-wild?)
(import x/sys/pty)
(import ssh/sftp ssh-sftp-main ssh-sftp-options)
(import ssh/config ssh-config-read ssh-config-options ssh-config-first ssh-config-all ssh-config-faults
  ssh-config-time ssh-config-patterns? ssh-config-glob ssh-config-sshd-keywords
  ssh-config-line ssh-config-bad ssh-config-arg ssh-config-one ssh-config-choice ssh-config-yes? ssh-config-int-or-nil
  ssh-config-count ssh-config-seconds ssh-config-channel-timeout ssh-config-rekey-limit ssh-config-algorithms ssh-config-cidrs ssh-config-cidrs-take?
  ssh-config-wild?)
(import ssh/sys ssh-sys-me ssh-sys-local ssh-sys-after-op)
(import ssh/addr ssh-addr-family! ssh-addr-text ssh-addr-all ssh-addr-connect ssh-addr-wild ssh-addr-listen)
(import ssh/known ssh-revoked-by ssh-revoked-why)

(import x/core/doors obj-ref obj-set! str-byte-ref char->int str-byte-len str-make ffi-dlopen ffi-dlsym ptr-call
  ptr-ref ptr-ref-word ptr-set! ptr->str int->ptr str->ptr)
(def %cvt (prim-ref (lit convert) (lit to)))

(def %byte (fn (_ s i) (char->int (str-byte-ref s i))))
(def %num (fn (_ n) (%cvt n (Type named STRING) 10)))
(def %get (fn (_ s k) (rest (List find (fn (_ p) (eq? (first p) k)) s))))

; --- the log ---------------------------------------------------------------

; The levels, quietest first, and the syslog severity each is sent at.
(def %levels
  (list (list "quiet" () ) (list "fatal" (lit crit)) (list "error" (lit err)) (list "info" (lit info))
        (list "verbose" (lit info)) (list "debug1" (lit debug)) (list "debug2" (lit debug)) (list "debug3" (lit debug))))

(def %rank
  (fn (_ level)
    (def l (if (str=? level "debug") "debug1" level))
    ((fn (self ls i) (if (null? ls) 3 (if (str=? (first (first ls)) l) i (self (rest ls) (+ i 1))))) %levels 0)))

; Where the log goes, set once by the server, inherited by each
; connection's process: 1 syslog, or #f for the descriptor in 2; 3 the
; facility; 4 the rank of the most verbose level written.
(def %log-to (Vector make 4 ()))
(obj-set! %log-to 1 #f) (obj-set! %log-to 2 2) (obj-set! %log-to 3 (lit auth)) (obj-set! %log-to 4 3)

; A line logged at a level, when the log level takes it: to syslog under
; the ident sshd in the facility, or, under -e, -E or where no daemon
; listens, to the descriptor, a debug line led by its level; cut to the
; 1023 bytes OpenSSH's log buffer holds.
(def %log-at
  (fn (_ level whole)
    (def text (if (> (str-byte-len whole) 1023) (Str8 sub 0 1023 whole) whole))
    (def rank (%rank level))
    (when (<= rank (obj-ref %log-to 4))
      (do (def severity (first (rest (List ref rank %levels))))
          (unless (if (obj-ref %log-to 1) (Syslog send "sshd" (obj-ref %log-to 3) severity text) #f)
            (do (def line (Str8 append (if (>= rank 5) (Str8 append level ": ") "") text "\n"))
                (File write (obj-ref %log-to 2) line (str-byte-len line))))))))

(def %log (fn (_ text) (%log-at "info" text)))
(def %debug (fn (_ text) (%log-at "debug1" text)))

(def %msg-userauth-pk-ok 60)
(def %msg-channel-open 90) (def %msg-channel-open-confirmation 91)
(def %msg-channel-open-failure 92) (def %msg-channel-window-adjust 93)
(def %msg-channel-data 94) (def %msg-channel-extended-data 95)
(def %msg-channel-eof 96) (def %msg-channel-close 97)
(def %msg-channel-request 98) (def %msg-channel-success 99) (def %msg-channel-failure 100)

(def %window 2097152)
(def %max-packet 32768)
(def %chunk 16384)

(def %send
  (fn (_ c out)
    (def r (ssh-out-run out))
    (ssh-send-packet! c (first r) (rest r))
    (ssh-clock-mark! ssh-clock-sent)))

(def %packet-of
  (fn (_ type)
    (def out (ssh-out))
    (ssh-put-byte out type)
    out))

; --- the settings ----------------------------------------------------------

; What sshd_config may say that this server does not do: refused unless
; given the value that leaves it off, since each would let in someone the
; configuration means to keep out.
(def %refused
  (list (pair "match" "") (pair "chrootdirectory" "none")
        (pair "authenticationmethods" "any") (pair "permitopen" "any") (pair "permitlisten" "any")
        (pair "refuseconnection" "no") (pair "setenv" "none")))

(def %port
  (fn (_ l text)
    ((fn (_ n) (if (if (null? n) #t (if (< n 1) #t (> n 65535))) (ssh-config-bad l "Badly formatted port number.") n)) (ssh-config-int-or-nil text))))

; An algorithm list that would leave out the one served is refused: a
; plain list must name it, a `-` list must not; `+` and `^` lists only add.
(def %algorithms
  (fn (_ lines kw ours)
    (def l (ssh-config-line lines kw))
    (unless (null? l)
      (do (def v (ssh-config-arg l))
          (def c (if (> (Str8 length v) 0) (Str8 sub 0 1 v) ""))
          (def names (Str8 split "," (if (List any? (fn (_ p) (str=? p c)) (list "+" "-" "^")) (Str8 sub 1 (- (Str8 length v) 1) v) v)))
          (def named (List any? (fn (_ n) (ssh-config-patterns? (list n) ours)) names))
          (when (if (str=? c "-") named (if (if (str=? c "+") #f (not (str=? c "^"))) (not named) #f))
            (ssh-config-bad l (Str8 append kw " leaves out " ours ", the one served")))))))

; A ListenAddress as (ADDRESS . PORT), PORT () when it names none:
; host, host:port, [host]:port, an IPv6 address its colons' own.
(def %listen
  (fn (_ l)
    (def a (ssh-config-arg l))
    (def n (Str8 length a))
    (def close (Str8 index-of "]" a))
    (def colons (List length (List filter (fn (_ i) (= (str-byte-ref a i) #\:)) (List range 0 n))))
    (def split
      (match
        ((if (> n 0) (= (str-byte-ref a 0) #\[) #f)
          (if (null? close) (ssh-config-bad l "bad address:port usage")
            (pair (Str8 sub 1 (- close 1) a)
                  (if (< (+ close 1) n) (%port l (Str8 sub (+ close 2) (- n close 2) a)) ()))))
        ((= colons 1) (do (def i (Str8 index-of ":" a)) (pair (Str8 sub 0 i a) (%port l (Str8 sub (+ i 1) (- n i 1) a)))))
        (#t (pair a ()))))
    split))

; The addresses listened on, (ADDRESS . PORT) each, in the order -T
; prints them: each ListenAddress under each port, or every interface in
; each family, a name's addresses last to first, as OpenSSH has them.
(def %listened
  (fn (_ listens ports)
    (def at
      (fn (_ host port)
        (def as (if (null? host) (ssh-addr-wild)
                  (guard (e (Err raise 'value (Str8 append "bad addr or host: " host " (" (ssh-sys-after-op (Err text e)) ")") ()))
                    (ssh-addr-all host))))
        (List map (fn (_ a) (pair a port)) (List reverse as))))
    (List flat-map
      (fn (_ l) (List flat-map (fn (_ p) (at (first l) p)) (if (null? (rest l)) ports (list (rest l)))))
      (if (null? listens) (list (pair () ())) listens))))

; The Subsystem lines: (NAME COMMAND ARG...) each, a name given once, as
; OpenSSH's sshd has it.  internal-sftp is served in the server's own
; child; any other command runs under the user's shell.
(def %subsystems
  (fn (_ lines)
    ((fn (self ls acc)
       (match
         ((null? ls) (List reverse acc))
         (#t
           (do (def l (first ls))
               (def args (first (rest l)))
               (when (< (List length args) 2) (ssh-config-bad l "Missing subsystem command."))
               (when (List any? (fn (_ p) (str=? (first p) (first args))) acc)
                 (ssh-config-bad l (Str8 append "Subsystem '" (first args) "' already defined.")))
               (when (str=? (List ref 1 args) "internal-sftp")
                 ((fn (_ o) (unless (pair? o) (ssh-config-bad l o))) (ssh-sftp-options (rest (rest args)))))
               (self (rest ls) (pair args acc))))))
     (List filter (fn (_ l) (str=? (first l) "subsystem")) lines) ())))

; AuthorizedKeysCommand or AuthorizedPrincipalsCommand, NAME as OpenSSH
; spells it, the rest of its line, or () for none: each
; line an absolute path or none, and one in force wanting
; its ...User line, as OpenSSH's sshd has them.
(def %command-setting
  (fn (_ lines name)
    (def kw (Str8 downcase name))
    (def ls (List filter (fn (_ l) (str=? (first l) kw)) lines))
    (List for-each
      (fn (_ l)
        (def a (ssh-config-arg l))
        (unless (if (%prefix? "/" a) #t (str=? (Str8 downcase a) "none"))
          (ssh-config-bad l (Str8 append name " must be an absolute path"))))
      ls)
    (List for-each
      (fn (_ l) (when (= (Str8 length (ssh-config-arg l)) 0) (ssh-config-bad l (Str8 append "missing " name "User argument."))))
      (List filter (fn (_ l) (str=? (first l) (Str8 append kw "user"))) lines))
    (def c (if (null? ls) () (ssh-config-arg (first ls))))
    (match
      ((if (null? c) #t (str=? (Str8 downcase c) "none")) ())
      ((null? (ssh-config-line lines (Str8 append kw "user")))
        (Err raise 'value (Str8 append name " set without " name "User") ()))
      (#t c))))

(def %or-none (fn (_ v) (if (null? v) "none" v)))

; AllowUsers, DenyUsers, AllowGroups or DenyGroups, NAME as OpenSSH
; spells it: every line's patterns, in order, as OpenSSH's sshd appends
; them.  A line wants one; a user pattern may not be empty or have an
; address after its last @ that does not read, a group pattern may not
; be empty.
(def %access-list
  (fn (_ lines name)
    (def kw (Str8 downcase name))
    (def user? (if (%prefix? "allowu" kw) #t (%prefix? "denyu" kw)))
    (List flat-map
      (fn (_ l)
        (def args (first (rest l)))
        (when (null? args) (ssh-config-bad l (Str8 append "no " name " specified")))
        (List for-each
          (fn (_ a)
            (def at (%last-at a))
            (match
              ((not user?) (when (= (Str8 length a) 0) (ssh-config-bad l (Str8 append "empty " name " pattern"))))
              ((if (= (Str8 length a) 0) #t (if (null? at) #f (null? (%from-ok? (Str8 sub (+ at 1) (- (Str8 length a) at 1) a) "0.0.0.0"))))
                (ssh-config-bad l (Str8 append "invalid " name " pattern: \"" a "\"")))
              (#t ())))
          args)
        args)
      (List filter (fn (_ l) (str=? (first l) kw)) lines))))

; The index of the last @ in a, or ().
(def %last-at
  (fn (_ a)
    ((fn (self i) (match ((< i 0) ()) ((= (str-byte-ref a i) #\@) i) (#t (self (- i 1)))))
     (- (Str8 length a) 1))))

; The settings in force, from the lines in order: an alist.  Command-line
; Port lines, from -p or -o, stand in place of the file's.  Raises a
; label 'value Err whose message is OpenSSH's for a value it refuses.
(def ssh-server-settings
  (fn (_ lines)
    (def port-lines (List filter (fn (_ l) (str=? (first l) "port")) lines))
    (def from-command-line (List filter (fn (_ l) (%prefix? "command-line" (List ref 2 l))) port-lines))
    (def ports (List map (fn (_ l) (%port l (ssh-config-arg l))) (if (null? from-command-line) port-lines from-command-line)))
    (def ports* (if (null? ports) (list 22) ports))
    (def listens (List map %listen (List filter (fn (_ l) (str=? (first l) "listenaddress")) lines)))
    (def family (ssh-config-choice lines "addressfamily" (list "any" "inet" "inet6") "any"))
    (ssh-addr-family! family)
    (def keys (List flat-map (fn (_ a) a) (ssh-config-all lines "hostkey")))
    (def akf (ssh-config-first lines "authorizedkeysfile"))
    (%algorithms lines "kexalgorithms" "curve25519-sha256")
    (list (pair (lit ports) ports*)
          (pair (lit family) family)
          (pair (lit listen) (%listened listens ports*))
          (pair (lit hostkeys) (if (null? keys) (list "/etc/ssh/ssh_host_rsa_key" "/etc/ssh/ssh_host_ecdsa_key" "/etc/ssh/ssh_host_ed25519_key") keys))
          (pair (lit hostkeys-given) (not (null? keys)))
          (pair (lit hostcerts) (List flat-map (fn (_ a) a) (ssh-config-all lines "hostcertificate")))
          (pair (lit pidfile) ((fn (_ p) (if (str=? (Str8 downcase p) "none") () p)) (ssh-config-one lines "pidfile" "/var/run/sshd.pid")))
          (pair (lit authorized) (if (null? akf) (list ".ssh/authorized_keys" ".ssh/authorized_keys2")
                                   (if (if (= (List length akf) 1) (str=? (Str8 downcase (first akf)) "none") #f) () akf)))
          (pair (lit password) (ssh-config-yes? lines "passwordauthentication" #t))
          (pair (lit pubkey) (ssh-config-yes? lines "pubkeyauthentication" #t))
          (pair (lit ciphers) (ssh-config-algorithms lines "ciphers" ssh-cipher-names))
          (pair (lit macs) (ssh-config-algorithms lines "macs" ssh-mac-names))
          ; delayed is yes's old name: either compresses once a user is in
          (pair (lit compression) (not (str=? (ssh-config-choice lines "compression" (list "yes" "delayed" "no") "yes") "no")))
          (pair (lit hostkey-algs) (ssh-config-algorithms lines "hostkeyalgorithms"
                                     (list "ssh-ed25519-cert-v01@openssh.com" "ecdsa-sha2-nistp256-cert-v01@openssh.com"
                                           "ecdsa-sha2-nistp384-cert-v01@openssh.com" "ecdsa-sha2-nistp521-cert-v01@openssh.com"
                                           "rsa-sha2-512-cert-v01@openssh.com" "rsa-sha2-256-cert-v01@openssh.com"
                                           "ssh-ed25519" "ecdsa-sha2-nistp256" "ecdsa-sha2-nistp384" "ecdsa-sha2-nistp521" "rsa-sha2-512" "rsa-sha2-256")))
          (pair (lit pubkey-algs) (ssh-config-algorithms lines "pubkeyacceptedalgorithms"
                                    (list "ssh-ed25519-cert-v01@openssh.com" "ecdsa-sha2-nistp256-cert-v01@openssh.com"
                                          "ecdsa-sha2-nistp384-cert-v01@openssh.com" "ecdsa-sha2-nistp521-cert-v01@openssh.com"
                                          "rsa-sha2-512-cert-v01@openssh.com" "rsa-sha2-256-cert-v01@openssh.com"
                                          "ssh-ed25519" "ecdsa-sha2-nistp256" "ecdsa-sha2-nistp384" "ecdsa-sha2-nistp521" "rsa-sha2-512" "rsa-sha2-256")))
          (pair (lit user-cas) ((fn (_ p) (if (str=? (Str8 downcase p) "none") () p)) (ssh-config-one lines "trustedusercakeys" "none")))
          (pair (lit principals-file) ((fn (_ p) (if (str=? (Str8 downcase p) "none") () p)) (ssh-config-one lines "authorizedprincipalsfile" "none")))
          (pair (lit keys-command) (%command-setting lines "AuthorizedKeysCommand"))
          (pair (lit keys-user) ((fn (_ l) (if (null? l) () (ssh-config-arg l))) (ssh-config-line lines "authorizedkeyscommanduser")))
          (pair (lit principals-command) (%command-setting lines "AuthorizedPrincipalsCommand"))
          (pair (lit principals-user) ((fn (_ l) (if (null? l) () (ssh-config-arg l))) (ssh-config-line lines "authorizedprincipalscommanduser")))
          (pair (lit revoked) ((fn (_ ps) (if (if (null? ps) #t (if (null? (rest ps)) (str=? (Str8 downcase (first ps)) "none") #f)) () ps))
                               (ssh-config-first lines "revokedkeys")))
          (pair (lit empty) (ssh-config-yes? lines "permitemptypasswords" #f))
          (pair (lit root) ((fn (_ v) (if (str=? v "without-password") "prohibit-password" v))
                             (ssh-config-choice lines "permitrootlogin" (list "yes" "no" "prohibit-password" "without-password" "forced-commands-only") "prohibit-password")))
          (pair (lit tcp) ((fn (_ v) (if (ssh-config-yes? lines "disableforwarding" #f) "no" (if (str=? v "yes") "all" v)))
                            (ssh-config-choice lines "allowtcpforwarding" (list "yes" "all" "no" "local" "remote") "yes")))
          (pair (lit gateway) (ssh-config-choice lines "gatewayports" (list "no" "yes" "clientspecified") "no"))
          (pair (lit agent) (if (ssh-config-yes? lines "disableforwarding" #f) #f (ssh-config-yes? lines "allowagentforwarding" #t)))
          (pair (lit limits) (list (ssh-config-seconds lines "clientaliveinterval" 0) (ssh-config-count lines "clientalivecountmax" 3) (ssh-config-channel-timeout lines)))
          (pair (lit rekey) (ssh-config-rekey-limit lines #t))
          (pair (lit facility) (ssh-config-choice lines "syslogfacility"
                                 (list "daemon" "user" "auth" "authpriv" "local0" "local1" "local2" "local3" "local4" "local5" "local6" "local7") "auth"))
          (pair (lit level) (ssh-config-choice lines "loglevel" (list "quiet" "fatal" "error" "info" "verbose" "debug" "debug1" "debug2" "debug3") "info"))
          (pair (lit tries) (ssh-config-count lines "maxauthtries" 6))
          (pair (lit accept) (List flat-map (fn (_ a) a) (ssh-config-all lines "acceptenv")))
          (pair (lit allow-users) (%access-list lines "AllowUsers"))
          (pair (lit deny-users) (%access-list lines "DenyUsers"))
          (pair (lit allow-groups) (%access-list lines "AllowGroups"))
          (pair (lit deny-groups) (%access-list lines "DenyGroups"))
          (pair (lit force-command)
            ((fn (_ l)
               (match
                 ((null? l) ())
                 ((= (Str8 length (ssh-config-arg l)) 0) (ssh-config-bad l "ForceCommand missing argument."))
                 ((str=? (Str8 downcase (ssh-config-arg l)) "none") ())
                 (#t (ssh-config-arg l))))
             (ssh-config-line lines "forcecommand")))
          (pair (lit subsystems) (%subsystems lines)))))

; The settings as -T prints them, a keyword and its value a line.
(def %print
  (fn (_ s)
    (def yn (fn (_ b) (if b "yes" "no")))
    (def limits (%get s (lit limits)))
    (Str8 join ""
      (List map (fn (_ l) (Str8 append l "\n"))
        (List append
          (List map (fn (_ p) (Str8 append "port " (%num p))) (%get s (lit ports)))
          (list (Str8 append "addressfamily " (%get s (lit family))))
          (List map (fn (_ a) (Str8 append "listenaddress " (ssh-addr-text (first a) (rest a)))) (%get s (lit listen)))
          (List map (fn (_ k) (Str8 append "hostkey " k)) (%get s (lit hostkeys)))
          (List map (fn (_ k) (Str8 append "hostcertificate " k)) (%get s (lit hostcerts)))
          (list (Str8 append "pidfile " (if (null? (%get s (lit pidfile))) "none" (%get s (lit pidfile))))
                (Str8 append "authorizedkeysfile " (if (null? (%get s (lit authorized))) "none" (Str8 join " " (%get s (lit authorized)))))
                (Str8 append "authorizedkeyscommand " (%or-none (%get s (lit keys-command))))
                (Str8 append "authorizedkeyscommanduser " (%or-none (%get s (lit keys-user))))
                (Str8 append "passwordauthentication " (yn (%get s (lit password))))
                (Str8 append "pubkeyauthentication " (yn (%get s (lit pubkey))))
                (Str8 append "pubkeyacceptedalgorithms " (Str8 join "," (%get s (lit pubkey-algs))))
                (Str8 append "forcecommand " (%or-none (%get s (lit force-command))))
                (Str8 append "trustedusercakeys " (if (null? (%get s (lit user-cas))) "none" (%get s (lit user-cas))))
                (Str8 append "authorizedprincipalsfile " (%or-none (%get s (lit principals-file))))
                (Str8 append "authorizedprincipalscommand " (%or-none (%get s (lit principals-command))))
                (Str8 append "authorizedprincipalscommanduser " (%or-none (%get s (lit principals-user))))
                (Str8 append "revokedkeys " (if (null? (%get s (lit revoked))) "none" (Str8 join " " (%get s (lit revoked)))))
                (Str8 append "ciphers " (Str8 join "," (%get s (lit ciphers))))
                (Str8 append "macs " (Str8 join "," (%get s (lit macs))))
                (Str8 append "compression " (yn (%get s (lit compression))))
                (Str8 append "hostkeyalgorithms " (Str8 join "," (%get s (lit hostkey-algs))))
                (Str8 append "permitemptypasswords " (yn (%get s (lit empty))))
                (Str8 append "permitrootlogin " (%get s (lit root)))
                (Str8 append "allowtcpforwarding " (if (str=? (%get s (lit tcp)) "all") "yes" (%get s (lit tcp))))
                (Str8 append "gatewayports " (%get s (lit gateway)))
                (Str8 append "clientaliveinterval " (%num (first limits)))
                (Str8 append "clientalivecountmax " (%num (List ref 1 limits)))
                (Str8 append "channeltimeout " (if (= (List ref 2 limits) 0) "none" (Str8 append "global=" (%num (List ref 2 limits)))))
                (Str8 append "syslogfacility " (Str8 upcase (%get s (lit facility))))
                (Str8 append "loglevel " (Str8 upcase (%get s (lit level))))
                (Str8 append "maxauthtries " (%num (%get s (lit tries))))
                ; OpenSSH's -T capitalizes this one
                (Str8 append "RekeyLimit " (%num (first (%get s (lit rekey)))) " " (%num (List ref 1 (%get s (lit rekey))))))
          (List map (fn (_ e) (Str8 append "allowusers " e)) (%get s (lit allow-users)))
          (List map (fn (_ e) (Str8 append "denyusers " e)) (%get s (lit deny-users)))
          (List map (fn (_ e) (Str8 append "allowgroups " e)) (%get s (lit allow-groups)))
          (List map (fn (_ e) (Str8 append "denygroups " e)) (%get s (lit deny-groups)))
          (List map (fn (_ e) (Str8 append "acceptenv " e)) (%get s (lit accept)))
          (List map (fn (_ p) (Str8 append "subsystem " (first p) " " (Str8 join " " (rest p)))) (%get s (lit subsystems))))))))

; --- authorized_keys --------------------------------------------------------

; The files AuthorizedKeysFile names for a user: %h the home directory,
; %u the user, %U the user's uid, %% a percent; a relative one under the
; home directory.
(def %key-files
  (fn (_ names user home)
    (def pw (%passwd user))
    (def uid (if (null? pw) "" (%num (List ref 1 pw))))
    (List map
      (fn (_ n)
        (def e (Str8 join "%" (List map (fn (_ part) (Str8 join uid (Str8 split "%U" (Str8 join user (Str8 split "%u" (Str8 join home (Str8 split "%h" part)))))))
                                (Str8 split "%%" n))))
        (if (if (> (Str8 length e) 0) (= (str-byte-ref e 0) #\/) #f) e (Str8 append home "/" e)))
      names)))

; The key lines of the files, as (PATH NO OPTIONS TYPE BASE64), NO the
; line's number from 1 and OPTIONS the text before the key or () when
; the line starts with its type; blank lines and comments passed over.
; Options end at the first space or tab outside double quotes, a \"
; within them a quote, as OpenSSH reads them; a line whose quotes do not
; close is logged and passed over.
(def %key-types (list "ssh-ed25519" "ssh-rsa" "ecdsa-sha2-nistp256" "ecdsa-sha2-nistp384" "ecdsa-sha2-nistp521"))
; %key-lines-of reads sources, each (NAME . TEXT), a file's or a command's
; output; %key-lines the files that read.
(def %key-lines-of
  (fn (_ sources)
    (def space? (fn (_ c) (if (= c #\space) #t (= c #\tab))))
    (def line-of
      (fn (_ path no line)
        (def n (Str8 length line))
        (def start ((fn (self i) (if (if (< i n) (space? (str-byte-ref line i)) #f) (self (+ i 1)) i)) 0))
        (def text (Str8 sub start (- n start) line))
        (def ws (%words text))
        (match
          ((null? ws) ())
          ((str=? (Str8 sub 0 1 (first ws)) "#") ())
          ((List any? (fn (_ t) (str=? t (first ws))) %key-types)
            (if (null? (rest ws)) () (list (list path no () (first ws) (List ref 1 ws)))))
          (#t
            (do (def m (Str8 length text))
                ; the end of the options: (END . QUOTED)
                (def end ((fn (self i q)
                            (match
                              ((>= i m) (pair i q))
                              ((if (not q) (space? (str-byte-ref text i)) #f) (pair i q))
                              ((if (= (str-byte-ref text i) #\\) (if (< (+ i 1) m) (= (str-byte-ref text (+ i 1)) #\") #f) #f) (self (+ i 2) q))
                              ((= (str-byte-ref text i) #\") (self (+ i 1) (not q)))
                              (#t (self (+ i 1) q))))
                          0 #f))
                (def after (%words (Str8 sub (first end) (- m (first end)) text)))
                (match
                  ((rest end) (do (%log-at "error" (Str8 append "invalid key option string at " path ":" (%num no))) ()))
                  ((< (List length after) 2) ())
                  ((not (List any? (fn (_ t) (str=? t (first after))) %key-types)) ())
                  (#t (list (list path no (Str8 sub 0 (first end) text) (first after) (List ref 1 after))))))))))
    (List flat-map
      (fn (_ src)
        ((fn (self ls no acc) (if (null? ls) (List reverse acc) (self (rest ls) (+ no 1) (List append (List reverse (line-of (first src) no (first ls))) acc))))
         (Str8 split "\n" (rest src)) 1 ()))
      sources)))
(def %key-lines (fn (_ paths) (%key-lines-of (List flat-map (fn (_ p) ((fn (_ t) (if (null? t) () (list (pair p t)))) (guard (e ()) (File read-all p)))) paths))))

; --- user certificates ------------------------------------------------------
;
; A certificate lets its user in as OpenSSH's sshd lets it: TrustedUserCAKeys
; names its CA, it is a user certificate within its times, its principals
; name the user, or one AuthorizedPrincipalsFile or AuthorizedPrincipalsCommand
; names, its critical options are ones served and its
; source-address takes the client's address.  Each refusal is logged in
; OpenSSH's words.  What the user may do once in is a key's grant: (FORCE
; PTY PORT AGENT OPENS LISTENS), FORCE the command run in place of the one
; asked or (), then whether a terminal, forwarding and the agent may be
; had, then the (HOST . PORT) pairs a forward may connect to and listen
; on, () any, PORT a number or "*" -- a
; certificate's force-command and its extensions, an authorized_keys key
; its line's options, a principals line its own met with the
; certificate's.

(def %all-granted (list () #t #t #t () ()))

(def %words
  (fn (_ line) (List filter (fn (_ w) (> (Str8 length w) 0)) (Str8 split " " (Str8 join " " (Str8 split "\t" line))))))

; Whether a file's lines, TYPE BASE64 [COMMENT], name key.
(def %key-in-file?
  (fn (_ path key)
    (def text (guard (e ()) (File read-all path)))
    (def type (ssh-pubkey-type key))
    (def b64 (ssh-pubkey-base64 key))
    (if (null? text) #f
      (List any? (fn (_ line) ((fn (_ ws) (if (< (List length ws) 2) #f (if (str=? (first ws) type) (str=? (List ref 1 ws) b64) #f))) (%words line)))
        (Str8 split "\n" text)))))

; A certificate's options as OpenSSH's sshd reads them: (FORCE SOURCE PTY
; PORT AGENT), SOURCE the source-address list or (); or, when one is
; refused, logged, the reason the certificate is.
(def %cert-options
  (fn (_ c)
    (def crit (List ref 6 c))
    (def exts (List ref 7 c))
    (def named (fn (_ k) (List filter (fn (_ p) (str=? (first p) k)) crit)))
    (def bad (List find (fn (_ p) (not (List any? (fn (_ k) (str=? k (first p))) (list "force-command" "source-address" "verify-required")))) crit))
    (def force (named "force-command"))
    (def source (named "source-address"))
    (def cidrs (if (null? source) () (ssh-config-cidrs (rest (first source)))))
    (def has (fn (_ k) (List any? (fn (_ p) (str=? (first p) k)) exts)))
    (def refused (fn (_ m) (%log-at "error" m) "Invalid certificate options"))
    (List for-each
      (fn (_ p)
        (unless (List any? (fn (_ k) (str=? k (first p)))
                  (list "permit-X11-forwarding" "permit-agent-forwarding" "permit-port-forwarding" "permit-pty" "permit-user-rc" "no-touch-required"))
          (%log (Str8 append "Certificate extension \"" (first p) "\" is not supported"))))
      exts)
    (match
      ((> (List length force) 1) (refused "Certificate has multiple force-command options"))
      ((> (List length source) 1) (refused "Certificate has multiple source-address options"))
      ((not (if (null? cidrs) #t (pair? cidrs))) (refused "Certificate source-address contents invalid"))
      ((not (null? bad)) (refused (Str8 append "Certificate critical option \"" (first bad) "\" is not supported")))
      (#t (list (if (null? force) () (rest (first force))) cidrs
                (has "permit-pty") (has "permit-port-forwarding") (has "permit-agent-forwarding"))))))

; --- who may log in ---------------------------------------------------------

; The names of the groups a user is in, gid the user's own: getgrouplist
; and getgrgid through the FFI, as OpenSSH's ga_init reads them.
(def %user-groups
  (fn (_ user gid)
    (def libc (ffi-dlopen () 1))
    (def gs (str-make 4096))
    (def ns (str-make 4))
    (ptr-set! (str->ptr ns) 0 1024 4)
    (ptr-call (ffi-dlsym libc "getgrouplist") user gid (str->ptr gs) (str->ptr ns))
    (def n ((fn (_ n) (if (> n 1024) 1024 n)) (ptr-ref (str->ptr ns) 0 4)))
    (def name
      (fn (_ g)
        (def r (ptr-call (ffi-dlsym libc "getgrgid") g))
        (if (= r 0) () (ptr->str (int->ptr (ptr-ref-word (int->ptr r) 0))))))
    (List filter str?
      (List map (fn (_ i) (name (ptr-ref (str->ptr gs) (* 4 i) 4))) (List range 0 n)))))

; Whether a pattern of AllowUsers or DenyUsers takes user from ip, as
; OpenSSH's match_user: the user's name, case kept, and after the last @
; patterns the address must pass, no name looked up.
(def %user-pattern?
  (fn (_ p user ip)
    (def at (%last-at p))
    (if (null? at) (ssh-config-wild? p user)
      (if (ssh-config-wild? (Str8 sub 0 at p) user)
        (eq? (%from-ok? (Str8 sub (+ at 1) (- (Str8 length p) at 1) p) ip) #t)
        #f))))

; Why AllowUsers, DenyUsers, AllowGroups and DenyGroups keep user, gid
; the user's own, from ip out, in OpenSSH's words; () when they do not.
(def %refusal
  (fn (_ s user gid ip)
    (def why (fn (_ because) (Str8 append "User " user " from " ip " not allowed because " because)))
    (def allow-u (%get s (lit allow-users)))
    (def allow-g (%get s (lit allow-groups)))
    (def deny-g (%get s (lit deny-groups)))
    (def groups (if (if (null? allow-g) (null? deny-g) #f) () (%user-groups user gid)))
    ; each pattern one name or glob, case kept, as ga_match takes it
    (def in? (fn (_ pats) (List any? (fn (_ g) (List any? (fn (_ p) (ssh-config-wild? p g)) pats)) groups)))
    (match
      ((List any? (fn (_ p) (%user-pattern? p user ip)) (%get s (lit deny-users))) (why "listed in DenyUsers"))
      ((if (null? allow-u) #f (not (List any? (fn (_ p) (%user-pattern? p user ip)) allow-u))) (why "not listed in AllowUsers"))
      ((if (if (null? allow-g) (null? deny-g) #f) #f (null? groups)) (why "not in any group"))
      ((in? deny-g) (why "a group is listed in DenyGroups"))
      ((if (null? allow-g) #f (not (in? allow-g))) (why "none of user's groups are listed in AllowGroups"))
      (#t ()))))

; --- authorized principals --------------------------------------------------
;
; AuthorizedPrincipalsFile and AuthorizedPrincipalsCommand as OpenSSH's
; sshd has them: once either is set, a certificate whose CA is trusted
; lets its user in by a line naming one of its principals, the user's
; own name no longer counting; the line's options are held to as an
; authorized_keys line's are, then met with the certificate's.

; A user's passwd entry as (NAME UID GID HOME): this process's user's by
; getpwuid(3), any other's from /etc/passwd; () when there is none.
(def %passwd
  (fn (_ user)
    (def field (fn (_ e k) (rest (List find (fn (_ p) (eq? (first p) k)) e))))
    (def pw (if (str=? user (ssh-sys-me)) () (%entry "/etc/passwd" user)))
    (match
      ((str=? user (ssh-sys-me))
        ((fn (_ e) (if (null? e) () (list user (field e (lit uid)) (field e (lit gid)) (field e (lit dir)))))
         (Sys getpwuid (Sys getuid))))
      ((> (List length pw) 5)
        (list user (%cvt (List ref 2 pw) (Type named INTEGER) 10) (%cvt (List ref 3 pw) (Type named INTEGER) 10) (List ref 5 pw)))
      (#t ()))))

; The first line of text, as an authorized_principals file has it, to
; name one of principals: (LOC . OPTIONS), LOC where:N and OPTIONS as
; %key-options reads the line's text before the principal; () when no
; line does.  A `#` ends a line; one with a space or tab within has its
; options before the last space, or failing one the last tab; a line
; whose options do not read is logged and passed over.
(def %principals-line
  (fn (_ text where principals)
    (def ws? (fn (_ c) (if (= c #\space) #t (= c #\tab))))
    (def check
      (fn (_ line no)
        (def hash (Str8 index-of "#" line))
        (def l (if (null? hash) line (Str8 sub 0 hash line)))
        (def n (Str8 length l))
        (def a ((fn (self i) (if (if (< i n) (ws? (str-byte-ref l i)) #f) (self (+ i 1)) i)) 0))
        (def z ((fn (self e) (if (if (> e a) (ws? (str-byte-ref l (- e 1))) #f) (self (- e 1)) e)) n))
        (if (>= a z) ()
          (do (def body (Str8 sub a (- z a) l))
              (def m (Str8 length body))
              (def last-at (fn (_ c) ((fn (self i) (match ((< i 0) ()) ((= (str-byte-ref body i) c) i) (#t (self (- i 1))))) (- m 1))))
              (def sp ((fn (_ i) (if (null? i) (last-at #\tab) i)) (last-at #\space)))
              (def from (if (null? sp) 0 ((fn (self i) (if (if (< i m) (ws? (str-byte-ref body i)) #f) (self (+ i 1)) i)) sp)))
              (def name (Str8 sub from (- m from) body))
              (def o (if (null? sp) %no-options (%key-options body)))
              (def loc (Str8 append where ":" (%num no)))
              (match
                ((str? o) (do (%debug (Str8 append loc ": bad principals options: " o)) ()))
                ((List any? (fn (_ p) (str=? p name)) principals) (pair loc o))
                (#t ()))))))
    ((fn (self ls no found)
       (if (null? ls) found
         (self (rest ls) (+ no 1) (if (null? found) (check (first ls) no) found))))
     (Str8 split "\n" text) 1 ())))

; The line the user's AuthorizedPrincipalsFile has for principals, as
; %principals-line gives it: the path expanded as AuthorizedKeysFile's
; are, then globbed, each file read in turn; one that does not open, or
; is not a regular file, logged as OpenSSH's sshd logs it and passed over.
(def %principals-from-file
  (fn (_ s user principals)
    (def path (first (%key-files (list (%get s (lit principals-file))) user (%home user))))
    (%debug (Str8 append "trying authorized principals file " path))
    ((fn (self ps)
       (if (null? ps) ()
         (do (def p (first ps))
             (def type (guard (e ()) (File type p)))
             (def text
               (match
                 ((null? type) ())
                 ((not (eq? type (lit file))) (do (%log (Str8 append "User '" user "' authorized principals '" p "' is not a regular file")) ()))
                 (#t (guard (e (do (%log (Str8 append "Could not open user '" user "' authorized principals '" p "': " (ssh-sys-after-op (e msg)))) ()))
                       (File read-all p)))))
             ((fn (_ hit) (if (null? hit) (self (rest ps)) hit))
              (if (null? text) () (%principals-line text p principals))))))
     (ssh-config-glob path))))

; s with its %-tokens expanded from tokens, (LETTER . TEXT) pairs, %% a
; percent, as OpenSSH's percent_expand expands them: a token not among
; them, or a % that ends s, ends the connection, logged in its words.
(def %expand-tokens
  (fn (_ s tokens)
    (def n (Str8 length s))
    (def fatal
      (fn (_ m)
        (%log-at "error" (Str8 append "vdollar_percent_expand: " m))
        (%log-at "error" "percent_expand: failed")
        (Err raise 'value "percent_expand: failed" ())))
    ((fn (self i acc)
       (match
         ((>= i n) (Str8 join "" (List reverse acc)))
         ((not (= (str-byte-ref s i) #\%)) (self (+ i 1) (pair (Str8 sub i 1 s) acc)))
         ((>= (+ i 1) n) (fatal "invalid format"))
         (#t (do (def k (Str8 sub (+ i 1) 1 s))
                 (def p (if (str=? k "%") (pair k "%") (List find (fn (_ p) (str=? (first p) k)) tokens)))
                 (if (null? p) (fatal (Str8 append "unknown key %" k)) (self (+ i 2) (pair (rest p) acc)))))))
     0 ())))

; A command line's words as OpenSSH's argv_split has them: split at
; spaces and tabs outside quotes, ' or " quoting, a backslash before a
; quote, a backslash or, unquoted, a space standing for it; () when a
; quote does not close.
(def %argv-split
  (fn (_ s)
    (def n (Str8 length s))
    (def at (fn (_ i) (str-byte-ref s i)))
    (def ws? (fn (_ c) (if (= c #\space) #t (= c #\tab))))
    (def qc? (fn (_ c) (if (= c 34) #t (= c 39))))
    ; a word from i: (NEXT . WORD), or () when its quote does not close
    (def word
      (fn (self i q out)
        (match
          ((>= i n) (if (= q 0) (pair i (Str8 join "" (List reverse out))) ()))
          ((= (at i) 92)
            (if (if (< (+ i 1) n) (if (qc? (at (+ i 1))) #t (if (= (at (+ i 1)) 92) #t (if (= q 0) (= (at (+ i 1)) #\space) #f))) #f)
              (self (+ i 2) q (pair (Str8 sub (+ i 1) 1 s) out))
              (self (+ i 1) q (pair "\\" out))))
          ((if (= q 0) (ws? (at i)) #f) (pair i (Str8 join "" (List reverse out))))
          ((if (= q 0) (qc? (at i)) #f) (self (+ i 1) (at i) out))
          ((if (= q 0) #f (= (at i) q)) (self (+ i 1) 0 out))
          (#t (self (+ i 1) q (pair (Str8 sub i 1 s) out))))))
    ((fn (self i acc)
       (match
         ((>= i n) (List reverse acc))
         ((ws? (at i)) (self (+ i 1) acc))
         (#t ((fn (_ w) (if (null? w) () (self (first w) (pair (rest w) acc)))) (word i 0 ())))))
     0 ())))

; Words as one line, as OpenSSH's argv_assemble writes them for its log:
; a backslash before each quote and backslash, a word with a space or
; tab within in double quotes.
(def %argv-assemble
  (fn (_ words)
    (Str8 join " "
      (List map
        (fn (_ w)
          (def ws (if (null? (Str8 index-of " " w)) (not (null? (Str8 index-of "\t" w))) #t))
          (def e (Str8 join "" (List map (fn (_ i) ((fn (_ c) (if (List any? (fn (_ q) (str=? q c)) (list "\\" "'" "\"")) (Str8 append "\\" c) c)) (Str8 sub i 1 w)))
                                 (List range 0 (Str8 length w)))))
          (if ws (Str8 append "\"" e "\"") e))
        words))))

; A path's directory: /a/b's /a, /a's /.
(def %dirname
  (fn (_ p)
    (def i ((fn (self i) (match ((< i 0) ()) ((= (str-byte-ref p i) #\/) i) (#t (self (- i 1))))) (- (Str8 length p) 1)))
    (if (if (null? i) #t (= i 0)) "/" (Str8 sub 0 i p))))

; An absolute path with its links, . and .. resolved, as realpath(3)
; resolves it; (REASON) when it cannot be.
(def %realpath
  (fn (_ path)
    ((fn (self parts done links)
       (match
         ((null? parts) (if (str=? done "") "/" done))
         ((if (str=? (first parts) "") #t (str=? (first parts) ".")) (self (rest parts) done links))
         ((str=? (first parts) "..") (self (rest parts) ((fn (_ up) (if (str=? up "/") "" up)) (%dirname (if (str=? done "") "/" done))) links))
         (#t
           (do (def p (Str8 append done "/" (first parts)))
               (def t (guard (e ()) (File ltype p)))
               (match
                 ((null? t) (list "No such file or directory"))
                 ((eq? t (lit link))
                   (if (> links 31) (list "Too many levels of symbolic links")
                     ((fn (_ to) (self (List append (Str8 split "/" to) (rest parts)) (if (%prefix? "/" to) "" done) (+ links 1)))
                      (File readlink p))))
                 (#t (self (rest parts) p links)))))))
     (Str8 split "/" path) "" 0)))

; Why a command at path, whose stat is st, is not safe to run, as
; OpenSSH's safe_path judges it for root: its real path a regular file,
; it and each directory above it owned by root and written by no one
; else; () when it is safe.
(def %unsafe-path
  (fn (_ path st)
    (def field (fn (_ st k) (rest (List find (fn (_ p) (eq? (first p) k)) st))))
    (def bad? (fn (_ st) (if (= (field st (lit uid)) 0) (not (= (& (field st (lit mode)) 18) 0)) #t)))
    (def real (%realpath path))
    (match
      ((pair? real) (Str8 append "realpath " path " failed: " (first real)))
      ((not (eq? (field st (lit file-type)) (lit file))) (Str8 append real " is not a regular file"))
      ((bad? st) (Str8 append "bad ownership or modes for file " real))
      (#t ((fn (self d)
             ((fn (_ dst)
                (match
                  ((if (null? dst) #t (bad? dst)) (Str8 append "bad ownership or modes for directory " d))
                  ((str=? d "/") ())
                  (#t (self (%dirname d)))))
              (guard (e ()) (File stat d))))
           (%dirname real))))))

; argv run as the user pw, (NAME UID GID HOME), as OpenSSH's subprocess
; runs a command whose output it reads: its standard input /dev/null,
; its standard error the server's, no other
; descriptor open, the environment PATH, USER, LOGNAME, HOME and LANG;
; run as root, it takes the user's groups, group and uid, and run as
; another user it can be only that one.  (OUTPUT . STATUS).
(def %run-as
  (fn (_ pw argv)
    (def p (Sys pipe))
    (def lang (Sys getenv "LANG"))
    (def pid (Sys fork))
    (when (= pid 0)
      (def devnull (File open "/dev/null" (lit rdwr)))
      (Sys dup2 devnull 0)
      (Sys dup2 (rest p) 1)
      (List for-each (fn (_ fd) (Sys close fd)) (List range 3 1024))
      (if (= (Sys getuid) 0)
        (do (def libc (ffi-dlopen () 1))
            (def ok? (fn (_ r) (>= (Sys %sign-fold r) 0)))
            (unless (if (ok? (ptr-call (ffi-dlsym libc "initgroups") (first pw) (List ref 2 pw)))
                      (if (ok? (ptr-call (ffi-dlsym libc "setgid") (List ref 2 pw))) (ok? (ptr-call (ffi-dlsym libc "setuid") (List ref 1 pw))) #f)
                      #f)
              (Sys exit 1)))
        (unless (= (Sys getuid) (List ref 1 pw)) (Sys exit 1)))
      (List for-each (fn (_ e) (Sys unsetenv (first (Str8 split "=" e)))) (Sys environ))
      (Sys setenv "PATH" "/usr/bin:/bin:/usr/sbin:/sbin")
      (Sys setenv "USER" (first pw))
      (Sys setenv "LOGNAME" (first pw))
      (Sys setenv "HOME" (List ref 3 pw))
      (unless (null? lang) (Sys setenv "LANG" lang))
      (Sys exec (first argv) (rest argv))
      (Sys exit 127))
    (Sys close (rest p))
    (def buf (str-make 4096))
    (def text
      ((fn (self acc)
         (def n (File read (first p) buf 4096))
         (if (< n 1) (Str8 join "" (List reverse acc)) (self (pair (Str8 sub 0 n buf) acc))))
       ()))
    (Sys close (first p))
    (pair text (Sys wait pid))))

; The reason OpenSSH logs for a ...CommandUser getpwnam does not find: the
; errno left by whatever ran last, which differs between the two commands.
(def %no-user-reason
  (fn (_ tag)
    (match
      ((not os-darwin?) "Success")
      ((str=? tag "AuthorizedKeysCommand") "Invalid argument")
      (#t "Operation not permitted"))))

; A command the settings name run for user and its output put to use: tag
; AuthorizedKeysCommand or AuthorizedPrincipalsCommand, line the setting,
; runas-setting its ...User and tokens the %-tokens its arguments take.
; Its standard error is the server's.  The command is split as
; argv_split splits it and its arguments expanded; with no arguments the
; user's name is its one.  It runs as the user named, %u the user, from
; a path %unsafe-path passes; what (use OUTPUT) answers stands only on an
; exit status of 0.  () when the command does not run, logged in
; OpenSSH's words.
(def %from-command
  (fn (_ tag line runas-setting user tokens use)
    (def runas-name (%expand-tokens runas-setting (list (pair "u" user))))
    (def runas (%passwd runas-name))
    (def av (%argv-split line))
    (match
      ((null? runas)
        (do (%log-at "error" (Str8 append tag "User \"" runas-name "\" not found: " (%no-user-reason tag))) ()))
      ((null? av) (do (%log-at "error" (Str8 append tag " \"" line "\" contains invalid quotes")) ()))
      (#t
        (do (def argv (pair (first av) (if (null? (rest av)) (list user) (List map (fn (_ a) (%expand-tokens a tokens)) (rest av)))))
            (def command (if (null? (rest av)) (Str8 append (first av) " " user) (%argv-assemble argv)))
            (def st (guard (e (ssh-sys-after-op (e msg))) (File stat (first av))))
            (def unsafe (if (str? st) () (%unsafe-path (first av) st)))
            (match
              ((str? st) (do (%log-at "error" (Str8 append "Could not stat " tag " \"" (first av) "\": " st)) ()))
              ((not (null? unsafe)) (do (%log-at "error" (Str8 append "Unsafe " tag " \"" (first av) "\": " unsafe)) ()))
              (#t
                (do (def out (%run-as runas argv))
                    (def hit (use (first out)))
                    (if (= (rest out) 0) hit
                      (do (%log (Str8 append tag " " command " failed, status " (%num (rest out)))) ()))))))))))

; The %-tokens both commands take: %C the connection, %D the routing
; domain, none here, %U, %u and %h the user's uid, name and home, %t the
; key's type, %f its fingerprint and %k its base64.
(def %command-tokens
  (fn (_ key user conn)
    (def pw (%passwd user))
    (list (pair "C" conn) (pair "D" "") (pair "U" (if (null? pw) "" (%num (List ref 1 pw)))) (pair "u" user) (pair "h" (%home user))
          (pair "t" (ssh-pubkey-type key)) (pair "f" (ssh-blob-fingerprint (ssh-pubkey-blob (ssh-pubkey-plain key))))
          (pair "k" (ssh-pubkey-base64 key)))))

; The line AuthorizedPrincipalsCommand's output has for the certificate,
; as %principals-line gives it, LOC (command):N.  Its arguments take
; %command-tokens' and %T, %F and %K, the CA's type, fingerprint and
; base64, %i the key id and %s the serial.
(def %principals-from-command
  (fn (_ s key user conn principals)
    (def c (ssh-pubkey-cert key))
    (def ca (List ref 8 c))
    (%from-command "AuthorizedPrincipalsCommand" (%get s (lit principals-command)) (%get s (lit principals-user)) user
      (List append (%command-tokens key user conn)
        (list (pair "T" (ssh-pubkey-type ca)) (pair "F" (ssh-blob-fingerprint (ssh-pubkey-blob ca))) (pair "K" (ssh-pubkey-base64 ca))
              (pair "i" (List ref 2 c)) (pair "s" (%num (first c)))))
      (fn (_ out) (%principals-line out "(command)" principals)))))

; Whether a principals line's options refuse the user from ip, as
; OpenSSH's sshd holds them: an expiry-time past, principals= or
; cert-authority, which have no place there, or a from= the address
; misses; each logged in its words.
(def %principals-refused?
  (fn (_ o user ip)
    (def from (List ref 1 o))
    (def from-ok (if (null? from) #t (%from-ok? from ip)))
    (match
      ((if (null? (List ref 9 o)) #f (< (List ref 9 o) (Sys now))) (do (%debug (Str8 append "principals: entry expired at " (%num (List ref 9 o)))) #t))
      ((if (null? (List ref 2 o)) #f (not (List ref 3 o))) (do (%debug "principals: principals on non-CA key") #t))
      ((List ref 3 o) (do (%debug "principals: cert-authority flag invalid here") #t))
      ((not (if (null? from-ok) #f from-ok))
        (do (when (null? from-ok) (%debug "principals: invalid from criteria"))
            (%log (Str8 append "principals: Authentication tried for " user " with correct key but not from a permitted host (host="
                               ip ", ip=" ip ", required=" from ")."))
            #t))
      (#t #f))))

; What a certificate grants user from ip under the settings, or () when
; it lets no one in; conn names the connection, as %C has it.  With
; AuthorizedPrincipalsFile or AuthorizedPrincipalsCommand set, the line
; naming a principal stands in place of the user's name: its command
; the one forced unless the certificate forces another, and what it
; permits the most the certificate may.
(def %cert-grant
  (fn (_ s key user ip conn)
    (def cas (%get s (lit user-cas)))
    (def c (ssh-pubkey-cert key))
    (def ca (List ref 8 c))
    (def ca-words (Str8 append (ssh-pubkey-label ca) " CA " (ssh-blob-fingerprint (ssh-pubkey-blob ca))))
    (def refuse
      (fn (_ reason)
        (%log-at "error" (Str8 append "Refusing certificate ID \"" (List ref 2 c) "\" serial=" (%num (first c)) " signed by " ca-words ": " reason))
        ()))
    (match
      ((null? cas) ())
      ((not (%key-in-file? cas ca)) (do (%debug (Str8 append "CA " ca-words " is not listed in " cas)) ()))
      (#t
        (do (def file? (not (null? (%get s (lit principals-file)))))
            (def command? (not (null? (%get s (lit principals-command)))))
            (def by-file (if file? (%principals-from-file s user (List ref 3 c)) ()))
            (def found (if (if (null? by-file) command? #f) (%principals-from-command s key user conn (List ref 3 c)) by-file))
            (def po (if (null? found) () (rest found)))
            (def why
              (if (if (if file? #t command?) (null? found) #f) "Certificate does not contain an authorized principal"
                (ssh-cert-check key #f (if (if file? #t command?) () user) (Sys now))))
            (def o (if (null? why) (%cert-options c) why))
            (match
              ((str? o) (refuse o))
              ((if (null? (List ref 1 o)) #f (not (ssh-config-cidrs-take? (List ref 1 o) ip)))
                (do (%log (Str8 append "cert: Authentication tried for " user " with valid certificate but not from a permitted source address (" ip ")."))
                    (refuse "Refused by certificate options")))
              ((if (null? po) #f (%principals-refused? po user ip)) (refuse "Refused by certificate principals options"))
              ((if (null? po) #f (if (null? (first po)) #f (if (null? (first o)) #f (not (str=? (first po) (first o))))))
                (refuse "forced command options do not match"))
              (#t
                (do (%log-at "verbose" (Str8 append "Accepted certificate ID \"" (List ref 2 c) "\" (serial " (%num (first c)) ") signed by " ca-words " via " cas))
                    (if (null? po) (List append (pair (first o) (rest (rest o))) (list () ()))
                      (list (if (null? (first po)) (first o) (first po))
                            (if (List ref 4 po) (List ref 2 o) #f) (if (List ref 5 po) (List ref 3 o) #f) (if (List ref 6 po) (List ref 4 o) #f)
                            (List ref 7 po) (List ref 8 po)))))))))))

; Whether RevokedKeys' files revoke a key, as OpenSSH's sshd checks them
; before any other: a file naming it, or for a certificate its plain key
; or its CA, revokes it, and so does a file that does not read; each
; logged in OpenSSH's words.
(def %revoked?
  (fn (_ s key)
    (def label (ssh-pubkey-label key))
    (def fp (ssh-blob-fingerprint (ssh-pubkey-blob (ssh-pubkey-plain key))))
    ((fn (self fs)
       (if (null? fs) #f
         ((fn (_ r)
            (match
              ((str? r) (do ((fn (_ w) (unless (null? w) (%log-at "error" w))) (ssh-revoked-why (first fs)))
                            (%log-at "error" (Str8 append "Error checking authentication key " label " " fp " in revoked keys file " (first fs) ": " r)) #t))
              (r (do (%log-at "error" (Str8 append "Authentication key " label " " fp " revoked by file " (first fs))) #t))
              (#t (self (rest fs)))))
          (ssh-revoked-by (first fs) key))))
     (%get s (lit revoked)))))

; --- authorized_keys options -----------------------------------------------
;
; A line's options as OpenSSH's sshd reads them (sshd(8) AUTHORIZED_KEYS
; FILE FORMAT): command, from and principals, cert-authority, restrict,
; and pty, port-forwarding, agent-forwarding, x11-forwarding, user-rc,
; touch-required and verify-required, each with no- before it.
; environment is read and passed over, as OpenSSH's sshd passes it over
; without PermitUserEnvironment.  expiry-time, permitopen and permitlisten
; are held to; tunnel is not served: a line with it lets no one in.

; The options of a line's text: (FORCE FROM PRINCIPALS CA PTY PORT AGENT
; OPENS LISTENS EXPIRY), OPENS and LISTENS (HOST . PORT) pairs, EXPIRY a
; time or (),
; FORCE, FROM and PRINCIPALS the values given or (); or the reason they
; do not read, in OpenSSH's words.
(def %no-options (list () () () #f #t #t #t () () ()))
(def %key-options
  (fn (_ text)
    (def n (Str8 length text))
    (def at (fn (_ i) (str-byte-ref text i)))
    ; a "..." value from i, \" a quote: (VALUE . NEXT), or the reason
    (def quoted
      (fn (_ i)
        (if (if (< i n) (= (at i) #\") #f)
          ((fn (self j acc)
             (match ((>= j n) "missing end quote")
                    ((= (at j) #\") (pair (Str8 join "" (List reverse acc)) (+ j 1)))
                    ((if (= (at j) #\\) (if (< (+ j 1) n) (= (at (+ j 1)) #\") #f) #f) (self (+ j 2) (pair "\"" acc)))
                    (#t (self (+ j 1) (pair (Str8 sub j 1 text) acc)))))
           (+ i 1) ())
          "missing start quote")))
    (def flags (list "port-forwarding" "agent-forwarding" "x11-forwarding" "touch-required" "verify-required" "pty" "user-rc"))
    (def valued-names (list "command" "principals" "from" "expiry-time" "environment" "permitopen" "permitlisten" "tunnel"))
    (def put (fn (_ o k v) (List map (fn (_ i) (if (= i k) v (List ref i o))) (List range 0 10))))
    ; a permitopen or permitlisten value, HOST:PORT, [HOST]:PORT for an
    ; IPv6 address: (HOST . PORT), PORT a number or "*"; or the reason
    (def permit
      (fn (_ v)
        (def m (Str8 length v))
        (def bracket (if (> m 0) (= (str-byte-ref v 0) #\[) #f))
        (def close (if bracket (Str8 index-of "]" v) ()))
        (def colon (match ((not bracket) (Str8 index-of ":" v))
                          ((null? close) ())
                          ((if (< (+ close 1) m) (= (str-byte-ref v (+ close 1)) #\:) #f) (+ close 1))
                          (#t ())))
        (def host (match ((not (null? close)) (Str8 sub 1 (- close 1) v))
                         ((null? colon) v)
                         (#t (Str8 sub 0 colon v))))
        (def port (if (null? colon) () (Str8 sub (+ colon 1) (- m colon 1) v)))
        (def number (if (null? port) () (ssh-config-int-or-nil port)))
        (match
          ((if bracket (null? close) #f) "invalid permission hostname")
          ((null? port) "invalid permission port")
          ((str=? port "*") (pair host "*"))
          ((if (null? number) #t (if (< number 1) #t (> number 65535))) "invalid permission port")
          (#t (pair host number)))))
    ((fn (self i o)
       (def k ((fn (self j) (if (if (< j n) (not (List any? (fn (_ c) (= (at j) c)) (list #\= #\, #\space #\tab))) #f) (self (+ j 1)) j)) i))
       (def word (Str8 downcase (Str8 sub i (- k i) text)))
       (def valued (if (< k n) (= (at k) #\=) #f))
       (def neg (if (> (Str8 length word) 3) (str=? (Str8 sub 0 3 word) "no-") #f))
       (def flag (if neg (Str8 sub 3 (- (Str8 length word) 3) word) word))
       ; the option read: (OPTIONS . NEXT), or the reason
       (def step
         (match
           ((if valued (List any? (fn (_ v) (str=? v word)) valued-names) #f)
             ((fn (_ q)
                (match
                  ((str? q) q)
                  ((if (str=? word "command") (not (null? (first o))) #f) "multiple \"command\" clauses")
                  ((if (str=? word "from") (not (null? (List ref 1 o))) #f) "multiple \"from\" clauses")
                  ((if (str=? word "principals") (not (null? (List ref 2 o))) #f) "multiple \"principals\" clauses")
                  ((str=? word "command") (pair (put o 0 (first q)) (rest q)))
                  ((str=? word "from") (pair (put o 1 (first q)) (rest q)))
                  ((str=? word "principals") (pair (put o 2 (first q)) (rest q)))
                  ((str=? word "environment")
                    (if ((fn (_ e) (if (null? e) #f (> e 0))) (Str8 index-of "=" (first q))) (pair o (rest q)) "invalid environment string"))
                  ((str=? word "expiry-time")
                    ((fn (_ t)
                       (match ((if (null? t) #t (= t 0)) "invalid expires time")
                              ((if (null? (List ref 9 o)) #f (< (List ref 9 o) t)) (pair o (rest q)))
                              (#t (pair (put o 9 t) (rest q)))))
                     (ssh-keygen-time (first q))))
                  ((str=? word "permitopen")
                    ((fn (_ p) (if (str? p) p (pair (put o 7 (List append (List ref 7 o) (list p))) (rest q)))) (permit (first q))))
                  ((str=? word "permitlisten")
                    ((fn (_ p) (if (str? p) p (pair (put o 8 (List append (List ref 8 o) (list p))) (rest q))))
                     (permit (if (null? (Str8 index-of ":" (first q))) (Str8 append "*:" (first q)) (first q)))))
                  (#t (Str8 append "\"" word "\" is not served"))))
              (quoted (+ k 1))))
           (valued "unknown key option")
           ((str=? word "restrict") (pair (put (put (put o 4 #f) 5 #f) 6 #f) k))
           ((str=? word "cert-authority") (pair (put o 3 #t) k))
           ((List any? (fn (_ f) (str=? f flag)) flags)
             (pair (match ((str=? flag "pty") (put o 4 (not neg)))
                          ((str=? flag "port-forwarding") (put o 5 (not neg)))
                          ((str=? flag "agent-forwarding") (put o 6 (not neg)))
                          (#t o))
                   k))
           (#t "unknown key option")))
       (match
         ((str? step) step)
         ((>= (rest step) n) (first step))
         ((List any? (fn (_ c) (= (at (rest step)) c)) (list #\space #\tab)) (first step))
         ((not (= (at (rest step)) #\,)) "unknown key option")
         ((>= (+ (rest step) 1) n) "unexpected end-of-options")
         (#t (self (+ (rest step) 1) (first step)))))
     0 %no-options)))

; Whether from='s patterns take an address, as OpenSSH's match_host_and_ip
; does with no name looked up: an entry an address, a CIDR block or a
; pattern, ! before it refusing; #t, #f, or ()  when an entry does not
; read.
(def %from-ok?
  (fn (_ patterns ip)
    (def hits
      (List map
        (fn (_ e)
          (def neg (if (> (Str8 length e) 0) (= (str-byte-ref e 0) #\!) #f))
          (def body (if neg (Str8 sub 1 (- (Str8 length e) 1) e) e))
          (def cidr (if (= (Str8 length body) 0) #f (ssh-config-cidrs body)))
          (match
            ((= (Str8 length body) 0) "bad")
            ((pair? cidr) (if (ssh-config-cidrs-take? cidr ip) (if neg "no" "yes") ()))
            ((not (null? (Str8 index-of "/" body))) "bad")
            ((ssh-wild? (Str8 downcase body) ip) (if neg "no" "yes"))
            (#t ())))
        (Str8 split "," patterns)))
    (def is (fn (_ w) (List any? (fn (_ h) (if (str? h) (str=? h w) #f)) hits)))
    (match ((is "bad") ())
           ((is "no") #f)
           (#t (is "yes")))))

; What key lines, as %key-lines-of gives them, grant a key from ip, the
; first that lets it in: a plain key by a line naming it, a certificate
; by a cert-authority line naming its CA, as OpenSSH's sshd checks each,
; its refusals logged in its words.  () when no line lets it in.
(def %key-grant
  (fn (_ s key user ip lines)
    (def cert? (ssh-pubkey-cert? key))
    (def c (if cert? (ssh-pubkey-cert key) ()))
    (def want (if cert? (List ref 8 c) key))
    (def type (ssh-pubkey-type want))
    (def b64 (ssh-pubkey-base64 want))
    (def fp (Str8 append (ssh-pubkey-label want) " " (ssh-blob-fingerprint (ssh-pubkey-blob want))))
    (def line-grant
      (fn (_ l)
        (def loc (Str8 append (first l) ":" (%num (List ref 1 l))))
        (def o (if (null? (List ref 2 l)) %no-options (%key-options (List ref 2 l))))
        (def refused (fn (_ why) (%log-at "error" (Str8 append why " at " loc)) ()))
        (def cert-refused
          (fn (_ why)
            (%log-at "error" (Str8 append "Refusing certificate ID \"" (List ref 2 c) "\" serial=" (%num (first c))
                                          " signed by " (ssh-pubkey-label want) " CA " (ssh-blob-fingerprint (ssh-pubkey-blob want)) " via " loc ": " why))
            ()))
        (def from (if (str? o) () (List ref 1 o)))
        (def from-ok (if (null? from) #t (%from-ok? from ip)))
        (match
          ((not (if (str=? (List ref 3 l) type) (str=? (List ref 4 l) b64) #f)) ())
          ((str? o) (do (%debug (Str8 append loc ": bad key options: " o)) ()))
          ((if cert? (not (List ref 3 o)) (List ref 3 o)) ())
          ((if (null? (List ref 9 o)) #f (< (List ref 9 o) (Sys now)))
            (do (%debug (Str8 append loc ": entry expired at " (%num (List ref 9 o)))) (refused "Refused by key options")))
          ((if (not (null? (List ref 2 o))) (not (List ref 3 o)) #f)
            (do (%debug (Str8 append loc ": principals on non-CA key")) (refused "Refused by key options")))
          ((not (if (null? from-ok) #f from-ok))
            (do (when (null? from-ok) (%debug (Str8 append loc ": invalid from criteria")))
                (%log (Str8 append loc ": Authentication tried for " user " with correct key but not from a permitted host (host="
                                   ip ", ip=" ip ", required=" from ")."))
                (refused "Refused by key options")))
          ((not cert?)
            (do (%log-at "verbose" (Str8 append "Accepted key " fp " found at " loc))
                (list (first o) (List ref 4 o) (List ref 5 o) (List ref 6 o) (List ref 7 o) (List ref 8 o))))
          (#t
            (do (def co (%cert-options c))
                (def principals (List ref 2 o))
                (def why (if (str? co) ()
                           (if (null? principals) (ssh-cert-check key #f user (Sys now))
                             (if (List any? (fn (_ p) (List any? (fn (_ q) (str=? p q)) (Str8 split "," principals))) (List ref 3 c))
                               (ssh-cert-check key #f () (Sys now))
                               "Certificate does not contain an authorized principal"))))
                (match
                  ((str? co) (cert-refused "Invalid certificate options"))
                  ((if (null? (List ref 1 co)) #f (not (ssh-config-cidrs-take? (List ref 1 co) ip)))
                    (do (%log (Str8 append loc ": Authentication tried for " user
                                           " with valid certificate but not from a permitted source address (" ip ")."))
                        (cert-refused "Refused by certificate options")))
                  ((if (null? (first o)) #f (if (null? (first co)) #f (not (str=? (first o) (first co)))))
                    (cert-refused "forced command options do not match"))
                  ((not (null? why)) (cert-refused why))
                  (#t
                    (do (%log-at "verbose" (Str8 append "Accepted certificate ID \"" (List ref 2 c) "\" (serial " (%num (first c))
                                                        ") signed by CA " fp " found at " loc))
                        (list (if (null? (first o)) (first co) (first o))
                              (if (List ref 4 o) (List ref 2 co) #f) (if (List ref 5 o) (List ref 3 co) #f) (if (List ref 6 o) (List ref 4 co) #f)
                              (List ref 7 o) (List ref 8 o))))))))))
    ((fn (self ls) (if (null? ls) () ((fn (_ g) (if (null? g) (self (rest ls)) g)) (line-grant (first ls)))))
     lines)))

; What the user's authorized_keys files grant a key.
(def %files-grant
  (fn (_ s key user ip) (%key-grant s key user ip (%key-lines (%key-files (%get s (lit authorized)) user (%home user))))))

; What AuthorizedKeysCommand's output grants a key, read as an
; authorized_keys file named by the setting; () with none set.  Its
; arguments take %command-tokens'.
(def %command-grant
  (fn (_ s key user ip conn)
    (def line (%get s (lit keys-command)))
    (if (null? line) ()
      (%from-command "AuthorizedKeysCommand" line (%get s (lit keys-user)) user (%command-tokens key user conn)
        (fn (_ out) (%key-grant s key user ip (%key-lines-of (list (pair line out)))))))))

; --- authentication (RFC 4252): publickey, Ed25519, RSA or ECDSA, and password

; The methods a failure offers.
(def %failure
  (fn (_ c s)
    (def f (%packet-of ssh-msg-userauth-failure))
    (ssh-put-names f (List append (if (%get s (lit pubkey)) (list "publickey") ())
                                  (if (%get s (lit password)) (list "password") ())))
    (ssh-put-bool f #f)
    (%send c f)))

; A colon-separated file's line for name, as its fields, or ().
(def %entry
  (fn (_ path name)
    (def text (guard (e ()) (File read-all path)))
    (if (null? text) ()
      (List find (fn (_ fs) (if (null? fs) #f (str=? (first fs) name)))
        (List map (fn (_ l) (Str8 split ":" l)) (Str8 split "\n" text))))))

; A user's home directory: the passwd entry's, or HOME.
(def %home
  (fn (_ user)
    (def pw (%entry "/etc/passwd" user))
    (if (> (List length pw) 5) (List ref 5 pw) (Sys getenv "HOME"))))

; A user's password hash: the passwd entry's, or the shadow entry's when
; that is "x"; () when there is none.
(def %hash-of
  (fn (_ user)
    (def pw (%entry "/etc/passwd" user))
    (def h (if (< (List length pw) 2) () (List ref 1 pw)))
    (if (if (null? h) #f (str=? h "x"))
      ((fn (_ sh) (if (< (List length sh) 2) () (List ref 1 sh))) (%entry "/etc/shadow" user))
      h)))

(def %prefix?
  (fn (_ p s) (if (< (Str8 length s) (Str8 length p)) #f (str=? (Str8 sub 0 (Str8 length p) s) p))))

; crypt(3) of a password with a stored hash as its salt, through x-lang's
; Crypt: $1$, $5$, $6$ or traditional DES; () for a hash crypt refuses,
; a locked account's "!" or "*".
(def %crypt
  (fn (_ password stored)
    (def after (fn (_ n) (Str8 sub n (- (Str8 length stored) n) stored)))
    (match
      ((%prefix? "$1$" stored) (Crypt md5 password (after 3)))
      ((%prefix? "$5$" stored) (Crypt sha256 password (after 3)))
      ((%prefix? "$6$" stored) (Crypt sha512 password (after 3)))
      ((if (= (Str8 length stored) 13) (not (%prefix? "$" stored)) #f)
        (guard (e ()) (Crypt des password stored)))
      (#t ()))))

; A password request checked: no change asked, root let in only as
; PermitRootLogin yes allows, a hash there, not locked, not blank unless
; PermitEmptyPasswords, and the crypt equal.  Each refusal logged as
; OpenSSH logs it.
(def %password-ok
  (fn (_ in user from s)
    (def change (ssh-get-bool in))
    (def password (ssh-get-text in))
    (def stored (if change () (%hash-of user)))
    (def test (if (null? stored) () (%crypt password stored)))
    (def failed (fn (_) (%log (Str8 append "Failed password for " user " from " from " ssh2")) #f))
    (match
      ((if (str=? user "root") (not (str=? (%get s (lit root)) "yes")) #f)
        (do (%log (Str8 append "ROOT LOGIN REFUSED FROM " from)) (failed)))
      ((null? stored) (failed))
      ((null? test) (do (%log (Str8 append "User " user " not allowed because account is locked")) (failed)))
      ((if (= (Str8 length stored) 0) (not (%get s (lit empty))) #f) (failed))
      ((str=? test stored) (do (%log (Str8 append "Accepted password for " user " from " from " ssh2")) #t))
      (#t (failed)))))

; Requests answered until one succeeds, for the user this server runs as,
; or, run as root, for any user the passwd file names: a key in the
; user's authorized_keys file, or a certificate TrustedUserCAKeys's CA
; signed for the user, or for a principal AuthorizedPrincipalsFile or
; AuthorizedPrincipalsCommand names, whose signature over the session id
; and the request checks, or the user's password.  A key request with no
; signature asks whether the key would do, and is answered PK_OK when it
; would.  MaxAuthTries failures disconnect.  conn names the connection
; as %conn-id does.  Answers (USER . GRANT), GRANT what the user may do
; as %cert-grant gives it.
(def %authenticate
  (fn (_ c s from conn)
    (def sr (ssh-expect! c ssh-msg-service-request "SERVICE_REQUEST"))
    (def sin (ssh-in (first sr) 1 (- (rest sr) 1)))
    (unless (str=? (ssh-get-text sin) "ssh-userauth")
      (Err raise 'value "a service other than ssh-userauth asked for" ()))
    (def sa (%packet-of ssh-msg-service-accept))
    (ssh-put-text sa "ssh-userauth")
    (%send c sa)
    (def me (ssh-sys-me))
    (def anyone (= (Sys getuid) 0))
    (def refusal-said (Vector make 1 ()))
    (def root-key? (fn (_ user) (if (str=? user "root") (List any? (fn (_ v) (str=? v (%get s (lit root)))) (list "yes" "prohibit-password")) #t)))
    ((fn (self failures)
       (def fail
         (fn (_ user counted)
           (def n (if counted (+ failures 1) failures))
           (if (>= n (%get s (lit tries)))
             (do (%log-at "error" (Str8 append "maximum authentication attempts exceeded for " user " from " from " ssh2 [preauth]"))
                 (def d (%packet-of ssh-msg-disconnect))
                 (ssh-put-uint32 d 2)
                 (ssh-put-text d "Too many authentication failures")
                 (ssh-put-text d "")
                 (%send c d)
                 (Err raise 'io "too many authentication failures" ()))
             (do (%failure c s) (self n)))))
       (def p (ssh-expect! c ssh-msg-userauth-request "USERAUTH_REQUEST"))
       (def in (ssh-in (first p) 1 (- (rest p) 1)))
       (def user (ssh-get-text in))
       (def service (ssh-get-text in))
       (def method (ssh-get-text in))
       (def upw (if (str=? method "none") () (%passwd user)))
       (def refused (if (null? upw) () (%refusal s user (List ref 2 upw) (first (Str8 split " " from)))))
       (match
         ((str=? method "none") (do (%failure c s) (self failures)))
         ((if anyone (null? (%entry "/etc/passwd" user)) (not (str=? user me)))
           (do (%log (if (null? (%entry "/etc/passwd" user)) (Str8 append "Invalid user " user " from " from)
                       (Str8 append "User " user " from " from " not allowed because this server serves only " me)))
               (fail user #t)))
         ; AllowUsers and the rest, said once a connection as OpenSSH's
         ; sshd says it
         ((not (null? refused))
           (do (when (null? (%rn refusal-said 1)) (do (%log refused) (%rn! refusal-said 1 #t)))
               (fail user #t)))
         ((if (%get s (lit password)) (str=? method "password") #f)
           (if (%password-ok in user from s)
             (do (%send c (%packet-of ssh-msg-userauth-success)) (pair user %all-granted))
             (fail user #t)))
         ((if (%get s (lit pubkey)) (str=? method "publickey") #f)
           (do (def signed? (ssh-get-bool in))
               (def alg (ssh-get-text in))
               (def blob (ssh-get-string in))
               ; the key, of any type served, offered with an algorithm it
               ; signs with -- a certificate's with -cert-v01@openssh.com
               ; after it -- and PubkeyAcceptedAlgorithms allows; then in
               ; authorized_keys, or a certificate whose CA is trusted
               (def key (guard (e ()) (ssh-pubkey-of (ssh-in-buf in) (first blob) (rest blob))))
               (def suffix (Str8 index-of "-cert-v01@openssh.com" alg))
               (def plain-alg (if (null? suffix) alg (Str8 sub 0 suffix alg)))
               (def cert? (if (null? key) #f (ssh-pubkey-cert? key)))
               (def grant
                 (if (if (root-key? user) (not (null? key)) #f)
                   (if (if (if cert? (not (null? suffix)) (null? suffix))
                         (if (List any? (fn (_ a) (str=? a plain-alg)) (ssh-pubkey-algorithms key))
                           (List any? (fn (_ a) (str=? a alg)) (%get s (lit pubkey-algs)))
                           #f)
                         #f)
                     ; not revoked; then a certificate by TrustedUserCAKeys, then the files' lines, then the command's
                     (if (%revoked? s key) () ((fn (_ ip) ((fn (_ g) (if (null? g) ((fn (_ g) (if (null? g) (%command-grant s key user ip conn) g)) (%files-grant s key user ip)) g)) (if cert? (%cert-grant s key user ip conn) ())))
                      (first (Str8 split " " from))))
                     ())
                   ()))
               (match
                 ((null? grant) (fail user #t))
                 ((not signed?)
                   (do (def ok (%packet-of %msg-userauth-pk-ok))
                       (ssh-put-text ok alg)
                       (ssh-put-string ok (ssh-in-buf in) (first blob) (rest blob))
                       (%send c ok)
                       (self failures)))
                 (#t
                   (do (def sig (ssh-get-string in))
                       ; what was signed: the session id as a string, then the
                       ; request up to the signature's own length field
                       (def data (ssh-out))
                       (ssh-put-string data (ssh-session-id c) 0 32)
                       (ssh-put-bytes data (first p) 0 (- (first sig) 4))
                       (def msg (ssh-out-run data))
                       ; a certificate named by its plain key's fingerprint,
                       ; then its ID, serial and CA
                       (def line (Str8 append " for " user " from " from " ssh2: " (ssh-pubkey-label key) " "
                                              (ssh-blob-fingerprint (ssh-pubkey-blob (ssh-pubkey-plain key)))
                                              (if cert? ((fn (_ ct) (Str8 append " ID " (List ref 2 ct) " (serial " (%num (first ct)) ") CA "
                                                                         (ssh-pubkey-label (List ref 8 ct)) " "
                                                                         (ssh-blob-fingerprint (ssh-pubkey-blob (List ref 8 ct)))))
                                                         (ssh-pubkey-cert key))
                                                "")))
                       (if (ssh-pubkey-verify? key (list (first p) (first sig) (rest sig)) (list (first msg) 0 (rest msg)))
                         (do (%send c (%packet-of ssh-msg-userauth-success))
                             (%log (Str8 append "Accepted publickey" line))
                             (pair user grant))
                         (do (%log (Str8 append "Failed publickey" line)) (fail user #t))))))))
         (#t (fail user #t))))
     0)))

; --- the command, on three pipes ------------------------------------------

; The command run in the user's shell, or the shell itself when command
; is (), in the user's home directory as OpenSSH's sessions start: on
; three pipes, (PID IN OUT ERR), IN the end we write, OUT and ERR the
; ends we read; or, when the session asked for a terminal, on a new
; pseudo-terminal, its master both IN and OUT and ERR (), the shell
; interactive since its input is a terminal, TERM, the window and the
; modes set as the client gave them.  () when no terminal or no child
; can be had.
(def %spawn
  (fn (_ command sock env pty term home)
    (def pipes (if (null? pty) (list (Sys pipe) (Sys pipe) (Sys pipe)) ()))
    (def kid (if (null? pty) (Sys fork) (Pty fork (List ref 1 term) (List ref 2 term) (list sock))))
    (def pid (if (null? pty) kid (if (null? kid) -1 (first kid))))
    (when (= pid 0)
      (if (null? pty)
        (do (def i (first pipes)) (def o (List ref 1 pipes)) (def e (List ref 2 pipes))
            (Sys dup2 (first i) 0) (Sys dup2 (rest o) 1) (Sys dup2 (rest e) 2)
            (List for-each (fn (_ fd) (Sys close fd))
              (list (first i) (rest i) (first o) (rest o) (first e) (rest e)))
            (Sys close sock))
        (do (Sys setenv "TERM" (first term))
            (Term modes! 0 (List ref 3 term))))
      (List for-each (fn (_ v) (Sys setenv (first v) (rest v))) env)
      ((fn (_ p) (unless (null? p) (Sys signal p (Sys sig-dfl)))) (%signal-number "PIPE"))
      (guard (e ()) (Sys chdir home))
      (def shell ((fn (_ s) (if (if (null? s) #t (= (Str8 length s) 0)) "/bin/sh" s)) (Sys getenv "SHELL")))
      (Sys exec shell (if (null? command) () (list "-c" command)))
      (Sys exit 127))
    (match
      ((null? pty)
        (do (def i (first pipes)) (def o (List ref 1 pipes)) (def e (List ref 2 pipes))
            (Sys close (first i)) (Sys close (rest o)) (Sys close (rest e))
            (list pid (rest i) (first o) (first e))))
      ((< pid 0) ())
      (#t (list pid (rest kid) (rest kid) ())))))

; internal-sftp: the SFTP server in a child of this one, on three pipes as
; a command's, with its options from the Subsystem line.  The child never
; returns to the server's loop.
(def %spawn-sftp
  (fn (_ args sock env home)
    (def o (ssh-sftp-options args))
    (def i (Sys pipe)) (def out (Sys pipe)) (def e (Sys pipe))
    (def pid (Sys fork))
    (when (= pid 0)
      (Sys dup2 (rest e) 2)
      (List for-each (fn (_ fd) (Sys close fd)) (list (rest i) (first out) (first e) (rest e) sock))
      (List for-each (fn (_ v) (Sys setenv (first v) (rest v))) env)
      (guard (x ()) (Sys chdir home))
      (Sys exit (guard (x 1) (ssh-sftp-main (first o) (List ref 1 o) (first i) (rest out)))))
    (Sys close (first i)) (Sys close (rest out)) (Sys close (rest e))
    (if (< pid 0) () (list pid (rest i) (first out) (first e)))))

; --- the channels (RFC 4254) ---------------------------------------------------
;
; A channel's state, in a vector: 1 the client's channel number, () until
; the client has confirmed one we opened, 2 ours, 3 its window, 4 its
; largest packet, 5 its kind, session or forward, 6 a session's command
; as (PID IN OUT ERR) or (), 7 whether OUT and 8 whether ERR are still
; open (a forward's OUT: whether its connection is still read), 9 a
; forward's connection, 10 whether the client has closed the
; channel, 11 whether we have, 12 whether the client has sent EOF, 13 a
; session's terminal as (MASTER . SLAVE-PATH) or (), 14 its TERM and window
; as (TERM COLUMNS ROWS), 15 the bytes taken from the client not yet given
; back, 16 the bytes from the client not yet written to a command on
; pipes, as ((BUF . LEN) ...), 17 that pipe: #t open, eof once those are
; written, #f closed.
(def %PEER 1) (def %OURS 2) (def %WINDOW 3) (def %MAX 4) (def %KIND 5) (def %CHILD 6)
(def %OUT 7) (def %ERR 8) (def %FD 9) (def %PEER-CLOSED 10) (def %CLOSED 11) (def %PEER-EOF 12)
(def %PTY 13) (def %TERM 14) (def %OWED 15) (def %IN-Q 16) (def %IN 17)
(def %ch (fn (_ ch i) (obj-ref ch i)))
(def %ch! (fn (_ ch i v) (obj-set! ch i v)))

; The connection's state: 1 the channels, 2 the next channel number, 3
; the bytes moved since the last collect, 4 whether a client's forwards
; are served, 5 the session channel or (), 6 whether a client's remote
; forwards are served, 7 GatewayPorts, as the settings spell it, 8 the
; listeners as (FD ADDRESS PORT), ADDRESS as the client asked, 9
; AcceptEnv's patterns, 10 the variables the client sent that they
; accept, as (NAME . VALUE), 11 the Subsystem lines, 12 whether
; AllowAgentForwarding serves the client's agent, 13 the forwarded
; agent's socket as (FD PATH DIRECTORY), or (), 14 whether a terminal may
; be had, 15 the command forced in place of the one asked, as
; (WHERE . COMMAND), or ().
(def %CHANNELS 1) (def %NEXT 2) (def %MOVED 3) (def %FORWARDING 4) (def %SESSION 5)
(def %REMOTE 6) (def %GATEWAY 7) (def %LISTENERS 8) (def %ACCEPT 9) (def %ENV 10) (def %SUBSYSTEMS 11)
(def %AGENT-OK 12) (def %AGENT 13) (def %PTY-OK 14) (def %FORCE 15) (def %OPENS 16) (def %LISTENS 17) (def %FROM 18)
(def %rn (fn (_ run i) (obj-ref run i)))
(def %rn! (fn (_ run i v) (obj-set! run i v)))
(def %min (fn (_ a b) (if (< a b) a b)))

(def %moved! (fn (_ run n) (%rn! run %MOVED (+ (%rn run %MOVED) n))))

; A channel added to the table, numbered next.
(def %channel!
  (fn (_ run kind peer window max)
    (def ch (Vector make 17 ()))
    (%ch! ch %PEER peer) (%ch! ch %OURS (%rn run %NEXT))
    (%rn! run %NEXT (+ (%rn run %NEXT) 1))
    (%ch! ch %WINDOW window) (%ch! ch %MAX max) (%ch! ch %KIND kind) (%ch! ch %OWED 0)
    (%ch! ch %OUT (eq? kind (lit forward))) (%ch! ch %ERR #f) (%ch! ch %PEER-CLOSED #f) (%ch! ch %CLOSED #f)
    (%ch! ch %PEER-EOF #f)
    (%rn! run %CHANNELS (List append (%rn run %CHANNELS) (list ch)))
    ch))

(def %find
  (fn (_ run ours)
    (List find (fn (_ ch) (= (%ch ch %OURS) ours)) (%rn run %CHANNELS))))

(def %drop!
  (fn (_ run ch)
    (%rn! run %CHANNELS (List filter (fn (_ x) (not (= (%ch x %OURS) (%ch ch %OURS)))) (%rn run %CHANNELS)))))

(def %forwards
  (fn (_ run) (List filter (fn (_ ch) (eq? (%ch ch %KIND) (lit forward))) (%rn run %CHANNELS))))

(def %reply
  (fn (_ c ch want-reply ok)
    (when want-reply
      (do (def r (%packet-of (if ok %msg-channel-success %msg-channel-failure)))
          (ssh-put-uint32 r (%ch ch %PEER))
          (%send c r)))))

; An open answered: confirmation with our number, or a failure with
; RFC 4254's reason code and a text.
(def %confirm!
  (fn (_ c ch)
    (def ok (%packet-of %msg-channel-open-confirmation))
    (ssh-put-uint32 ok (%ch ch %PEER))
    (ssh-put-uint32 ok (%ch ch %OURS))
    (ssh-put-uint32 ok %window)
    (ssh-put-uint32 ok %max-packet)
    (%send c ok)))

(def %refuse!
  (fn (_ c sender code text)
    (def no (%packet-of %msg-channel-open-failure))
    (ssh-put-uint32 no sender)
    (ssh-put-uint32 no code)
    (ssh-put-text no text)
    (ssh-put-text no "")
    (%send c no)))


; Whether a key's permitopen or permitlisten pairs take host and port, ()
; taking every one: permitopen's host the one asked or "*", as OpenSSH's
; open_match has it; permitlisten's a pattern the host asked matches, in
; any case, as its remote_open_match has it.
(def %permitted?
  (fn (_ pairs host port listen?)
    (if (null? pairs) #t
      (List any? (fn (_ p) (if (if (str? (rest p)) #t (= (rest p) port))
                             (if listen? (ssh-wild? (first p) (Str8 downcase host))
                               (if (str=? (first p) "*") #t (str=? (first p) host)))
                             #f))
        pairs))))

; A forward refused, logged as OpenSSH's sshd logs it.
(def %denied
  (fn (_ run what)
    (def from (%rn run %FROM))
    (%log (Str8 append "Received request from " (first from) " port " (%num (rest from)) " to " what ", but the request was denied."))))

; A channel opened: one session a connection, its command to come by
; request; or, forwarding allowed, a direct-tcpip channel whose host and
; port are connected, the connection the channel's two ways.
(def %open!
  (fn (_ c run in)
    (def type (ssh-get-text in))
    (def sender (ssh-get-uint32 in))
    (def window (ssh-get-uint32 in))
    (def max (ssh-get-uint32 in))
    (match
      ((str=? type "session")
        (if (null? (%rn run %SESSION))
          (do (def ch (%channel! run (lit session) sender window max))
              (%rn! run %SESSION ch)
              (%confirm! c ch))
          (%refuse! c sender 1 "only one session channel is served")))
      ((str=? type "direct-tcpip")
        (do (def host (ssh-get-text in))
            (def port (ssh-get-uint32 in))
            (def allowed (if (%rn run %FORWARDING) (%permitted? (%rn run %OPENS) host port #f) #f))
            (def fd (if allowed (guard (e ()) (ssh-addr-connect host port)) ()))
            (match
              ((not (%rn run %FORWARDING)) (%refuse! c sender 1 "port forwarding is disabled"))
              ((not allowed)
                (do (%denied run (Str8 append "connect to host " host " port " (%num port)))
                    (%refuse! c sender 1 "")))
              ((null? fd) (%refuse! c sender 2 (Str8 append "connect to " host ":" (%num port) " failed")))
              (#t (do (def ch (%channel! run (lit forward) sender window max))
                      (%ch! ch %FD fd)
                      (%debug (Str8 append "forward to " host ":" (%num port)))
                      (%confirm! c ch))))))
      (#t (%refuse! c sender 3 (Str8 append "channel type not served: " type))))))

; A global request from the client answered: tcpip-forward listens for
; a remote forward where GatewayPorts says: the loopback under no, in
; both families unless the client asked for one's; every interface under
; yes; under clientspecified the address the client asked, "" or * every
; one; cancel-tcpip-forward closes its listeners; nothing
; else is served.
(def %global!
  (fn (_ c run in)
    (def name (ssh-get-text in))
    (def want-reply (ssh-get-bool in))
    (def ok
      (match
        ((str=? name "tcpip-forward")
          (do (def address (ssh-get-text in))
              (def port (ssh-get-uint32 in))
              (def gateway (%rn run %GATEWAY))
              (def bind (match ((str=? gateway "no") (if (if (str=? address "127.0.0.1") #t (str=? address "::1")) address "localhost"))
                               ((str=? gateway "yes") ())
                               ((if (str=? address "") #t (str=? address "*")) ())
                               (#t address)))
              (def allowed (if (%rn run %REMOTE) (%permitted? (%rn run %LISTENS) address port #t) #f))
              (when (if (%rn run %REMOTE) (not allowed) #f)
                (%denied run (Str8 append "remote forward to host " address " port " (%num port))))
              (def fds (if (if allowed (> port 0) #f)
                         (ssh-addr-listen bind port (fn (_ text error?) (%log-at (if error? "error" "verbose") text)))
                         ()))
              (unless (null? fds)
                (do (%debug (Str8 append "remote forward on " address ":" (%num port)))
                    (%rn! run %LISTENERS (List append (%rn run %LISTENERS) (List map (fn (_ fd) (list fd address port)) fds)))))
              (not (null? fds))))
        ((str=? name "cancel-tcpip-forward")
          (do (def address (ssh-get-text in))
              (def port (ssh-get-uint32 in))
              (def gone (List filter (fn (_ l) (= (List ref 2 l) port)) (%rn run %LISTENERS)))
              (List for-each (fn (_ l) (guard (e ()) (Socket close (first l)))) gone)
              (%rn! run %LISTENERS (List filter (fn (_ l) (not (= (List ref 2 l) port))) (%rn run %LISTENERS)))
              (not (null? gone))))
        (#t #f)))
    (when want-reply (%send c (%packet-of (if ok ssh-msg-request-success ssh-msg-request-failure))))))

; A connection accepted on a remote forward's listener opened to the
; client as a forwarded-tcpip channel, the connection its two ways; the
; client's confirmation sets its number and window.
(def %open-forwarded!
  (fn (_ c run fd address port)
    (def peer (Socket peer fd))
    (def ch (%channel! run (lit forward) () 0 32768))
    (%ch! ch %FD fd)
    (def open (%packet-of %msg-channel-open))
    (ssh-put-text open "forwarded-tcpip")
    (ssh-put-uint32 open (%ch ch %OURS))
    (ssh-put-uint32 open %window)
    (ssh-put-uint32 open %max-packet)
    (ssh-put-text open address)
    (ssh-put-uint32 open port)
    (ssh-put-text open (first peer))
    (ssh-put-uint32 open (rest peer))
    (%send c open)))

; The client's agent forwarded, as OpenSSH's sshd forwards it: a socket
; agent.PID in a private directory /tmp/ssh-XXXXXXXXXX, SSH_AUTH_SOCK to
; the session's command, each connection to it an auth-agent@openssh.com
; channel to the client.  Whether it listens.
(def %letters "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
(def %agent-listen!
  (fn (_ run)
    (def r (ssh-random 10))
    (def dir ((fn (self i acc) (if (= i 10) acc (self (+ i 1) (Str8 append acc (Str8 sub (% (%byte r i) 62) 1 %letters)))))
              0 "/tmp/ssh-"))
    (def path (Str8 append dir "/agent." (%num (Sys getpid))))
    (def fd (guard (e ()) (File mkdir dir 448) (Socket unix-listen path)))
    (unless (null? fd)
      (do (File chmod path 384)
          (%rn! run %AGENT (list fd path dir))
          (%rn! run %ENV (List append (%rn run %ENV) (list (pair "SSH_AUTH_SOCK" path))))
          (%debug (Str8 append "agent forwarding on " path))))
    (not (null? fd))))

; The forwarded agent's socket and directory removed.
(def %agent-gone!
  (fn (_ run)
    (def a (%rn run %AGENT))
    (unless (null? a)
      (do (guard (e ()) (Socket close (first a)))
          (File unlink (List ref 1 a))
          (File rmdir (List ref 2 a))
          (%rn! run %AGENT ())))))

; A connection to the forwarded agent's socket opened to the client as an
; auth-agent@openssh.com channel, the connection its two ways.
(def %open-agent!
  (fn (_ c run fd)
    (def ch (%channel! run (lit forward) () 0 32768))
    (%ch! ch %FD fd)
    (def open (%packet-of %msg-channel-open))
    (ssh-put-text open "auth-agent@openssh.com")
    (ssh-put-uint32 open (%ch ch %OURS))
    (ssh-put-uint32 open %window)
    (ssh-put-uint32 open %max-packet)
    (%send c open)))

; One read of a session's output or error, or of a forward's connection,
; sent as the channel's data; a read of nothing is its end: a session's
; pipe closes, a forward's far end has no more, so EOF goes, and CLOSE
; once the client's EOF has come too: a half-close is only EOF.
(def %pump!
  (fn (_ c run ch fd slot extended)
    (def n (%min %chunk (%min (%ch ch %WINDOW) (- (%ch ch %MAX) 64))))
    (def buf (str-make n))
    (def got (File read fd buf n))
    (if (< got 1)
      (if (eq? (%ch ch %KIND) (lit session))
        (do (Sys close fd) (%ch! ch slot #f))
        (do (def eof (%packet-of %msg-channel-eof))
            (ssh-put-uint32 eof (%ch ch %PEER))
            (%send c eof)
            (%ch! ch %OUT #f)
            (when (%ch ch %PEER-EOF) (%close! c ch))))
      (do (def d (%packet-of (if extended %msg-channel-extended-data %msg-channel-data)))
          (ssh-put-uint32 d (%ch ch %PEER))
          (when extended (ssh-put-uint32 d 1))
          (ssh-put-string d buf 0 got)
          (%send c d)
          (ssh-clock-mark! ssh-clock-data)
          (%ch! ch %WINDOW (- (%ch ch %WINDOW) got))
          (%moved! run got)))))

; n bytes of the client's taken off its window: the window given back
; once half of it is used, as OpenSSH gives it, so typed keys cost no
; adjust each.
(def %given!
  (fn (_ c ch n)
    (def owed (+ (%ch ch %OWED) n))
    (if (< owed (>> %window 1))
      (%ch! ch %OWED owed)
      (do (def adj (%packet-of %msg-channel-window-adjust))
          (ssh-put-uint32 adj (%ch ch %PEER))
          (ssh-put-uint32 adj owed)
          (%send c adj)
          (%ch! ch %OWED 0)))))

; A command's input written from the queue as far as its pipe takes it,
; each byte given back to the window once written, so a command that
; stops reading stops the client rather than the connection.  polled:
; whether poll said the pipe had room, when a failed write means the
; command's input is gone and what is queued for it is dropped.  The pipe
; closes once the client's EOF has come and the queue is empty.
(def %feed!
  (fn (_ c ch polled)
    (def fd (List ref 1 (%ch ch %CHILD)))
    ((fn (self first?)
       (def q (%ch ch %IN-Q))
       (unless (null? q)
         (do (def n (File write fd (first (first q)) (rest (first q))))
             (match
               ((> n 0)
                 (do (def left (- (rest (first q)) n))
                     (%ch! ch %IN-Q (if (= left 0) (rest q) (pair (pair (ssh-copy (first (first q)) n left) left) (rest q))))
                     (%given! c ch n)
                     (self #f)))
               ((if polled first? #f)
                 (do (%given! c ch (List fold (fn (_ acc b) (+ acc (rest b))) 0 q))
                     (%ch! ch %IN-Q ())
                     (%ch! ch %IN (lit eof))))
               (#t ())))))
     #t)
    (when (if (null? (%ch ch %IN-Q)) (eq? (%ch ch %IN) (lit eof)) #f)
      (do (Sys close fd) (%ch! ch %IN #f)))))

; Our CLOSE of a channel, once.
(def %close!
  (fn (_ c ch)
    (unless (%ch ch %CLOSED)
      (do (def cl (%packet-of %msg-channel-close))
          (ssh-put-uint32 cl (%ch ch %PEER))
          (%send c cl)
          (%ch! ch %CLOSED #t)))))

; The command finished: its status sent, then EOF and CLOSE.
(def %finish!
  (fn (_ c ch)
    (def status (Sys wait (first (%ch ch %CHILD))))
    (def r (%packet-of %msg-channel-request))
    (ssh-put-uint32 r (%ch ch %PEER))
    (ssh-put-text r "exit-status")
    (ssh-put-bool r #f)
    (ssh-put-uint32 r status)
    (%send c r)
    (def eof (%packet-of %msg-channel-eof))
    (ssh-put-uint32 eof (%ch ch %PEER))
    (%send c eof)
    (%close! c ch)
    status))

; One packet from the client handled: a channel message is for the
; channel it names, ours; one the transport keeps (IGNORE, as an OpenSSH
; client sends to hide its keystrokes' timing) is only a packet received.
(def %handle!
  (fn (_ c run sock)
    (def p (ssh-take-packet! c))
    (ssh-clock-mark! ssh-clock-recv)
    (unless (null? p) (%packet! c run sock p))))

(def %packet!
  (fn (_ c run sock p)
    (def t (%byte (first p) 0))
    (when (if (= t %msg-channel-data) #t (= t %msg-channel-extended-data)) (ssh-clock-mark! ssh-clock-data))
    (def in (ssh-in (first p) 1 (- (rest p) 1)))
    (def ch (if (if (>= t %msg-channel-open-confirmation) (<= t %msg-channel-failure) #f)
              (%find run (ssh-get-uint32 in))
              ()))
    (match
      ((= t ssh-msg-global-request) (%global! c run in))
      ((= t %msg-channel-open) (%open! c run in))
      ((null? ch) ())
      ((= t %msg-channel-open-confirmation)
        (do (%ch! ch %PEER (ssh-get-uint32 in))
            (%ch! ch %WINDOW (ssh-get-uint32 in))
            (%ch! ch %MAX (ssh-get-uint32 in))))
      ((= t %msg-channel-open-failure)
        (do (ssh-get-uint32 in)
            (%debug (Str8 append "the client refused a forwarded connection: " (ssh-get-text in)))
            (guard (e ()) (Socket close (%ch ch %FD)))
            (%drop! run ch)))
      ((= t %msg-channel-request)
        (do (def name (ssh-get-text in))
            (def want-reply (ssh-get-bool in))
            (def fresh (if (eq? (%ch ch %KIND) (lit session)) (null? (%ch ch %CHILD)) #f))
            (def started!
              (fn (_ kid pty)
                (%ch! ch %CHILD kid)
                (if (null? kid)
                  (%debug "refused: no pseudo-terminal")
                  (do (%ch! ch %OUT #t) (%ch! ch %ERR (null? pty))
                      ; a command on pipes is written as its input pipe
                      ; has room, never waited on
                      (when (null? (%ch ch %PTY))
                        (do (Sys nonblock! (List ref 1 kid)) (%ch! ch %IN #t)))))
                (%reply c ch want-reply (not (null? kid)))))
            ; the command started: ForceCommand, or a key's forced
            ; command, in place of the one asked, which is kept as
            ; SSH_ORIGINAL_COMMAND -- forced internal-sftp served for a
            ; subsystem and refused otherwise, as OpenSSH's sshd has it
            (def start!
              (fn (_ command original subsystem)
                (def pty (%ch ch %PTY))
                (def home (%home (ssh-sys-me)))
                (def forced (%rn run %FORCE))
                (def force (if (null? forced) () (rest forced)))
                (def env (if (if (null? force) #t (null? original)) (%rn run %ENV)
                           (List append (%rn run %ENV) (list (pair "SSH_ORIGINAL_COMMAND" original)))))
                (def words (if (null? force) () (%words force)))
                (unless (null? force) (%debug (Str8 append "Forced command " (first forced) " '" force "'")))
                (match
                  ((null? force) (started! (%spawn command sock env pty (%ch ch %TERM) home) pty))
                  ((if (null? words) #f (str=? (first words) "internal-sftp"))
                    (if subsystem
                      (started! (%spawn-sftp (rest words) sock env home) ())
                      (started! (%spawn "echo 'This service allows sftp connections only.' >&2; exit 1" sock env pty (%ch ch %TERM) home) pty)))
                  (#t (started! (%spawn force sock env pty (%ch ch %TERM) home) pty)))))
            (match
              ; a subsystem (RFC 4254 6.5) by its Subsystem line: internal-sftp
              ; in a child of this server, any other command under the shell
              ((if fresh (str=? name "subsystem") #f)
                (do (def sub (ssh-get-text in))
                    (def row (List find (fn (_ p) (str=? (first p) sub)) (%rn run %SUBSYSTEMS)))
                    (match
                      ((null? row)
                        (do (%log (Str8 append "subsystem request for " sub " failed, subsystem not found"))
                            (%reply c ch want-reply #f)))
                      ((if (str=? (List ref 1 row) "internal-sftp") (null? (%rn run %FORCE)) #f)
                        (do (%debug (Str8 append "subsystem request for " sub " by internal-sftp"))
                            (started! (%spawn-sftp (rest (rest row)) sock (%rn run %ENV) (%home (ssh-sys-me))) ())))
                      (#t
                        (do (%debug (Str8 append "subsystem request for " sub " by " (List ref 1 row)))
                            (start! (Str8 join " " (rest row)) (Str8 join " " (rest row)) #t))))))
              ((if fresh (str=? name "exec") #f)
                (do (def command (ssh-get-text in))
                    (%debug (Str8 append "exec: " command))
                    (start! command command #f)))
              ((if fresh (str=? name "shell") #f)
                (do (%debug (if (null? (%ch ch %PTY)) "shell" (Str8 append "shell on a terminal, " (first (%ch ch %TERM)))))
                    (start! () () #f)))
              ; a terminal for the session (RFC 4254 6.2): TERM, the window
              ; in characters, then in pixels, and the client's modes; the
              ; pseudo-terminal is opened, and the modes set on it, as the
              ; shell or command starts on it -- unless the user's key
              ; grants none
              ((if fresh (if (str=? name "pty-req") (if (null? (%ch ch %PTY)) (not (%rn run %PTY-OK)) #f) #f) #f)
                (do (%debug "Allocating a pty not permitted for this authentication.")
                    (%reply c ch want-reply #f)))
              ((if fresh (if (str=? name "pty-req") (null? (%ch ch %PTY)) #f) #f)
                (do (def term (ssh-get-text in))
                    (def cols (ssh-get-uint32 in))
                    (def rows (ssh-get-uint32 in))
                    (def modes (guard (e ()) (do
                                 (ssh-get-uint32 in) (ssh-get-uint32 in)
                                 (def m (ssh-get-string in))
                                 (ssh-tty-modes-decode (ssh-in-buf in) (first m) (rest m)))))
                    (%ch! ch %PTY #t)
                    (%ch! ch %TERM (list term cols rows modes))
                    (%debug (Str8 append "pty-req " term))
                    (%reply c ch want-reply #t)))
              ; a terminal's new window: the started command's, or the
              ; one it will start with
              ((str=? name "window-change")
                (do (def cols (ssh-get-uint32 in))
                    (def rows (ssh-get-uint32 in))
                    (unless (null? (%ch ch %PTY))
                      (if (null? (%ch ch %CHILD))
                        (%ch! ch %TERM (list (first (%ch ch %TERM)) cols rows (List ref 3 (%ch ch %TERM))))
                        (Pty window! (List ref 1 (%ch ch %CHILD)) cols rows)))
                    (%reply c ch want-reply (not (null? (%ch ch %PTY))))))
              ; a variable kept for the command when AcceptEnv's
              ; patterns take its name
              ((if fresh (str=? name "env") #f)
                (do (def var (ssh-get-text in))
                    (def value (ssh-get-text in))
                    (def ok (ssh-config-patterns? (%rn run %ACCEPT) var))
                    (when ok (%rn! run %ENV (List append (%rn run %ENV) (list (pair var value)))))
                    (%reply c ch want-reply ok)))
              ; the client's agent, once, when AllowAgentForwarding serves it
              ((if fresh (str=? name "auth-agent-req@openssh.com") #f)
                (%reply c ch want-reply (if (if (%rn run %AGENT-OK) (null? (%rn run %AGENT)) #f) (%agent-listen! run) #f)))
              (#t (%reply c ch want-reply #f)))))
      ((= t %msg-channel-window-adjust)
        (%ch! ch %WINDOW (+ (%ch ch %WINDOW) (ssh-get-uint32 in))))
      ((= t %msg-channel-data)
        (do (def r (ssh-get-string in))
            (def bytes (ssh-copy (ssh-in-buf in) (first r) (rest r)))
            (match
              ((not (eq? (%ch ch %KIND) (lit session)))
                (do (guard (e ()) (Socket send-run (%ch ch %FD) bytes (rest r)))
                    (%given! c ch (rest r))))
              ((null? (%ch ch %CHILD)) (%given! c ch (rest r)))
              ((null? (%ch ch %PTY))
                (if (eq? (%ch ch %IN) #t)
                  (do (%ch! ch %IN-Q (List append (%ch ch %IN-Q) (list (pair bytes (rest r)))))
                      (%feed! c ch #f))
                  (%given! c ch (rest r))))
              (#t (do (File write (List ref 1 (%ch ch %CHILD)) bytes (rest r))
                      (%given! c ch (rest r)))))
            (%moved! run (rest r))))
      ((= t %msg-channel-eof)
        ; a session's input ends with its pipe closed; a terminal's is
        ; left open, as OpenSSH leaves it: closing the master would end the
        ; session under the shell
        (if (eq? (%ch ch %KIND) (lit session))
          (when (eq? (%ch ch %IN) #t)
            (do (%ch! ch %IN (lit eof)) (%feed! c ch #f)))
          (do (guard (e ()) (Socket shutdown (%ch ch %FD) (lit write)))
              (%ch! ch %PEER-EOF #t)
              (unless (%ch ch %OUT) (%close! c ch)))))
      ((= t %msg-channel-close)
        (do (%ch! ch %PEER-CLOSED #t)
            (when (eq? (%ch ch %KIND) (lit forward))
              (do (%close! c ch)
                  (guard (e ()) (Socket close (%ch ch %FD)))
                  (%drop! run ch)))))
      (#t ()))))

(def %ready?
  (fn (_ ready fd)
    (List any? (fn (_ r) (if (= (first r) fd) (not (null? (rest r))) #f)) ready)))

; The connection's channels served: until the session channel has
; closed both ways and no forward remains, or, with no session opened,
; until the connection ends, under the settings s: AllowTcpForwarding,
; GatewayPorts, AcceptEnv and the clocks, and the grant the user's key gave.
(def %serve-session
  (fn (_ c sock s grant)
    (def run (Vector make 18 ()))
    (def tcp (%get s (lit tcp)))
    (def limits (%get s (lit limits)))
    ; a write to a command gone fails rather than ending the connection
    ((fn (_ p) (unless (null? p) (Sys signal p (Sys sig-ign)))) (%signal-number "PIPE"))
    (ssh-clocks-start!)
    ; another key exchange may be started from here on (RekeyLimit)
    (ssh-rekey-limits! c (first (%get s (lit rekey))) (List ref 1 (%get s (lit rekey))))
    (%rn! run %CHANNELS ()) (%rn! run %NEXT 0) (%rn! run %MOVED 0)
    ; what the key's grant allows, within what the settings do
    (def port-ok (List ref 2 grant))
    (%rn! run %FORWARDING (if port-ok (if (str=? tcp "all") #t (str=? tcp "local")) #f)) (%rn! run %SESSION ())
    (%rn! run %REMOTE (if port-ok (if (str=? tcp "all") #t (str=? tcp "remote")) #f)) (%rn! run %GATEWAY (%get s (lit gateway)))
    (%rn! run %LISTENERS ()) (%rn! run %ACCEPT (%get s (lit accept))) (%rn! run %ENV ())
    (%rn! run %SUBSYSTEMS (%get s (lit subsystems)))
    (%rn! run %AGENT-OK (if (List ref 3 grant) (%get s (lit agent)) #f)) (%rn! run %AGENT ())
    (%rn! run %PTY-OK (List ref 1 grant))
    ; ForceCommand before a key's own, as (WHERE . COMMAND), WHERE as
    ; OpenSSH's sshd logs it
    (%rn! run %FORCE (match ((not (null? (%get s (lit force-command)))) (pair "(config)" (%get s (lit force-command))))
                            ((not (null? (first grant))) (pair "(key-option)" (first grant)))
                            (#t ())))
    (%rn! run %OPENS (List ref 4 grant)) (%rn! run %LISTENS (List ref 5 grant))
    (%rn! run %FROM (guard (e (pair "" 0)) (Socket peer sock)))
    ; the forwarded agent's socket goes however the connection ends
    (guard (e (do (%agent-gone! run) (error e)))
      ((fn (self)
         (def session (%rn run %SESSION))
         (unless (if (null? session) #f
                   (if (%ch session %PEER-CLOSED) (if (%ch session %CLOSED) (null? (%forwards run)) #f) #f))
           (do (def child (if (null? session) () (%ch session %CHILD)))
               (def room (if (null? session) #f (> (%ch session %WINDOW) 0)))
               (def out (if (if room (%ch session %OUT) #f) (List ref 2 child) ()))
               (def err (if (if room (%ch session %ERR) #f) (List ref 3 child) ()))
               (def input (if (null? session) () (if (null? (%ch session %IN-Q)) () (List ref 1 child))))
               (def open-forwards
                 (List filter (fn (_ ch) (if (null? (%ch ch %PEER)) #f (if (%ch ch %CLOSED) #f (if (%ch ch %OUT) (> (%ch ch %WINDOW) 0) #f))))
                   (%forwards run)))
               (if (ssh-pending? c)
                 (%handle! c run sock)
                 (do (def ready
                       (Sys poll (List append (list (pair sock (list (lit in))))
                                              (if (null? out) () (list (pair out (list (lit in)))))
                                              (if (null? err) () (list (pair err (list (lit in)))))
                                              (if (null? input) () (list (pair input (list (lit out)))))
                                              (List map (fn (_ l) (pair (first l) (list (lit in)))) (%rn run %LISTENERS))
                                              (if (null? (%rn run %AGENT)) () (list (pair (first (%rn run %AGENT)) (list (lit in)))))
                                              (List map (fn (_ ch) (pair (%ch ch %FD) (list (lit in)))) open-forwards))
                                 (ssh-wait-ms limits)))
                     (when (if (null? out) #f (%ready? ready out)) (%pump! c run session out %OUT #f))
                     (when (if (null? err) #f (%ready? ready err)) (%pump! c run session err %ERR #t))
                     (when (if (null? input) #f (%ready? ready input)) (%feed! c session #t))
                     (List for-each
                       (fn (_ l) (when (%ready? ready (first l))
                                   (%open-forwarded! c run (Socket accept (first l)) (List ref 1 l) (List ref 2 l))))
                       (%rn run %LISTENERS))
                     (List for-each
                       (fn (_ ch) (when (%ready? ready (%ch ch %FD)) (%pump! c run ch (%ch ch %FD) %FD #f)))
                       open-forwards)
                     (when (if (null? (%rn run %AGENT)) #f (%ready? ready (first (%rn run %AGENT))))
                       ((fn (_ fd) (unless (null? fd) (%open-agent! c run fd))) (guard (e ()) (Socket accept (first (%rn run %AGENT))))))
                     (when (%ready? ready sock) (%handle! c run sock))
                     (ssh-clocks! c limits)))
               (when (if (null? child) #f
                       (if (%ch session %CLOSED) #f (if (%ch session %OUT) #f (not (%ch session %ERR)))))
                 (%debug (Str8 append "exit status " (%num (%finish! c session)))))
               (when (> (%rn run %MOVED) %chunk) (do (Heap collect) (%rn! run %MOVED 0)))
               (self))))))
    (%agent-gone! run)))

; --- the listener ----------------------------------------------------------

; The host keys: every HostKey file that reads as a key of a type served,
; as ssh/pubkey's identities, one a type, the first of each kept.  A
; named file that does not read is logged; the default names are passed
; over when absent.  A key sealed under a passphrase is opened with none,
; as OpenSSH's sshd opens it, and so refused, in its words.
(def %host-keys
  (fn (_ s)
    (List fold
      (fn (_ acc path)
        (def id (guard (e (do (when (str=? (guard (e2 "") (e msg)) ssh-key-wrong-passphrase)
                                (%log-at "error" (Str8 append "Unable to load host key \"" path "\": " ssh-key-wrong-passphrase)))
                              ()))
                  (ssh-identity-read-file path "")))
        (when (if (null? id) (if (%get s (lit hostkeys-given)) #t (File exists? path)) #f)
          (%log-at "error" (Str8 append "Unable to load host key: " path)))
        (if (if (null? id) #t (List any? (fn (_ k) (str=? (ssh-pubkey-type (ssh-identity-pubkey k)) (ssh-pubkey-type (ssh-identity-pubkey id)))) acc))
          acc
          (List append acc (list id))))
      () (%get s (lit hostkeys)))))

; The HostCertificate files read, each beside the host key it certifies,
; as identities with the certificate in place of the key; one that does
; not read, is not a certificate or certifies no host key is logged and
; passed over, as OpenSSH's sshd passes it.
(def %host-certs
  (fn (_ s ids)
    (List flat-map
      (fn (_ path)
        (def text (guard (e ()) (File read-all path)))
        (def ws (if (null? text) () (%words (first (Str8 split "\n" text)))))
        (def key (if (< (List length ws) 2) () (ssh-pubkey-of-line (first ws) (List ref 1 ws))))
        (def plain (if (null? key) () (ssh-pubkey-base64 (ssh-pubkey-plain key))))
        (def id (if (null? key) () (List find (fn (_ i) (str=? (ssh-pubkey-base64 (ssh-identity-pubkey i)) plain)) ids)))
        (def refused (fn (_ m) (%log-at "error" m) ()))
        (match
          ((null? text) (refused (Str8 append "Could not load host certificate \"" path "\": No such file or directory")))
          ((null? key) (refused (Str8 append "Could not load host certificate \"" path "\": invalid format")))
          ((not (ssh-pubkey-cert? key)) (refused (Str8 append "Certificate file is not a certificate: " path)))
          ((null? id) (refused (Str8 append "No matching private key for certificate: " path)))
          (#t (list (pair key (rest id))))))
      (%get s (lit hostcerts)))))


; The connection's process made the user's once a root server has let
; them in, as sshd's session is: the groups initgroups(3) gives, the
; group, then the user, through libc, and USER, LOGNAME, HOME and SHELL
; the passwd entry's.  A server not run as root is the user already.
(def %become!
  (fn (_ user)
    (when (= (Sys getuid) 0)
      (def pw (%entry "/etc/passwd" user))
      (def uid (%cvt (List ref 2 pw) (Type named INTEGER) 10))
      (def gid (%cvt (List ref 3 pw) (Type named INTEGER) 10))
      (def libc (ffi-dlopen () 1))
      (def check! (fn (_ r what) (when (< (Sys %sign-fold r) 0) (Err raise 'io (Str8 append what " failed for " user) ()))))
      (check! (ptr-call (ffi-dlsym libc "initgroups") user gid) "initgroups")
      (check! (ptr-call (ffi-dlsym libc "setgid") gid) "setgid")
      (check! (ptr-call (ffi-dlsym libc "setuid") uid) "setuid")
      (Sys setenv "USER" user)
      (Sys setenv "LOGNAME" user)
      (Sys setenv "HOME" (List ref 5 pw))
      (Sys setenv "SHELL" (if (> (List length pw) 6) (List ref 6 pw) "")))))

; Into the background as daemon(3) has it: the parent exits 0, the child
; leads a session of its own and works in /.
(def %background!
  (fn (_)
    (unless (= (Sys fork) 0) (Sys exit 0))
    (Sys setsid)
    (Sys chdir "/")))

; The pid written to the PidFile; a path that cannot be written is
; logged and let be.
(def %pidfile!
  (fn (_ path)
    (def fd (File open path (list (lit wronly) (lit creat) (lit trunc)) 420))
    (if (< fd 0)
      (%log-at "error" (Str8 append "Couldn't create pid file \"" path "\""))
      (do (def line (Str8 append (%num (Sys getpid)) "\n"))
          (File write fd line (str-byte-len line))
          (File close fd)))))

(def %signal-number
  (fn (_ name)
    (def e (List find (fn (_ p) (str=? (first p) name)) (Sys signals)))
    (if (null? e) () (rest e))))

; The connection as %C names it to AuthorizedPrincipalsCommand, OpenSSH's
; "LOCAL PORT REMOTE PORT".
(def %conn-id
  (fn (_ fd peer)
    (def here (ssh-sys-local fd))
    (Str8 append (if (null? here) "UNKNOWN" (first here)) " " (if (null? here) "65535" (%num (rest here)))
                 " " (first peer) " " (%num (rest peer)))))

; One connection served.
(def %serve-connection
  (fn (_ fd keys s)
    (def peer (Socket peer fd))
    (def from (Str8 append (first peer) " port " (%num (rest peer))))
    (%log-at "verbose" (Str8 append "Connection from " from))
    (def c (ssh-open fd ()))
    ; why it ended before a user was in, when the transport gave it up
    ; in OpenSSH's words: "Disconnecting ..."
    (def why (Vector make 1 ()))
    (def got
      (guard (e (do (%rn! why 1 (Err text e)) ()))
        (ssh-exchange-versions! c)
        (ssh-algorithms! c (%get s (lit ciphers)) (%get s (lit macs)))
        (ssh-compression! c (if (%get s (lit compression)) (list "none" ssh-zlib) (list "none")))
        (ssh-kex-server! c keys (%get s (lit hostkey-algs)))
        (%authenticate c s from (%conn-id fd peer))))
    (def user (if (null? got) () (first got)))
    (def said (%rn why 1))
    (if (null? user)
      (%log (Str8 append (if (if (null? said) #f (%prefix? "Disconnecting " said)) said (Str8 append "Connection closed by " from))
                         " [preauth]"))
      (do (def done (Str8 append "Disconnected from user " user " " from))
          (%log (guard (e (match ((str=? (Err text e) "keepalive") (Str8 append "Timeout, client not responding from user " user " " from))
                                 ((str=? (Err text e) "idle") (Str8 append done ": the channels were idle past ChannelTimeout"))
                                 (#t (Str8 append done ": " (Err text e)))))
                  (%become! user)
                  (%serve-session c fd s (rest got))
                  done))))
    (Socket close fd)))

; The listening sockets, one an address and port, each logged, the last
; first as OpenSSH opens them; an address that cannot be bound is logged
; and passed over, and a family the system has not got, under verbose.
(def %listeners
  (fn (_ s)
    (List flat-map
      (fn (_ a)
        (def fd (guard (e (do (if (eq? (Assoc get 'op (e data)) 'socket) (%log-at "verbose" (Err text e))
                                (%log-at "error" (Str8 append "Bind to port " (%num (rest a)) " on " (first a) " failed: " (ssh-sys-after-op (Err text e)) ".")))
                              ()))
                  (Socket tcp-listen-on (first a) (rest a))))
        (if (null? fd) ()
          (do (%log (Str8 append "Server listening on " (first a) " port " (%num (rest a)) ".")) (list fd))))
      (List reverse (%get s (lit listen))))))

; The server's plan done: (CONFIG OPTIONS MODE), MODE (FOREGROUND DEBUG
; STDERR LOGFILE TEST PRINT).  The configuration settled -- the options,
; then the file -- and checked; under -t the host key read and nothing
; more, under -T the settings printed; otherwise the listeners opened and
; connections taken until the process is stopped, each served in a
; process of its own, or the one connection served here under -d.  The
; exit status, when it ends.
(def ssh-server-main
  (fn (_ plan)
    (def mode (List ref 2 plan))
    (def foreground (first mode)) (def debug (List ref 1 mode)) (def stderr (List ref 2 mode))
    (def logfile (List ref 3 mode))
    (def say (fn (_ t) (File write 2 (Str8 append t "\n") (+ (str-byte-len t) 1))))
    (def path (first plan))
    (def text (guard (e ()) (File read-all path)))
    (def lines
      (guard (e (do (say (Err text e)) ()))
        (List append (ssh-config-options (List ref 1 plan))
                     (if (null? text) () (ssh-config-read text path () () () "/etc/ssh")))))
    (def faults (ssh-config-faults lines ssh-config-sshd-keywords %refused ()))
    (def s (if (null? faults) (guard (e (do (say (Err text e)) ())) (ssh-server-settings lines)) ()))
    (match
      ((null? text) (do (say (Str8 append path ": No such file or directory")) 255))
      ((not (null? faults))
        (do (List for-each say faults)
            (say (Str8 append path ": terminating, " (%num (List length faults)) " bad configuration options"))
            255))
      ((null? s) 255)
      (#t
        (do (obj-set! %log-to 3 (Str8 ->sym (%get s (lit facility))))
            (obj-set! %log-to 4 (%rank (%get s (lit level))))
            (unless (null? logfile)
              ((fn (_ fd) (if (< fd 0) (say (Str8 append "Couldn't open logfile " logfile)) (obj-set! %log-to 2 fd)))
               (File open logfile (list (lit wronly) (lit creat) (lit append)) 420)))
            ; the host keys are loaded before the log moves to syslog, as
            ; OpenSSH's sshd loads them: what does not load is said on
            ; standard error, or -E's file
            (obj-set! %log-to 1 #f)
            (def key ((fn (_ ks) (if (null? ks) () (List append ks (%host-certs s ks)))) (%host-keys s)))
            (obj-set! %log-to 1 (not (if stderr #t (not (null? logfile)))))
            (match
              ((List ref 5 mode) (do (File write 1 (%print s) (str-byte-len (%print s))) 0))
              ((null? key) (do (say "sshd: no hostkeys available -- exiting.") 1))
              ((List ref 4 mode) 0)
              (#t (%listen-and-serve s key foreground debug))))))))

(def %listen-and-serve
  (fn (_ s keys foreground debug)
    (def lfds (%listeners s))
    (when (null? lfds) (do (%log-at "fatal" "Cannot bind any address.") (Sys exit 255)))
    (unless foreground (%background!))
    (unless debug (unless (null? (%get s (lit pidfile))) (%pidfile! (%get s (lit pidfile)))))
    (unless foreground (Proc quiet!))
    ; the engines, built once: each connection's process inherits them
    (ssh-engines! ())
    ; and the heap collected before the first fork: x collects only when
    ; asked, so the boot's and the engines' garbage -- some 43 million
    ; objects from source -- would go to every connection's process,
    ; whose first collect marks and sweeps all of it, writing to every
    ; page it shares with this one: a copy of the whole heap a connection
    (Heap collect)
    (def chld (%signal-number "CHLD"))
    (unless (if debug #t (null? chld)) (Sys signal chld (Sys sig-ign)))
    ((fn (self)
       (def ready (Sys poll (List map (fn (_ l) (pair l (list (lit in)))) lfds) -1))
       (def lfd (first (List find (fn (_ r) (not (null? (rest r)))) ready)))
       (def fd (Socket accept lfd))
       (if debug
         (do (List for-each (fn (_ l) (Socket close l)) lfds)
             (%serve-connection fd keys s)
             0)
         (do (def pid (Sys fork))
             (if (= pid 0)
               (do (List for-each (fn (_ l) (Socket close l)) lfds)
                   (unless (null? chld) (Sys signal chld (Sys sig-dfl)))
                   (%serve-connection fd keys s)
                   (Sys exit 0))
               (do (Socket close fd)
                   (self)))))))))

(provide ssh/server ssh-server-main ssh-server-settings)
