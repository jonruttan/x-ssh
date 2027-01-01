; # x-ssh -- SSH on x-lang
;
; ## lib/ssh/client.x -- the client: one command on a host
;
; @author [Jon Ruttan](jonruttan@gmail.com)
; @copyright 2026 Jon Ruttan
; @license MIT No Attribution (MIT-0)
;
; What OpenSSH's ssh does for `ssh user@host command`: settle the
; configuration -- the command line's options, then ~/.ssh/config, then
; /etc/ssh/ssh_config, the first value holding -- connect, exchange
; versions and keys, check the server's key against known_hosts under
; StrictHostKeyChecking, authenticate with each identity file in turn and
; then a password, run the command with this process's standard input as
; its own, pass its output through, and leave with its status; 255 when
; the connection or the client failed.

(module ssh/client)

(import x/sys/socket)
(import x/sys/file)
(import x/sys/posix)
(import x/repl/term)
(import x/sys/syslog)
(import ssh/ask ssh-ask-tty ssh-ask-secret ssh-ask)
(import ssh/bytes ssh-copy)
(import ssh/transport ssh-open ssh-open-mux ssh-host-key ssh-engines! ssh-exchange-versions! ssh-kex!
  ssh-auth-service! ssh-auth-publickey-query! ssh-auth-publickey! ssh-auth-password! ssh-auth-kbdint! ssh-hostkey-names ssh-server-sig-algs
  ssh-kex-names ssh-cipher-names ssh-mac-names ssh-algorithms! ssh-zlib ssh-compression! ssh-compression ssh-rekey-limits!)
(import ssh/session ssh-session-run! ssh-session-control-listen ssh-disconnect!)
(import ssh/keys ssh-key-file-sealed? ssh-key-wrong-passphrase ssh-identity-read-file ssh-pubkey-of-key-file)
(import ssh/known ssh-known-name ssh-known-check ssh-known-types ssh-known-add! ssh-known-cas ssh-known-ca ssh-known-revoked ssh-revoked-by ssh-revoked-why)
(import ssh/keygen ssh-blob-fingerprint)
(import ssh/pubkey ssh-pubkey-blob ssh-pubkey-label ssh-pubkey-algorithms ssh-pubkey-base64 ssh-pubkey-type
  ssh-pubkey-cert? ssh-pubkey-cert ssh-pubkey-plain ssh-cert-check ssh-pubkey-of-line)
(import ssh/agent ssh-agent-connect ssh-agent-identities ssh-agent-identity)
(import ssh/config ssh-config-read ssh-config-options ssh-config-first ssh-config-all ssh-config-faults
  ssh-config-tilde ssh-config-time ssh-config-patterns? ssh-config-ssh-keywords
  ssh-config-line ssh-config-bad ssh-config-arg ssh-config-one ssh-config-choice ssh-config-yes? ssh-config-int-or-nil
  ssh-config-count ssh-config-seconds ssh-config-channel-timeout ssh-config-rekey-limit ssh-config-algorithms)
(import ssh/sys ssh-sys-me ssh-sys-proxy ssh-sys-output ssh-sys-after-op ssh-sys-hostname)
(import ssh/addr ssh-addr-family! ssh-addr-destination ssh-addr-like)
(import ssh/mux ssh-mux-connect ssh-mux-greet! ssh-mux-info ssh-mux-alive? ssh-mux-command ssh-mux-terminate ssh-mux-stop-listening
  ssh-mux-open-session ssh-mux-open-stdio ssh-mux-wait ssh-mux-forward! ssh-mux-forward-key
  ssh-mux-fwd-local ssh-mux-fwd-remote ssh-mux-fwd-dynamic ssh-mux-proxy!)
(import x/codec/sha1)

(import x/core/doors str-byte-len str-byte-ref str-make str->ptr ptr-set! char->int)
(def %cvt (prim-ref (lit convert) (lit to)))
(def %num (fn (_ n) (%cvt n (Type named STRING) 10)))

(def %say (fn (_ fd text) (File write fd text (str-byte-len text))))

; --- the log ---------------------------------------------------------------

; Where the log goes, set once from -E and -y and SyslogFacility: 1 the
; descriptor -E's file is open on, or (); 2 #t for the system log; 3
; its facility.
(def %log-to (Vector make 3 ()))
(obj-set! %log-to 2 #f) (obj-set! %log-to 3 (lit user))

; A line of the log, given without its newline: to the system log under
; the ident ssh, to -E's file ending in \r\n as OpenSSH's log writes
; there, or to standard error.  A trailing \r is the terminal's, kept on
; standard error alone.
(def %log-at
  (fn (_ severity text)
    (def n (Str8 length text))
    (def bare (if (if (> n 0) (= (char->int (str-byte-ref text (- n 1))) 13) #f) (Str8 sub 0 (- n 1) text) text))
    (unless (if (obj-ref %log-to 2) (Syslog send "ssh" (obj-ref %log-to 3) severity bare) #f)
      (if (null? (obj-ref %log-to 1)) (%say 2 (Str8 append text "\n"))
        (%say (obj-ref %log-to 1) (Str8 append bare "\r\n"))))))

(def %log (fn (_ text) (%log-at (lit info) text)))

; The caller's standard input.  The platform keeps it on fd 3, fd 0
; carrying x's own program text; with none, fd 3 is not open, a read of
; it fails, and the command's input ends at once.
(def %stdin 3)

; The process's CPU time in milliseconds, as text: what -v stamps each
; trace line with.
(def %ms (fn (_) (%num (/ (Sys clock) 1000))))

(def %get (fn (_ s k) (rest (List find (fn (_ p) (eq? (first p) k)) s))))

; --- the settings ----------------------------------------------------------

; What ssh_config may say that this client does not do: refused unless
; given the value that leaves it off.
(def %refused
  (list (pair "tunnel" "no")))

; An escape character, -e's or EscapeChar's: a character, ^X for its
; control character, or none -- as the character's number, none, or ()
; when it does not read so.
(def ssh-client-escape
  (fn (_ e)
    (match ((str=? e "none") (lit none))
           ((= (Str8 length e) 1) (char->int (str-byte-ref e 0)))
           ((if (= (Str8 length e) 2) (= (str-byte-ref e 0) #\^) #f) (% (char->int (str-byte-ref e 1)) 32))
           (#t ()))))

(def %char-text (fn (_ c) (def s (str-make 1)) (ptr-set! (str->ptr s) 0 c 1) s))

; An escape character as -G prints it: none, a control character as \^X.
(def %escape-text
  (fn (_ c)
    (match ((null? c) "none")
           ((< c 32) (Str8 append "\\^" (%char-text (+ c 64))))
           ((= c 127) "\\^?")
           (#t (%char-text c)))))

; What -Q answers for a query: the names served of its kind, a line
; each, as OpenSSH's -Q names them, a keyword's name too; unsupported
; when it is no query.
(def ssh-client-query
  (fn (_ q)
    (def k (Str8 downcase q))
    (def keys (list "ssh-ed25519" "ecdsa-sha2-nistp256" "ecdsa-sha2-nistp384" "ecdsa-sha2-nistp521" "ssh-rsa"))
    (def sigs (list "ssh-ed25519" "ecdsa-sha2-nistp256" "ecdsa-sha2-nistp384" "ecdsa-sha2-nistp521" "rsa-sha2-256" "rsa-sha2-512"))
    (match
      ((if (str=? q "cipher") #t (str=? k "ciphers")) ssh-cipher-names)
      ((str=? q "cipher-auth")
        (List filter (fn (_ c) (if (str=? c "chacha20-poly1305@openssh.com") #t (not (null? (Str8 index-of "-gcm@" c))))) ssh-cipher-names))
      ((if (str=? q "mac") #t (str=? k "macs")) ssh-mac-names)
      ((if (str=? q "kex") #t (str=? k "kexalgorithms")) ssh-kex-names)
      ((str=? q "key") (List flat-map (fn (_ t) (list t (Str8 append t "-cert-v01@openssh.com"))) keys))
      ((str=? q "key-plain") keys)
      ((str=? q "key-cert") (List map (fn (_ t) (Str8 append t "-cert-v01@openssh.com")) keys))
      ((if (str=? q "key-sig") #t
         (List any? (fn (_ w) (str=? w k))
           (list "casignaturealgorithms" "pubkeyacceptedkeytypes" "pubkeyacceptedalgorithms" "hostkeyalgorithms"
                 "hostbasedkeytypes" "hostbasedacceptedkeytypes" "hostbasedacceptedalgorithms")))
        (List flat-map (fn (_ t) (list t (Str8 append t "-cert-v01@openssh.com"))) (List append keys (list "rsa-sha2-256" "rsa-sha2-512"))))
      ((str=? q "sig") sigs)
      ((str=? q "protocol-version") (list "2"))
      ((str=? q "compression") (list "none" ssh-zlib))
      ((str=? q "help") (list "cipher" "cipher-auth" "compression" "kex" "key" "key-cert" "key-plain" "key-sig" "mac" "protocol-version" "sig"))
      (#t (lit unsupported)))))

; %-tokens expanded from an alist of (LETTER . TEXT), %% a percent.
(def %expand
  (fn (_ s tokens)
    (def n (Str8 length s))
    ((fn (self i acc)
       (match
         ((>= i n) (Str8 join "" (List reverse acc)))
         ((if (= (str-byte-ref s i) #\%) (< (+ i 1) n) #f)
           (do (def k (Str8 sub (+ i 1) 1 s))
               (def v (if (str=? k "%") "%" (rest (List find (fn (_ p) (str=? (first p) k)) tokens))))
               (self (+ i 2) (pair (if (null? v) (Str8 append "%" k) v) acc))))
         (#t (self (+ i 1) (pair (Str8 sub i 1 s) acc)))))
     0 ())))

; A LocalForward or RemoteForward line as (ADDRESS PORT HOST PORT GIVEN
; LPATH CPATH): [bind_address:]port:host:hostport, the command line's -L
; shape, or the file's `[bind_address:]port host:hostport`.  No address
; is localhost, or for a LocalForward every interface under GatewayPorts,
; which a RemoteForward ignores, as OpenSSH's does; `*` or an empty
; one is every interface, (); GIVEN is the address as written, () for
; none, for -G.  Either end may be a Unix socket instead, a field
; holding a `/` as OpenSSH tells one: `socket:host:hostport`,
; `[bind_address:]port:socket` or `socket:socket`; LPATH is the
; listening one, ADDRESS and PORT () beside it, and CPATH the one
; connected to, HOST and PORT () beside it, each () when not a socket.
; A RemoteForward given only `[bind_address:]port` is a
; remote dynamic one, (ADDRESS PORT () 0 GIVEN () ()): its connections
; say where they go by SOCKS.
; A forward's words, split at colons, one in brackets whole and bare of
; them, as OpenSSH's hpdelim reads an IPv6 address; () when a bracket is
; not closed, or something but a colon follows it.
(def %fields
  (fn (_ s)
    (def n (Str8 length s))
    ((fn (self i acc)
       (def after (Str8 sub i (- n i) s))
       (def bracket? (if (< i n) (= (str-byte-ref s i) #\[) #f))
       (def close (if bracket? (Str8 index-of "]" after) ()))
       (def colon (if bracket? 1 (Str8 index-of ":" after)))
       (match
         ((if bracket? (null? close) #f) ())
         ((if bracket? (= (+ i close 1) n) #f) (List reverse (pair (Str8 sub 1 (- close 1) after) acc)))
         ((if bracket? (not (= (str-byte-ref s (+ i close 1)) #\:)) #f) ())
         (bracket? (self (+ i close 2) (pair (Str8 sub 1 (- close 1) after) acc)))
         ((null? colon) (List reverse (pair after acc)))
         (#t (self (+ i colon 1) (pair (Str8 sub 0 colon after) acc)))))
     0 ())))

(def %forward
  (fn (_ l gateway what remote?)
    (def spec (Str8 join ":" (first (rest l))))
    (def parts (%fields spec))
    (def n (List length parts))
    (def part (fn (_ i) (List ref i parts)))
    (def path? (fn (_ t) (not (null? (Str8 index-of "/" t)))))
    (def port ssh-config-int-or-nil)
    (def dynamic (if (if remote? (= (List length (first (rest l))) 1) #f) (ssh-client-dynamic spec) ()))
    (def bind (fn (_ given) (match ((not given) (if (if gateway (not remote?) #f) () "localhost")) ((if (str=? given "*") #t (str=? given "")) ()) (#t given))))
    ; the listener as (GIVEN PORT LPATH) and the destination as (HOST
    ; PORT CPATH), GIVEN #f for no address; () for a shape not read
    (def shape
      (match
        ((= n 2) (if (path? (part 1))
                   (list (if (path? (part 0)) (list #f () (part 0)) (list #f (port (part 0)) ())) (list () () (part 1)))
                   ()))
        ((= n 3) (match ((path? (part 0)) (list (list #f () (part 0)) (list (part 1) (port (part 2)) ())))
                        ((path? (part 2)) (list (list (part 0) (port (part 1)) ()) (list () () (part 2))))
                        (#t (list (list #f (port (part 0)) ()) (list (part 1) (port (part 2)) ())))))
        ((= n 4) (list (list (part 0) (port (part 1)) ()) (list (part 2) (port (part 3)) ())))
        (#t ())))
    (def from (if (null? shape) () (first shape)))
    (def to (if (null? shape) () (List ref 1 shape)))
    (match
      ((not (null? dynamic)) (list (bind (if (null? (first dynamic)) #f (first dynamic))) (List ref 1 dynamic) () 0 (first dynamic) () ()))
      ((if (null? shape) #t
         (if (if (null? (List ref 1 from)) (null? (List ref 2 from)) #f) #t
           (if (null? (List ref 1 to)) (null? (List ref 2 to)) #f)))
        (ssh-config-bad l (Str8 append what " '" spec "'")))
      (#t (do (def given (first from))
              (def lpath (List ref 2 from))
              (list (if (null? lpath) (bind given) ()) (List ref 1 from) (first to) (List ref 1 to)
                    (if given given ()) lpath (List ref 2 to)))))))

; StreamLocalBindMask's value: octal, 0777 at most, 0177 by default.
(def %bind-mask
  (fn (_ l)
    (def t (if (null? l) "0177" (ssh-config-arg l)))
    (def n (Str8 length t))
    (def octal? (if (> n 0) ((fn (self i) (if (= i n) #t (if (if (>= (str-byte-ref t i) #\0) (<= (str-byte-ref t i) #\7) #f) (self (+ i 1)) #f))) 0) #f))
    (def v (if octal? ((prim-ref (lit convert) (lit to)) t (Type named INTEGER) 8) ()))
    (if (if (null? v) #t (> v 511)) (ssh-config-bad l "Bad mask.") v)))

; PermitRemoteOpen as (TEXT . OPEN): TEXT as written, for -G, and OPEN
; () for any, none, or (HOST PORT) each, PORT () for `*`; any and none
; stand alone.
(def %remote-open
  (fn (_ l)
    (def bad (fn (_) (ssh-config-bad l "bad port number in permitremoteopen")))
    (if (null? l) (pair "any" ())
      (do (def args (first (rest l)))
          (def word (List find (fn (_ a) (if (str=? (Str8 downcase a) "any") #t (str=? (Str8 downcase a) "none"))) args))
          (match
            ((if (null? word) #f (> (List length args) 1))
              (ssh-config-bad l (Str8 append "keyword permitremoteopen \"" word "\" argument must appear alone.")))
            ((not (null? word)) (pair (Str8 join " " args) (if (str=? (Str8 downcase word) "any") () (lit none))))
            (#t (pair (Str8 join " " args)
                      (List map (fn (_ a)
                                  (def hp (%host-port a))
                                  (def p (if (null? hp) () (List ref 1 hp)))
                                  (match ((null? p) (bad))
                                         ((str=? p "*") (list (first hp) ()))
                                         ((null? (%port-of p)) (bad))
                                         (#t (list (first hp) (%port-of p)))))
                        args))))))))

; A port's digits as a number from 1 to 65535, or ().
(def %port-of
  (fn (_ t)
    ((fn (_ n) (if (null? n) () (if (if (< n 1) #t (> n 65535)) () n))) (ssh-config-int-or-nil t))))

; HOST[:PORT], HOST in brackets when it holds colons, as (HOST PORT):
; PORT the digits given, () for none; () when it does not read so.
(def %host-port
  (fn (_ s)
    (def n (Str8 length s))
    (def after (fn (_ i) (Str8 sub i (- n i) s)))
    (match
      ((= n 0) ())
      ((= (str-byte-ref s 0) #\[)
        (do (def close (Str8 index-of "]" s))
            (match ((if (null? close) #t (< close 2)) ())
                   ((= close (- n 1)) (list (Str8 sub 1 (- close 1) s) ()))
                   ((= (str-byte-ref s (+ close 1)) #\:) (list (Str8 sub 1 (- close 1) s) (after (+ close 2))))
                   (#t ()))))
      (#t (do (def colon (Str8 index-of ":" s))
              (match ((null? colon) (list s ()))
                     ((= colon 0) ())
                     ((not (null? (Str8 index-of ":" (after (+ colon 1))))) (list s ()))
                     (#t (list (Str8 sub 0 colon s) (after (+ colon 1))))))))))

; A DynamicForward, `[bind_address:]port`, as (GIVEN PORT): GIVEN the
; address as written, () for none; () when it does not read so.
(def ssh-client-dynamic
  (fn (_ spec)
    (def hp (if (null? (Str8 index-of ":" spec)) (list () spec) (%host-port spec)))
    (def port (if (null? hp) () (if (null? (List ref 1 hp)) () (%port-of (List ref 1 hp)))))
    (if (null? port) () (list (first hp) port))))

; A ProxyJump's hops, `[user@]host[:port]` or `ssh://[user@]host[:port][/]`
; separated by commas, as (USER HOST PORT) each, USER and PORT () when
; not given, an empty port none; () when one does not read so, as
; OpenSSH reads them -- a URI's host never in brackets.
(def ssh-client-jump
  (fn (_ text)
    (def cut-last (fn (_ s c) (if (if (> (Str8 length s) 0) (= (str-byte-ref s (- (Str8 length s) 1)) c) #f) (Str8 sub 0 (- (Str8 length s) 1) s) s)))
    (def hop
      (fn (_ h)
        (def url (if (> (Str8 length h) 6) (str=? (Str8 sub 0 6 h) "ssh://") #f))
        (def s (if url (cut-last (Str8 sub 6 (- (Str8 length h) 6) h) #\/) h))
        (def at ((fn (self i) (if (< i 0) () (if (= (str-byte-ref s i) #\@) i (self (- i 1))))) (- (Str8 length s) 1)))
        (def user (if (null? at) () (Str8 sub 0 at s)))
        (def where (cut-last (if (null? at) s (Str8 sub (+ at 1) (- (Str8 length s) at 1) s)) #\:))
        (def hp (if (if url (not (null? (Str8 index-of "[" where))) #f) () (%host-port where)))
        (match ((if (null? hp) #t (if (null? user) #f (= (Str8 length user) 0))) ())
               ((null? (List ref 1 hp)) (list user (first hp) ()))
               ((null? (%port-of (List ref 1 hp))) ())
               (#t (list user (first hp) (%port-of (List ref 1 hp)))))))
    (def hops (List map hop (Str8 split "," text)))
    (if (List any? (fn (_ h) (null? h)) hops) () hops)))

; A ProxyJump as -G prints it: the hops before the last as written, the
; last as [user@]host[:port].
(def %jump-text
  (fn (_ text)
    (def hops (Str8 split "," text))
    (def h (first (ssh-client-jump (List last hops))))
    (def host (if (null? (Str8 index-of ":" (List ref 1 h))) (List ref 1 h) (Str8 append "[" (List ref 1 h) "]")))
    (Str8 append (Str8 join "" (List map (fn (_ x) (Str8 append x ",")) (List reverse (rest (List reverse hops)))))
                 (if (null? (first h)) "" (Str8 append (first h) "@")) host
                 (if (null? (List ref 2 h)) "" (Str8 append ":" (%num (List ref 2 h)))))))

; IdentityAgent's socket: none for (), SSH_AUTH_SOCK or $NAME for the
; variable's value, a path otherwise, its tokens and ~ expanded.
(def %agent-socket
  (fn (_ v path)
    (def env (fn (_ name) ((fn (_ p) (if (if (null? p) #t (= (Str8 length p) 0)) () p)) (Sys getenv name))))
    (match ((str=? (Str8 downcase v) "none") ())
           ((str=? v "SSH_AUTH_SOCK") (env v))
           ((if (> (Str8 length v) 1) (= (str-byte-ref v 0) #\$) #f) (env (Str8 sub 1 (- (Str8 length v) 1) v)))
           (#t (path v)))))

; ControlMaster as -G prints it: true, false, ask, auto or autoask.
(def %control-master
  (fn (_ l)
    (if (null? l) "false"
      ((fn (_ v) (match ((if (str=? v "yes") #t (str=? v "true")) "true")
                        ((if (str=? v "no") #t (str=? v "false")) "false")
                        ((List any? (fn (_ c) (str=? c v)) (list "ask" "auto" "autoask")) v)
                        (#t (ssh-config-bad l (Str8 append "unsupported option \"" v "\".")))))
       (Str8 downcase (ssh-config-arg l))))))

; ControlPersist: no, yes, or a time in seconds, 0 being yes.
(def %control-persist
  (fn (_ l)
    (if (null? l) "no"
      ((fn (_ v) (match ((if (str=? v "yes") #t (str=? v "true")) "yes")
                        ((if (str=? v "no") #t (str=? v "false")) "no")
                        (#t ((fn (_ n) (match ((null? n) (ssh-config-bad l "Bad ControlPersist argument."))
                                              ((= n 0) "yes")
                                              (#t n)))
                             (ssh-config-time v)))))
       (Str8 downcase (ssh-config-arg l))))))

; The settings in force, from the lines in order, for host as named on
; the command line: an alist.  Raises a label 'value Err whose message is
; OpenSSH's for a value it would refuse.
(def ssh-client-settings
  (fn (_ lines host local)
    (def home (Sys getenv "HOME"))
    (def hostname (%expand (ssh-config-one lines "hostname" host) (list (pair "h" host))))
    (def port
      ((fn (_ l) (if (null? l) 22
                   ((fn (_ n) (if (if (null? n) #t (if (< n 1) #t (> n 65535))) (ssh-config-bad l "Badly formatted port number.") n))
                    (ssh-config-int-or-nil (ssh-config-arg l)))))
       (ssh-config-line lines "port")))
    (def user (ssh-config-one lines "user" local))
    (def tokens (list (pair "h" hostname) (pair "p" (%num port)) (pair "r" user) (pair "u" local) (pair "d" home) (pair "n" host)))
    (def path (fn (_ p) (%expand (ssh-config-tilde p) tokens)))
    (def ids (List flat-map (fn (_ a) a) (ssh-config-all lines "identityfile")))
    (def files
      (fn (_ kw defaults)
        (def l (if (null? (ssh-config-line lines kw)) defaults (ssh-config-first lines kw)))
        (if (if (= (List length l) 1) (str=? (Str8 downcase (first l)) "none") #f) () (List map path l))))
    (def gateway (ssh-config-yes? lines "gatewayports" #f))
    (def clear (ssh-config-yes? lines "clearallforwardings" #f))
    (def forwards (fn (_ kw what) (if clear () (List map (fn (_ l) (%forward l gateway what (str=? kw "remoteforward"))) (List filter (fn (_ l) (str=? (first l) kw)) lines)))))
    (def session (ssh-config-choice lines "sessiontype" (list "default" "none" "subsystem") "default"))
    ; ProxyCommand or ProxyJump, whichever is met first holding, `none`
    ; for neither
    (def proxy-line (List find (fn (_ l) (if (str=? (first l) "proxycommand") #t (str=? (first l) "proxyjump"))) lines))
    (def proxy-value (if (null? proxy-line) () ((fn (_ v) (if (str=? (Str8 downcase v) "none") () v)) (ssh-config-arg proxy-line))))
    (def jump? (if (null? proxy-value) #f (str=? (first proxy-line) "proxyjump")))
    (when (if jump? (null? (ssh-client-jump proxy-value)) #f)
      (ssh-config-bad proxy-line (Str8 append "Invalid ProxyJump \"" proxy-value "\"")))
    ; a last hop that is the destination itself -- its host, its user if
    ; it names one, its port or 22 -- is no jump, as OpenSSH drops it
    (def self-jump?
      (if jump?
        ((fn (_ h) (if (str=? (List ref 1 h) hostname)
                     (if (if (null? (first h)) #t (str=? (first h) user)) (= (if (null? (List ref 2 h)) 22 (List ref 2 h)) port) #f)
                     #f))
         (first (ssh-client-jump (List last (Str8 split "," proxy-value)))))
        #f))
    (def dynamics
      (if clear ()
        (List map (fn (_ l) ((fn (_ d) (if (null? d) (ssh-config-bad l "Bad forwarding specification.") d)) (ssh-client-dynamic (ssh-config-arg l))))
          (List filter (fn (_ l) (str=? (first l) "dynamicforward")) lines))))
    ; EscapeChar: the character's number, () for none
    ; ControlPath's tokens besides the common ones: this machine's name in
    ; full and to its first dot, the uid, ProxyJump's hops, HostKeyAlias or
    ; the host, and %C, the SHA-1 of %l%h%p%r%j in hex
    (def control-path
      ((fn (_ v) (if (if (null? v) #t (str=? (Str8 downcase v) "none")) ()
                   (do (def me (ssh-sys-hostname))
                       (def dot (Str8 index-of "." me))
                       (def j (if (null? proxy-value) "" (if jump? proxy-value "")))
                       (%expand (ssh-config-tilde v)
                         (List append tokens
                           (list (pair "l" me) (pair "L" (if (null? dot) me (Str8 sub 0 dot me)))
                                 (pair "i" (%num (Sys getuid))) (pair "j" j)
                                 (pair "k" (ssh-config-one lines "hostkeyalias" host))
                                 (pair "C" (Sha1 hex (Str8 append me hostname (%num port) user j)))))))))
       (ssh-config-one lines "controlpath" ())))
    (def escape
      ((fn (_ l) (if (null? l) 126
                   ((fn (_ e) (match ((null? e) (ssh-config-bad l "Bad escape character.")) ((eq? e (lit none)) ()) (#t e)))
                    (ssh-client-escape (ssh-config-arg l)))))
       (ssh-config-line lines "escapechar")))
    (list (pair (lit host) host)
          (pair (lit family) (ssh-config-choice lines "addressfamily" (list "any" "inet" "inet6") "any"))
          (pair (lit bind) (ssh-config-one lines "bindaddress" ()))
          (pair (lit escape) escape)
          (pair (lit fork) (ssh-config-yes? lines "forkafterauthentication" #f))
          (pair (lit known-command) ((fn (_ c) (if (str=? (Str8 downcase c) "none") () c)) (ssh-config-one lines "knownhostscommand" "none")))
          (pair (lit facility) (ssh-config-choice lines "syslogfacility"
                                 (list "daemon" "user" "auth" "authpriv" "local0" "local1" "local2" "local3" "local4" "local5" "local6" "local7") "user"))
          (pair (lit proxy-command) (if jump? () proxy-value))
          (pair (lit proxy-jump) (if (if jump? (not self-jump?) #f) proxy-value ()))
          (pair (lit dynamics) dynamics)
          (pair (lit tokens) tokens) (pair (lit hostname) hostname) (pair (lit port) port) (pair (lit user) user)
          (pair (lit identities) (if (null? ids) (List map (fn (_ p) (pair (path p) #f)) (list "~/.ssh/id_rsa" "~/.ssh/id_ecdsa" "~/.ssh/id_ed25519")) (List map (fn (_ p) (pair (path p) #t)) ids)))
          (pair (lit known) (files "userknownhostsfile" (list "~/.ssh/known_hosts" "~/.ssh/known_hosts2")))
          (pair (lit global) (files "globalknownhostsfile" (list "/etc/ssh/ssh_known_hosts" "/etc/ssh/ssh_known_hosts2")))
          (pair (lit revoked) (files "revokedhostkeys" (list "none")))
          (pair (lit strict) (ssh-config-choice lines "stricthostkeychecking" (list "yes" "no" "off" "ask" "accept-new") "ask"))
          (pair (lit alias) (ssh-config-one lines "hostkeyalias" ()))
          (pair (lit batch) (ssh-config-yes? lines "batchmode" #f))
          (pair (lit compression) (ssh-config-yes? lines "compression" #f))
          (pair (lit password) (ssh-config-yes? lines "passwordauthentication" #t))
          ; ChallengeResponseAuthentication is its old name, the first said of either taken
          (pair (lit kbdint) (ssh-config-yes? (List map (fn (_ l) (if (str=? (first l) "challengeresponseauthentication") (pair "kbdinteractiveauthentication" (rest l)) l)) lines)
                                              "kbdinteractiveauthentication" #t))
          (pair (lit kbdint-devices) (ssh-config-one lines "kbdinteractivedevices" ""))
          (pair (lit agent) (%agent-socket (ssh-config-one lines "identityagent" "SSH_AUTH_SOCK") path))
          (pair (lit identities-only) (ssh-config-yes? lines "identitiesonly" #f))
          (pair (lit certs) (List map path (List flat-map (fn (_ a) a) (ssh-config-all lines "certificatefile"))))
          ; ForwardAgent yes forwards IdentityAgent's socket; a path or $NAME its own
          (pair (lit forward-agent)
                ((fn (_ v) (match ((str=? (Str8 downcase v) "yes") (%agent-socket (ssh-config-one lines "identityagent" "SSH_AUTH_SOCK") path))
                                  ((str=? (Str8 downcase v) "no") ())
                                  (#t (%agent-socket v path))))
                 (ssh-config-one lines "forwardagent" "no")))
          (pair (lit pubkey) (not (str=? (ssh-config-choice lines "pubkeyauthentication" (list "yes" "no" "unbound" "host-bound") "yes") "no")))
          (pair (lit prompts) (ssh-config-count lines "numberofpasswordprompts" 3))
          (pair (lit limits) (list (ssh-config-seconds lines "serveraliveinterval" 0) (ssh-config-count lines "serveralivecountmax" 3) (ssh-config-channel-timeout lines)))
          (pair (lit rekey) (ssh-config-rekey-limit lines #f))
          (pair (lit gateway) gateway)
          (pair (lit forwards) (forwards "localforward" "Bad local forwarding specification"))
          (pair (lit remotes) (forwards "remoteforward" "Bad remote forwarding specification"))
          (pair (lit remote-open) (%remote-open (ssh-config-line lines "permitremoteopen")))
          (pair (lit bind-mask) (%bind-mask (ssh-config-line lines "streamlocalbindmask")))
          (pair (lit bind-unlink) (ssh-config-yes? lines "streamlocalbindunlink" #f))
          (pair (lit sendenv) (List flat-map (fn (_ a) a) (ssh-config-all lines "sendenv")))
          (pair (lit setenv) (List flat-map (fn (_ a) a) (ssh-config-all lines "setenv")))
          (pair (lit level) (ssh-config-choice lines "loglevel" (list "quiet" "fatal" "error" "info" "verbose" "debug" "debug1" "debug2" "debug3") "info"))
          (pair (lit session) session)
          (pair (lit command) ((fn (_ c) (if (str=? (Str8 downcase c) "none") () c)) (ssh-config-one lines "remotecommand" "none")))
          (pair (lit stdin-null) (ssh-config-yes? lines "stdinnull" #f))
          (pair (lit tty) (ssh-config-choice lines "requesttty" (list "no" "yes" "force" "auto") "auto"))
          (pair (lit ciphers) (ssh-config-algorithms lines "ciphers" ssh-cipher-names))
          (pair (lit macs) (ssh-config-algorithms lines "macs" ssh-mac-names))
          (pair (lit control-master) (%control-master (ssh-config-line lines "controlmaster")))
          (pair (lit control-path) control-path)
          (pair (lit control-persist) (%control-persist (ssh-config-line lines "controlpersist"))))))

; The settings as -G prints them, a keyword and its value a line.
(def %print
  (fn (_ s)
    (def yn (fn (_ b) (if b "yes" "no")))
    ; a listener as OpenSSH prints it: the port alone, or the address as
    ; written in brackets before it; a destination always bracketed, a
    ; SOCKS one [socks]:0; a Unix socket at either end its path, bare
    (def listen (fn (_ given port) (if (null? given) (%num port) (Str8 append "[" given "]:" (%num port)))))
    (def from (fn (_ f) (if (null? (List ref 5 f)) (listen (List ref 4 f) (List ref 1 f)) (List ref 5 f))))
    (def fwd (fn (_ f) (Str8 append (from f) " "
                                     (if (null? (List ref 6 f))
                                       (Str8 append "[" (if (null? (List ref 2 f)) "socks" (List ref 2 f)) "]:" (%num (List ref 3 f)))
                                       (List ref 6 f)))))
    (def limits (%get s (lit limits)))
    (Str8 join ""
      (List map (fn (_ l) (Str8 append l "\n"))
        (List append
          (list (Str8 append "host " (%get s (lit host))) (Str8 append "user " (%get s (lit user)))
                (Str8 append "hostname " (%get s (lit hostname))) (Str8 append "port " (%num (%get s (lit port)))))
          (List map (fn (_ i) (Str8 append "identityfile " (first i))) (%get s (lit identities)))
          (List map (fn (_ p) (Str8 append "certificatefile " p)) (%get s (lit certs)))
          (list (Str8 append "userknownhostsfile " (Str8 join " " (%get s (lit known))))
                (Str8 append "globalknownhostsfile " (Str8 join " " (%get s (lit global))))
                (Str8 append "stricthostkeychecking " (%get s (lit strict)))
                (Str8 append "batchmode " (yn (%get s (lit batch))))
                (Str8 append "compression " (yn (%get s (lit compression))))
                (Str8 append "kbdinteractiveauthentication " (yn (%get s (lit kbdint))))
                (Str8 append "passwordauthentication " (yn (%get s (lit password))))
                (Str8 append "pubkeyauthentication " (yn (%get s (lit pubkey))))
                (Str8 append "numberofpasswordprompts " (%num (%get s (lit prompts))))
                (Str8 append "serveraliveinterval " (%num (first limits)))
                (Str8 append "serveralivecountmax " (%num (List ref 1 limits)))
                (Str8 append "channeltimeout " (if (= (List ref 2 limits) 0) "none" (Str8 append "global=" (%num (List ref 2 limits)))))
                (Str8 append "rekeylimit " (%num (first (%get s (lit rekey)))) " " (%num (List ref 1 (%get s (lit rekey)))))
                (Str8 append "ciphers " (Str8 join "," (%get s (lit ciphers))))
                (Str8 append "macs " (Str8 join "," (%get s (lit macs))))
                (Str8 append "gatewayports " (yn (%get s (lit gateway)))))
          (if (str=? (%get s (lit kbdint-devices)) "") () (list (Str8 append "kbdinteractivedevices " (%get s (lit kbdint-devices)))))
          ; as OpenSSH's -G prints it, only when given
          (if (null? (%get s (lit revoked))) () (list (Str8 append "revokedhostkeys " (Str8 join " " (%get s (lit revoked))))))
          ; dynamic, local, then remote, as OpenSSH orders them
          (List map (fn (_ d) (Str8 append "dynamicforward " (listen (first d) (List ref 1 d)))) (%get s (lit dynamics)))
          ; OpenSSH's -G takes a local forward to a socket, which has no
          ; destination host, for a dynamic one too, and prints it so
          (List map (fn (_ f) (Str8 append "dynamicforward " (from f)))
            (List filter (fn (_ f) (not (null? (List ref 6 f)))) (%get s (lit forwards))))
          (List map (fn (_ f) (Str8 append "localforward " (fwd f))) (%get s (lit forwards)))
          (List map (fn (_ f) (Str8 append "remoteforward " (fwd f))) (%get s (lit remotes)))
          (list (Str8 append "permitremoteopen " (first (%get s (lit remote-open))))
                (Str8 append "streamlocalbindmask 0" ((prim-ref (lit convert) (lit to)) (%get s (lit bind-mask)) (Type named STRING) 8))
                (Str8 append "streamlocalbindunlink " (yn (%get s (lit bind-unlink)))))
          (if (null? (%get s (lit proxy-command))) () (list (Str8 append "proxycommand " (%get s (lit proxy-command)))))
          (if (null? (%get s (lit proxy-jump))) () (list (Str8 append "proxyjump " (%jump-text (%get s (lit proxy-jump))))))
          (List map (fn (_ e) (Str8 append "sendenv " e)) (%get s (lit sendenv)))
          (List map (fn (_ e) (Str8 append "setenv " e)) (%get s (lit setenv)))
          (list (Str8 append "loglevel " (Str8 upcase (%get s (lit level))))
                (Str8 append "sessiontype " (%get s (lit session)))
                (Str8 append "stdinnull " (yn (%get s (lit stdin-null))))
                (Str8 append "requesttty " (%get s (lit tty))))
          (if (null? (%get s (lit command))) () (list (Str8 append "remotecommand " (%get s (lit command)))))
          (if (null? (%get s (lit alias))) () (list (Str8 append "hostkeyalias " (%get s (lit alias)))))
          (list (Str8 append "addressfamily " (%get s (lit family))))
          (if (null? (%get s (lit bind))) () (list (Str8 append "bindaddress " (%get s (lit bind)))))
          (list (Str8 append "escapechar " (%escape-text (%get s (lit escape))))
                (Str8 append "forkafterauthentication " (yn (%get s (lit fork)))))
          (if (null? (%get s (lit known-command))) () (list (Str8 append "knownhostscommand " (%get s (lit known-command)))))
          (list (Str8 append "syslogfacility " (Str8 upcase (%get s (lit facility))))
                (Str8 append "controlmaster " (%get s (lit control-master))))
          (if (null? (%get s (lit control-path))) () (list (Str8 append "controlpath " (%get s (lit control-path)))))
          (list (Str8 append "controlpersist " ((fn (_ p) (if (str? p) p (%num p))) (%get s (lit control-persist))))))))))

; --- the terminal ----------------------------------------------------------

; A secret asked for as OpenSSH's client asks, by ssh/ask's
; read_passphrase with the terminal required: () for none, and always
; in batch mode.
(def %ask-secret (fn (_ s text) (if (%get s (lit batch)) () (ssh-ask-secret text #f))))

; --- the host key ----------------------------------------------------------

(def %verification-failed (fn (_) (%log "Host key verification failed.") #f))

; A command line split into its words as OpenSSH's argv_split splits it:
; on spaces and tabs, quotes holding words together, a backslash
; escaping the character after it.
(def %argv
  (fn (_ line)
    (def n (Str8 length line))
    (def at (fn (_ i) (Str8 sub i 1 line)))
    ((fn (self i word quote words)
       (match
         ((>= i n) (List reverse (if (null? word) words (pair (Str8 join "" (List reverse word)) words))))
         ((if (str=? (at i) "\\") (< (+ i 1) n) #f) (self (+ i 2) (pair (at (+ i 1)) (if (null? word) () word)) quote words))
         ((not (null? quote))
           (if (str=? (at i) quote) (self (+ i 1) (if (null? word) (list "") word) () words) (self (+ i 1) (pair (at i) word) quote words)))
         ((if (str=? (at i) "\"") #t (str=? (at i) "'")) (self (+ i 1) (if (null? word) (list "") word) (at i) words))
         ((if (str=? (at i) " ") #t (str=? (at i) "\t"))
           (self (+ i 1) () () (if (null? word) words (pair (Str8 join "" (List reverse word)) words))))
         (#t (self (+ i 1) (pair (at i) word) quote words))))
     0 () () ())))

; KnownHostsCommand's lines for the reason given -- ORDER before the key
; exchange, HOSTNAME once the server's key is in -- as a known_hosts
; file of its own, (LABEL . TEXT); () when there is no command or it
; fails, which is logged.  Its words' tokens are expanded: the
; configuration's, %H the name looked up, %I the reason, and with a key
; %K its base64, %t its type and %f its fingerprint.
(def %known-command
  (fn (_ s name reason key)
    (def command (%get s (lit known-command)))
    (if (null? command) ()
      (do (def tokens
            (List append
              (list (pair "H" name) (pair "I" reason)
                    (pair "k" (if (null? (%get s (lit alias))) (%get s (lit hostname)) (%get s (lit alias)))))
              (if (null? key) ()
                (list (pair "K" (ssh-pubkey-base64 key)) (pair "t" (ssh-pubkey-type key))
                      (pair "f" (ssh-blob-fingerprint (ssh-pubkey-blob key)))))
              (%get s (lit tokens))))
          (def argv (List map (fn (_ w) (%expand w tokens)) (%argv command)))
          (match
            ((if (null? argv) #t (not (str=? (Str8 sub 0 1 (first argv)) "/")))
              (do (%log "KnownHostsCommand path is not absolute") ()))
            (#t
              ((fn (_ r)
                 (if (= (first r) 0) (pair "(KnownHostsCommand)" (rest r))
                   (do (%log (Str8 append "KnownHostsCommand " (first argv) " exited with status " (%num (first r)))) ())))
               (guard (e (pair 255 "")) (ssh-sys-output argv)))))))))

; The host key algorithms offered, as OpenSSH's order_hostkeyalgs orders
; them: the certificate algorithms, then the plain ones, as they are when
; known_hosts holds a key of the first's type; otherwise first those of
; the types it holds -- and every certificate algorithm when an
; @cert-authority line names the host -- then the rest.  An ssh-rsa key
; stands for rsa-sha2-512 and rsa-sha2-256 and their certificates.
(def %hostkey-cert-names
  (list "ssh-ed25519-cert-v01@openssh.com" "ecdsa-sha2-nistp256-cert-v01@openssh.com" "ecdsa-sha2-nistp384-cert-v01@openssh.com"
        "ecdsa-sha2-nistp521-cert-v01@openssh.com" "rsa-sha2-512-cert-v01@openssh.com" "rsa-sha2-256-cert-v01@openssh.com"))
(def %cert-suffix "-cert-v01@openssh.com")
(def %cert-alg? (fn (_ a) (not (null? (Str8 index-of %cert-suffix a)))))
; the key type an algorithm is signed by
(def %alg-type
  (fn (_ a)
    (def plain (if (%cert-alg? a) (Str8 sub 0 (- (Str8 length a) (Str8 length %cert-suffix)) a) a))
    (if (if (str=? plain "rsa-sha2-512") #t (str=? plain "rsa-sha2-256")) "ssh-rsa" plain)))
(def %hostkey-order
  (fn (_ s)
    (def port (%get s (lit port)))
    (def name (ssh-known-name (if (null? (%get s (lit alias))) (%get s (lit hostname)) (%get s (lit alias))) port))
    (def ordered ((fn (_ k) (if (null? k) () (list k))) (%known-command s name "ORDER" ())))
    (def files (List append (%get s (lit known)) (%get s (lit global)) ordered))
    (def known (ssh-known-types files name))
    (def has? (fn (_ a) (List any? (fn (_ t) (str=? t (%alg-type a))) known)))
    (def all (List append %hostkey-cert-names ssh-hostkey-names))
    (if (has? (first all)) all
      (do (def ca? (not (null? (ssh-known-cas files name))))
          (def front? (fn (_ a) (if (if ca? (%cert-alg? a) #f) #t (has? a))))
          (List append (List filter front? all) (List filter (fn (_ a) (not (front? a))) all))))))

; The server's key against known_hosts under StrictHostKeyChecking,
; before any credential is sent: #t to go on.  The revocations first,
; then a certificate or a plain key.
(def %host-key-ok
  (fn (_ c s addr quiet tr)
    (def key (ssh-host-key c))
    (match
      ((not (%host-not-revoked c s key)) (%verification-failed))
      ((not (ssh-pubkey-cert? key)) (%host-plain-ok c s addr quiet tr key))
      (#t (%host-cert-ok c s addr quiet tr key)))))

; The server's key against the revocations, as OpenSSH's sshconnect
; checks them first: each RevokedHostKeys file, then the @revoked lines
; known_hosts holds for the host -- under its port, or, on another port
; than 22, under its name alone.  A key revoked is refused whatever
; StrictHostKeyChecking says, OpenSSH's going on under no with
; authentication by password and forwarding turned off not being served.
; #t when it is not revoked.
(def %host-not-revoked
  (fn (_ c s key)
    (def host (if (null? (%get s (lit alias))) (%get s (lit hostname)) (%get s (lit alias))))
    (def port (%get s (lit port)))
    (def name (ssh-known-name host port))
    (def label (ssh-pubkey-label key))
    (def fp (ssh-blob-fingerprint (ssh-pubkey-blob (ssh-pubkey-plain key))))
    ; the first file that revokes the key or does not read: (FILE . #t or REASON)
    (def by-file
      ((fn (self fs)
         (if (null? fs) ()
           ((fn (_ r) (if (if (str? r) #t r) (pair (first fs) r) (self (rest fs)))) (ssh-revoked-by (first fs) key))))
       (%get s (lit revoked))))
    (def names (if (if (= port 22) #t (not (null? (%get s (lit alias))))) (list name) (list name host)))
    (def line (if (null? by-file) (ssh-known-revoked (List append (%get s (lit known)) (%get s (lit global))) names key) ()))
    (match
      ((not (null? by-file))
        (do (when (str? (rest by-file)) ((fn (_ w) (unless (null? w) (%log w))) (ssh-revoked-why (first by-file))))
            (%log (if (str? (rest by-file))
                    (Str8 append "Error checking host key " label " " fp " in revoked keys file " (first by-file) ": " (rest by-file))
                    (Str8 append "Host key " label " " fp " revoked by file " (first by-file))))
            #f))
      ((not (null? line))
        (do (%log (Str8 append
              "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
              "@       WARNING: REVOKED HOST KEY DETECTED!               @\n"
              "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
              "The " label " host key for " name " is marked as revoked.\n"
              "This could mean that a stolen key is being used to\n"
              "impersonate this host."))
            (unless (if (str=? (%get s (lit strict)) "no") #t (str=? (%get s (lit strict)) "off"))
              (%log (Str8 append label " host key for " name " was revoked and you have requested strict checking.")))
            #f))
      (#t #t))))

; A host certificate against known_hosts: one whose CA an @cert-authority
; line names for the host is checked as OpenSSH's sshconnect checks it --
; a host certificate, valid now, a principal matching the host -- and one
; that is not, or whose CA no line names, is taken for its plain key, as
; OpenSSH downgrades it, the reason it failed said.
(def %host-cert-ok
  (fn (_ c s addr quiet tr key)
    (do (def host (if (null? (%get s (lit alias))) (%get s (lit hostname)) (%get s (lit alias))))
          (def name (ssh-known-name host (%get s (lit port))))
          (def given ((fn (_ k) (if (null? k) () (list k))) (%known-command s name "HOSTNAME" key)))
          (def files (List append (%get s (lit known)) (%get s (lit global)) given))
          (def hit (ssh-known-ca files name (List ref 8 (ssh-pubkey-cert key))))
          (def why (if (null? hit) () (ssh-cert-check key #t host (Sys now))))
          (if (if (null? hit) #f (null? why))
            (do (unless (null? tr)
                  (do (tr (Str8 append "Host '" name "' is known and matches the " (ssh-pubkey-label key) " host certificate."))
                      (tr (Str8 append "Found CA key in " (first hit) ":" (%num (List ref 1 hit))))))
                #t)
            (do (unless (null? why) (%log why))
                (unless (null? tr) (tr "No matching CA found. Retry with plain key"))
                (%host-plain-ok c s addr quiet tr (ssh-pubkey-plain key)))))))

; A plain host key against known_hosts: a new host is recorded in the
; first user file when accepted; a changed key is refused whatever the
; policy.
(def %host-plain-ok
  (fn (_ c s addr quiet tr key)
    (def port (%get s (lit port)))
    (def name (ssh-known-name (if (null? (%get s (lit alias))) (%get s (lit hostname)) (%get s (lit alias))) port))
    (def fp (ssh-blob-fingerprint (ssh-pubkey-blob key)))
    (def label (ssh-pubkey-label key))
    (def known (%get s (lit known)))
    (def given ((fn (_ k) (if (null? k) () (list k))) (%known-command s name "HOSTNAME" key)))
    (def seen (ssh-known-check (List append known (%get s (lit global)) given) name key))
    (def strict (%get s (lit strict)))
    (def record!
      (fn (_)
        (unless (null? known)
          (guard (e (%log (Str8 append "Failed to add the host to the list of known hosts (" (first known) ").")))
            (ssh-known-add! (first known) name key)
            (unless quiet
              (%log (Str8 append "Warning: Permanently added '" name "' (" label ") to the list of known hosts.")))))
        #t))
    (match
      ((eq? (first seen) (lit known)) (do (unless (null? tr) (tr (Str8 append "Host '" name "' is known and matches the " label " host key."))) #t))
      ((eq? (first seen) (lit changed))
        (do (%log (Str8 append
              "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
              "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
              "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
              "IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\n"
              "Someone could be eavesdropping on you right now (man-in-the-middle attack)!\n"
              "It is also possible that a host key has just been changed.\n"
              "The fingerprint for the " label " key sent by the remote host is\n" fp ".\n"
              "Please contact your system administrator.\n"
              "Add correct host key in " (List ref 1 seen) " to get rid of this message.\n"
              "Offending " label " key in " (List ref 1 seen) ":" (%num (List ref 2 seen)) "\n"
              "  remove with:\n"
              "  ssh-keygen -f '" (List ref 1 seen) "' -R '" name "'\n"
              "Host key for " name " has changed and you have requested strict checking."))
            (%verification-failed)))
      ((str=? strict "yes")
        (do (%log (Str8 append "No " label " host key is known for " name " and you have requested strict checking."))
            (%verification-failed)))
      ((not (str=? strict "ask")) (record!))
      ((%get s (lit batch)) (%verification-failed))
      (#t
        ((fn (self text)
           (def a (ssh-ask-tty text #f))
           (match
             ((null? a) (%verification-failed))
             ((if (str=? a "yes") #t (str=? a fp)) (record!))
             ((str=? a "no") (%verification-failed))
             (#t (self "Please type 'yes', 'no' or the fingerprint: "))))
         (Str8 append "The authenticity of host '" name " ("
                      (if (null? addr) "<no hostip for proxy command>" (ssh-known-name addr port)) ")' can't be established.\n"
                      label " key fingerprint is " fp ".\n"
                      "This key is not known by any other names.\n"
                      "Are you sure you want to continue connecting (yes/no/[fingerprint])? "))))))

; --- authentication --------------------------------------------------------

(def %offers? (fn (_ methods m) (if (eq? methods #t) #f (List any? (fn (_ x) (str=? x m)) methods))))

; The identity files that read, as (PATH KEY ID): KEY the public key
; (ssh/pubkey's), of any type served, ID the identity, opened; a file
; named but missing is warned of, the default ones passed over quietly.
; A key sealed under a passphrase is read for its public half alone, its
; ID (), and opened only when the server would take it.
;
; The agent's keys come first, as OpenSSH's pubkey_prepare orders them:
; each in the agent's order, a file's key taking the agent's place with
; the file's path, the agent's others passed over under IdentitiesOnly;
; then the files whose keys the agent lacks.
(def %identities
  (fn (_ s quiet tr)
    (if (not (%get s (lit pubkey))) ()
      (do (def files
            (List flat-map
              (fn (_ i)
                (match
                  ((not (File exists? (first i)))
                    (do (when (if (rest i) (not quiet) #f)
                          (%log (Str8 append "Warning: Identity file " (first i) " not accessible: No such file or directory.")))
                        ()))
                  (#t (guard (e (do (%log (Str8 append "Load key \"" (first i) "\": " (Err text e))) ()))
                        (def key (ssh-pubkey-of-key-file (first i)))
                        (def id (if (ssh-key-file-sealed? (first i)) () (ssh-identity-read-file (first i) "")))
                        (list (list (first i) key id))))))
              (%get s (lit identities))))
          (def same? (fn (_ a b) (str=? (ssh-pubkey-base64 a) (ssh-pubkey-base64 b))))
          (def held (%agent-keys s tr))
          (def from-agent
            (List flat-map
              (fn (_ k)
                (def file (List find (fn (_ f) (same? (List ref 1 f) (first k))) files))
                (match
                  ((not (null? file)) (list (list (first file) (first k) (List ref 2 k) #t)))
                  ((%get s (lit identities-only)) ())
                  (#t (list (list (List ref 1 k) (first k) (List ref 2 k) #f)))))
              held))
          (def rest-files (List filter (fn (_ f) (not (List any? (fn (_ k) (same? (List ref 1 f) (first k))) held))) files))
          ; (PATH KEY ID HOW): HOW what -v says after the key
          (def plain (List append (List map (fn (_ i) (list (first i) (List ref 1 i) (List ref 2 i) (if (List ref 3 i) " explicit agent" " agent"))) from-agent)
                                  (List map (fn (_ i) (List append i (list ""))) rest-files)))
          ; the identity a certificate's key signs with, among those
          (def signer
            (fn (_ cert)
              (def want (ssh-pubkey-base64 (ssh-pubkey-plain cert)))
              (List find (fn (_ i) (str=? (ssh-pubkey-base64 (List ref 1 i)) want)) plain)))
          (def with-cert (fn (_ i cert) (list (first i) cert (%as-cert (List ref 2 i) cert) (List ref 3 i))))
          ; CertificateFile's first, then each file's PATH-cert.pub after it
          (def given
            (List flat-map
              (fn (_ p)
                (def cert (%user-cert p tr))
                (def i (if (null? cert) () (signer cert)))
                (if (null? i) () (list (list p cert (%as-cert (List ref 2 i) cert) "" (first i)))))
              (%get s (lit certs))))
          (def all
            (List append given
              (List flat-map
                (fn (_ i)
                  (def cert (if (str=? (List ref 3 i) " agent") () (%user-cert (Str8 append (first i) "-cert.pub") tr)))
                  (if (if (null? cert) #t (not (str=? (ssh-pubkey-base64 (ssh-pubkey-plain cert)) (ssh-pubkey-base64 (List ref 1 i)))))
                    (list i)
                    (list i (with-cert i cert))))
                plain)))
          (unless (null? tr)
            (List for-each (fn (_ i) (tr (Str8 append "Will attempt key: " (first i) " " (%key-words (List ref 1 i)) (List ref 3 i)))) all))
          (List map (fn (_ i) (if (= (List length i) 5) (list (List ref 4 i) (List ref 1 i) (List ref 2 i)) (List take 3 i))) all)))))

; A user certificate from a file, or () when there is none, it does not
; read, or it is not a user certificate.
(def %user-cert
  (fn (_ path tr)
    (if (not (File exists? path)) ()
      (guard (e ())
        (def ws (Str8 split " " (first (Str8 split "\n" (File read-all path)))))
        (def key (ssh-pubkey-of-line (first ws) (List ref 1 ws)))
        (match
          ((null? key) ())
          ((not (ssh-pubkey-cert? key)) ())
          ((not (= (List ref 1 (ssh-pubkey-cert key)) 1))
            (do (unless (null? tr) (tr (Str8 append "pubkey_prepare: ignoring certificate " path ": not a user certificate"))) ()))
          (#t key))))))

; An identity signing as a certificate: its secret, the certificate for
; its key; () for none, a sealed key opened when it is offered.
(def %as-cert
  (fn (_ id cert) (if (null? id) () (list cert (List ref 1 id) (List ref 2 id)))))

; The agent's keys, each (KEY COMMENT ID), ID an identity the agent signs
; for; () when IdentityAgent names none or it does not answer.
(def %agent-keys
  (fn (_ s tr)
    (def path (%get s (lit agent)))
    (if (null? path) ()
      (guard (e (do (unless (null? tr) (tr (Str8 append "get_agent_identities: " (Err text e)))) ()))
        (def fd (ssh-agent-connect path))
        (List map (fn (_ k) (list (first k) (List ref 1 k) (ssh-agent-identity fd (first k) (List ref 1 k))))
          (ssh-agent-identities fd))))))

; A key as -v names it: its label and fingerprint, a certificate's its
; key's.
(def %key-words (fn (_ key) (Str8 append (ssh-pubkey-label key) " " (ssh-blob-fingerprint (ssh-pubkey-blob (ssh-pubkey-plain key))))))

; The algorithm a key signs with: its own, or for RSA the first of
; rsa-sha2-512 and rsa-sha2-256 the server's server-sig-algs names --
; the first when it named none.  A certificate is offered as its type, an
; RSA one as the -cert-v01@openssh.com form of the signature chosen, as
; OpenSSH's key_sig_algorithm names it.
(def %alg-for
  (fn (_ c key)
    (def algs (ssh-pubkey-algorithms key))
    (def said (ssh-server-sig-algs c))
    (def alg ((fn (_ a) (if (null? a) (first algs) a))
              (if (null? said) () (List find (fn (_ a) (List any? (fn (_ x) (str=? x a)) said)) algs))))
    (match ((not (ssh-pubkey-cert? key)) alg)
           ((eq? (first key) (lit rsa)) (Str8 append alg "-cert-v01@openssh.com"))
           (#t (ssh-pubkey-type key)))))

; A sealed key opened, its passphrase asked for up to
; NumberOfPasswordPrompts times as OpenSSH's load_identity_file asks; ()
; when an answer is empty, there is none, or none opens it.  Batch mode
; asks nothing.  The next try is asked for outside the guard: its
; clause is left with wrong, not run on to the end of the connection.
(def %open-identity
  (fn (_ s path tr)
    (def prompt (Str8 append "Enter passphrase for key '" path "': "))
    (def try
      (fn (_ typed)
        (guard (e (if (str=? (Err text e) ssh-key-wrong-passphrase) (lit wrong)
                    (do (%log (Str8 append "Load key \"" path "\": " (Err text e))) ())))
          (ssh-identity-read-file path typed))))
    ((fn (self left)
       (if (if (= left 0) #t (%get s (lit batch))) ()
         (do (def typed (ssh-ask-secret prompt #f))
             (if (if (null? typed) #t (= (Str8 length typed) 0))
               (do (unless (null? tr) (tr "no passphrase given, try next key")) ())
               ((fn (_ id)
                  (if (not (eq? id (lit wrong))) id
                    (do (unless (null? tr) (tr "bad passphrase given, try again...")) (self (- left 1)))))
                (try typed))))))
     (%get s (lit prompts)))))

; One identity offered: an open key signed with; a sealed one asked
; about first, then opened and signed with when the server would take
; it.  The answer as ssh-auth-publickey! has it, or the one before when
; the key is passed over.
(def %offer-identity
  (fn (_ c s user id answer tr)
    (def key (List ref 1 id))
    (def alg (%alg-for c key))
    (if (not (null? (List ref 2 id))) (ssh-auth-publickey! c user (List ref 2 id) alg)
      (do (def q (ssh-auth-publickey-query! c user key alg))
          (if (not (eq? q (lit pk-ok))) q
            (do (unless (null? tr) (tr (Str8 append "Server accepts key: " (first id) " " (%key-words key))))
                (def opened (%open-identity s (first id) tr))
                (if (null? opened) answer
                  (ssh-auth-publickey! c user (if (ssh-pubkey-cert? key) (%as-cert opened key) opened) alg))))))))

; Text the server chose, written as fmprintf writes it: its control
; characters but newline and tab said as ?.
(def %shown
  (fn (_ t)
    (def n (str-byte-len t))
    ((fn (self i acc)
       (if (= i n) (Str8 join "" (List reverse acc))
         (self (+ i 1)
               (pair ((fn (_ b) (if (if (if (< b 32) (not (if (= b 10) #t (= b 9))) #f) #t (= b 127)) "?" (Str8 sub i 1 t)))
                      (char->int (str-byte-ref t i)))
                     acc))))
     0 ())))

; An INFO_REQUEST answered as OpenSSH's input_userauth_info_req answers
; it: the name and the instruction, when given, each on a line of its
; own on standard error, then each prompt asked as "(USER@HOST) PROMPT",
; HOST HostKeyAlias or the host, echoed when the server says so; an
; answer not given is empty.
(def %kbdint-respond
  (fn (_ s user)
    (def host (if (null? (%get s (lit alias))) (%get s (lit hostname)) (%get s (lit alias))))
    (fn (_ name inst prompts)
      (List for-each (fn (_ t) (when (> (Str8 length t) 0) (%say 2 (Str8 append (%shown t) "\n")))) (list name inst))
      (List map (fn (_ q) ((fn (_ a) (if (null? a) "" a))
                           (ssh-ask (Str8 append "(" user "@" host ") " (%shown (first q))) #f (not (rest q)))))
        prompts))))

; Authentication as OpenSSH's client tries it: each key while the server
; offers publickey; then, while it offers keyboard-interactive,
; KbdInteractiveAuthentication yes and BatchMode no, up to
; NumberOfPasswordPrompts tries, a try after the first only once the
; server has sent an INFO_REQUEST; then, while it offers password, a
; password asked for up to NumberOfPasswordPrompts times.  #t, or the
; server's remaining methods.
(def %authenticate
  (fn (_ c s ids tr)
    (def user (%get s (lit user)))
    (ssh-auth-service! c)
    (def by-key
      ((fn (self ks answer)
         (if (if (null? ks) #t (not (%offers? answer "publickey"))) answer
           (self (rest ks) (%offer-identity c s user (first ks) answer tr))))
       ids (list "publickey" "keyboard-interactive" "password")))
    (def by-kbdint
      (if (if (%get s (lit kbdint)) (%get s (lit batch)) #t) by-key
        ((fn (self left answer asked first-try)
           (if (if (= left 0) #t (if (not (%offers? answer "keyboard-interactive")) #t (if first-try #f (not asked)))) answer
             (do (when (if first-try (not (null? tr)) #f) (tr "Next authentication method: keyboard-interactive"))
                 (def r (ssh-auth-kbdint! c user (%get s (lit kbdint-devices)) (%kbdint-respond s user)))
                 (self (- left 1) (first r) (if asked #t (rest r)) #f))))
         (%get s (lit prompts)) by-key #f #t)))
    (def prompt (Str8 append user "@" (%get s (lit hostname)) "'s password: "))
    (if (not (%get s (lit password))) by-kbdint
      ((fn (self left answer first-try)
         (if (if (= left 0) #t (not (%offers? answer "password"))) answer
           (do (unless first-try (%log "Permission denied, please try again."))
               (def typed (%ask-secret s prompt))
               (if (null? typed) answer
                 (do (unless (null? tr) (tr "Next authentication method: password"))
                     (self (- left 1) (ssh-auth-password! c user typed) #f))))))
       (%get s (lit prompts)) by-kbdint #t))))

; The variables SendEnv's patterns name and SetEnv's, as (NAME . VALUE).
(def %environment
  (fn (_ s)
    (def split (fn (_ e) (def i (Str8 index-of "=" e)) (if (null? i) () (list (pair (Str8 sub 0 i e) (Str8 sub (+ i 1) (- (Str8 length e) i 1) e))))))
    (def patterns (%get s (lit sendenv)))
    (List append
      (if (null? patterns) ()
        (List filter (fn (_ v) (ssh-config-patterns? patterns (first v))) (List flat-map split (Sys environ))))
      (List flat-map split (%get s (lit setenv))))))

; --- the connection --------------------------------------------------------

(def %debug-levels (list "verbose" "debug" "debug1" "debug2" "debug3"))

; The command the connection is carried over, its tokens expanded, or ()
; to connect directly: ProxyCommand's, or for ProxyJump the one OpenSSH
; makes of it -- this client run to the last hop with -W, the hops
; before it its own -J, -F's file and -v passed on.
(def %proxy-command
  (fn (_ s)
    (def jump (%get s (lit proxy-jump)))
    (def raw
      (if (null? jump) (%get s (lit proxy-command))
        (do (def hops (Str8 split "," jump))
            (def h (first (ssh-client-jump (List last hops))))
            (def extra (List reverse (rest (List reverse hops))))
            (def config (%get s (lit config-file)))
            (Str8 append "ssh"
              (if (null? (first h)) "" (Str8 append " -l " (first h)))
              (if (null? (List ref 2 h)) "" (Str8 append " -p " (%num (List ref 2 h))))
              (if (null? extra) "" (Str8 append " -J " (Str8 join "," extra)))
              (if (null? config) "" (Str8 append " -F " config))
              (if (List any? (fn (_ l) (str=? l (%get s (lit level)))) %debug-levels) " -v" "")
              " -W '[%h]:%p' " (List ref 1 h)))))
    (if (null? raw) () (%expand raw (%get s (lit tokens))))))

; A proxy command's end, as OpenSSH's client ends it: a hangup, then
; waited for.
(def %end-proxy
  (fn (_ pid)
    (def hup ((fn (_ e) (if (null? e) 1 (rest e))) (List find (fn (_ p) (str=? (first p) "HUP")) (Sys signals))))
    (guard (e ()) (Sys kill pid hup))
    (guard (e ()) (Sys wait pid))))

; A terminal as RequestTTY says: force always, yes when standard input
; is one, auto for a shell on one; yes without one said, as OpenSSH
; says it.
(def %tty?
  (fn (_ s command stdio quiet)
    (def local-tty (Sys isatty %stdin))
    (def want (%get s (lit tty)))
    (when (if (str=? want "yes") (if (not local-tty) (not quiet) #f) #f)
      (%log "Pseudo-terminal will not be allocated because stdin is not a terminal.\r"))
    (match ((str=? want "force") #t)
           ((str=? want "no") #f)
           ((not (null? stdio)) #f)
           ((str=? want "yes") local-tty)
           (#t (if (eq? command (lit shell)) local-tty #f)))))

(def %quiet? (fn (_ s) (List any? (fn (_ l) (str=? l (%get s (lit level)))) (list "quiet" "fatal" "error"))))

; The connection made and the command run under settings s: its exit
; status, or 255.  With ControlPath, a master there carries the session
; or -W's forward, and the client's forwards, when ControlMaster is no,
; auto or autoask; and with ControlMaster yes, ask, auto or autoask, the
; connection made listens there for others.
(def %run
  (fn (_ s command stdio)
    (def shared (if (%passenger? s command stdio) (%passenger s command stdio) ()))
    (if (not (null? shared)) shared
      (do (def proxy (%proxy-command s))
          (def spawned (if (null? proxy) () (ssh-sys-proxy proxy)))
          (def status (%connected s command stdio proxy spawned))
          (unless (null? spawned) (%end-proxy (first spawned)))
          status))))

; --- connection sharing: the client's end (ssh/mux) -------------------------
;
; OpenSSH's muxclient: the master at ControlPath reached and greeted,
; then -O's command asked of it, or the client's forwards and then a
; session -- under -N too, a shell, as OpenSSH's asks for one -- or
; -W's forward, its descriptors passed to the master, the exit status
; the master sends this client's own.  A connection refused at a path
; ControlMaster may take over is a stale socket, removed; a path with no
; socket is no master; either way, as a master refusing a forward or a
; session, the client makes its own connection.

(def %master (fn (_ s) (%get s (lit control-master))))
(def %masters? (fn (_ s) (List any? (fn (_ m) (str=? m (%master s))) (list "true" "ask" "auto" "autoask"))))
(def %shares? (fn (_ s) (List any? (fn (_ m) (str=? m (%master s))) (list "false" "auto" "autoask"))))

(def %passenger? (fn (_ s command stdio) (if (null? (%get s (lit control-path))) #f (%shares? s))))

; The client's local and dynamic forwards as the session takes them,
; (ADDRESS PORT HOST PORT GIVEN LPATH CPATH), a dynamic one's HOST and
; PORT #f; ADDRESS a name, () for every interface.
(def %local-forwards
  (fn (_ s)
    (List append (%get s (lit forwards))
      ; DynamicForward: a listener whose connections say where they go, by SOCKS
      (List map (fn (_ d) (list (match ((null? (first d)) (if (%get s (lit gateway)) () "localhost"))
                                       ((if (str=? (first d) "*") #t (str=? (first d) "")) ())
                                       (#t (first d)))
                                (List ref 1 d) #f #f (first d) () ()))
        (%get s (lit dynamics))))))

; Each of the client's forwards asked of the master, or its close when
; cancel?, as OpenSSH's mux_client_forwards asks them: #t when every one
; is served.  A port the server allocates is printed under -O forward
; (print?); a refusal is said as OpenSSH says it.
(def %mux-forwards
  (fn (_ fd s cancel? print?)
    (def keys (List append
                (List map (fn (_ f) (ssh-mux-forward-key (if (eq? (List ref 2 f) #f) ssh-mux-fwd-dynamic ssh-mux-fwd-local) f))
                  (%local-forwards s))
                (List map (fn (_ r) (ssh-mux-forward-key ssh-mux-fwd-remote r)) (%get s (lit remotes)))))
    (List fold
      (fn (_ ok key)
        (def r (ssh-mux-forward! fd cancel? 1 key))
        (match
          ((eq? r #t) ok)
          ((null? r) #f)
          ((eq? (first r) (lit port)) (do (when print? (%say 1 (Str8 append (%num (rest r)) "\n"))) ok))
          ((eq? (first r) (lit denied)) (do (%log (Str8 append "Master refused forwarding request: " (rest r))) #f))
          (#t (do (%log (Str8 append "mux_client_forward: forwarding request failed: " (rest r))) #f))))
      #t keys)))

; The master reached and greeted: the descriptor, or () when there is
; none to reach -- for -O's command (command?) a fault, raised.
(def %mux-reach
  (fn (_ s command?)
    ((fn (_ r) (if (null? r) () (first r))) (%mux-greeted s command?))))

; As %mux-reach, the master's extensions kept: (FD . NAMES), or ().
(def %mux-greeted
  (fn (_ s command?)
    (def path (%get s (lit control-path)))
    (def fd (ssh-mux-connect path))
    (if (pair? fd)
      (do (def words (ssh-sys-after-op (rest fd)))
          (def said (Str8 append "Control socket connect(" path "): " words))
          (match
            (command? (Err raise 'value said ()))
            ((if (str=? words "Connection refused") (not (str=? (%master s) "false")) #f)
              (do (guard (e ()) (File unlink path)) ()))
            ((str=? words "No such file or directory") ())
            (#t (do (%log said) ()))))
      ((fn (_ g) (if (pair? g) (pair fd (rest g))
                   (do (%log (Str8 append "muxclient: " g))
                       (guard (e ()) (Socket close fd))
                       ())))
       (ssh-mux-greet! fd)))))

; -O's command asked of the master: check, exit, stop, forward or
; cancel of the forwards given, proxy, or conninfo or channels, the
; master's words on its connection or its channels printed as it gives
; them, CR LF and all, as OpenSSH's are.  A forward refused fails the
; command; a cancel refused is said, and the command still succeeds, as
; OpenSSH's does.  With ControlMaster yes or ask there is no master to
; ask, and the connection is made, as OpenSSH makes it.
(def %control-command
  (fn (_ s cmd command stdio)
    (def done (fn (_ r what refused)
                (match ((eq? r #t) #t)
                       ((null? r) #t)
                       ((eq? (first r) (lit denied)) (Err raise 'value (Str8 append "Master refused " refused " request: " (rest r)) ()))
                       (#t (Err raise 'value (Str8 append what ": " (rest r)) ())))))
    (match
      ((not (List any? (fn (_ c) (str=? c cmd)) (list "check" "exit" "stop" "forward" "cancel" "proxy" "conninfo" "channels")))
        (Err raise 'value "Invalid multiplex command." ()))
      ((null? (%get s (lit control-path))) (Err raise 'value "No ControlPath specified for \"-O\" command" ()))
      ((not (%shares? s)) (%run s command stdio))
      (#t
        (do (def greeted (%mux-greeted s #t))
            (def fd (if (null? greeted) () (first greeted)))
            (match
              ((null? fd) 255)
              ((if (str=? cmd "conninfo") #t (str=? cmd "channels"))
                (do (unless (List any? (fn (_ n) (str=? n "info")) (rest greeted))
                      (Err raise 'value "mux server does not support info request" ()))
                    (def r (ssh-mux-info fd 0 (if (str=? cmd "conninfo") "connection" "channels")))
                    (match
                      ((null? r) (Err raise 'value "muxclient: info request failed" ()))
                      ((pair? r) (Err raise 'value (Str8 append "mux_client_request_info: master returned error: " (rest r)) ()))
                      (#t (do (%say 1 r) 0)))))
              ((str=? cmd "check")
                ((fn (_ pid) (if (null? pid) (Err raise 'value "muxclient: master alive check failed" ())
                               (do (%say 2 (Str8 append "Master running (pid=" (%num pid) ")\n")) 0)))
                 (ssh-mux-alive? fd 0)))
              ((str=? cmd "exit")
                (do (done (ssh-mux-command fd ssh-mux-terminate 0) "mux_client_request_terminate: termination request failed" "termination")
                    (unless (str=? (%get s (lit level)) "quiet") (%say 2 "Exit request sent.\n"))
                    0))
              ((str=? cmd "forward")
                (if (%mux-forwards fd s #f #t) 0 (Err raise 'value "muxclient: master forward request failed" ())))
              ((str=? cmd "cancel")
                (do (unless (%mux-forwards fd s #t #f) (%log "muxclient: master cancel forward request failed"))
                    0))
              ((str=? cmd "proxy") (%proxied s command stdio fd))
              (#t
                (do (done (ssh-mux-command fd ssh-mux-stop-listening 0) "mux_client_request_stop_listening: stop listening request failed" "stop listening")
                    (unless (str=? (%get s (lit level)) "quiet") (%say 2 "Stop listening request sent.\n"))
                    0))))))))

; -O proxy, as OpenSSH's mux_client_proxy: the control connection put in
; proxy mode, then the client's session, or -W's forward, and its
; forwards over it as over a connection of its own, the master
; numbering its channels apart from its other clients'.  A refusal
; ends the client, in OpenSSH's words.
(def %proxied
  (fn (_ s command stdio fd)
    (def r (ssh-mux-proxy! fd 0))
    (unless (eq? r #t)
      (do (Socket close fd)
          (Err raise 'value (if (null? r) "mux_client_proxy: master closed the connection"
                              (Str8 append "mux_client_proxy: master returned error: " (rest r))) ())))
    (def quiet (%quiet? s))
    (def tr (if (List any? (fn (_ l) (str=? l (%get s (lit level)))) %debug-levels)
              (fn (_ t) (%log-at (lit debug) (Str8 append "debug1: " (%ms) " ms " t)))
              ()))
    (def host (%get s (lit hostname)))
    (guard (e (do (%log (Err text e)) (guard (e2 ()) (Socket close fd)) 255))
      (%carry (ssh-open-mux fd tr) fd s command stdio host quiet tr () () () #f #t))))

; A session, or -W's forward, carried by the master: the exit status,
; or () when there is no master to carry it, or it refuses the
; session, and the client makes its own connection.
(def %passenger
  (fn (_ s command stdio)
    (def fd (%mux-reach s #f))
    (def host (%get s (lit hostname)))
    (match
      ((null? fd) ())
      ((null? (ssh-mux-alive? fd 0))
        (do (%log (Str8 append (if (null? stdio) "mux_client_request_session" "mux_client_request_stdio_fwd")
                               ": master alive request failed"))
            (Socket close fd)
            ()))
      ((if (null? stdio) (not (%mux-forwards fd s #f #f)) #f)
        (do (%log "muxclient: master forward request failed") (Socket close fd) ()))
      (#t
        (do (def input (if (%get s (lit stdin-null)) (File open "/dev/null" (lit rdonly)) %stdin))
            (if (null? stdio)
              (do (def tty? (if (null? command) #f (%tty? s command stdio (%quiet? s))))
                  (def sub? (pair? command))
                  (def r (ssh-mux-open-session fd 1 tty? (not (null? (%get s (lit forward-agent)))) sub?
                           (%get s (lit escape)) ((fn (_ t) (if (null? t) "" t)) (Sys getenv "TERM"))
                           (match (sub? (rest command)) ((if (null? command) #t (eq? command (lit shell))) "") (#t command))
                           (List map (fn (_ v) (Str8 append (first v) "=" (rest v))) (%environment s))
                           input 1 2))
                  (match
                    ((null? r) (do (Socket close fd) ()))
                    ((eq? (first r) (lit denied))
                      (do (%log (Str8 append "Master refused session request: " (rest r))) (Socket close fd) ()))
                    ((eq? (first r) (lit failed))
                      (do (%log (Str8 append "mux_client_request_session: session request failed: " (rest r))) (Socket close fd) ()))
                    (#t
                      (do (when (%get s (lit fork))
                            (do (def pid (Sys fork))
                                (unless (= pid 0) (Sys exit 0))
                                (Sys setsid)))
                          (def saved (Vector make 1 ()))
                          (when (if tty? (Sys isatty %stdin) #f) (obj-set! saved 1 (Term raw! %stdin)))
                          (def restore! (fn (_) (unless (null? (obj-ref saved 1))
                                                  (do (Term restore! %stdin (obj-ref saved 1)) (obj-set! saved 1 ())))))
                          (def status (ssh-mux-wait fd (rest r) restore!))
                          (restore!)
                          (Socket close fd)
                          (when (if tty? (not (%quiet? s)) #f) (%say 2 (Str8 append "Shared connection to " host " closed.\n")))
                          (if (null? status) 255 status)))))
              (do (def r (ssh-mux-open-stdio fd 1 (first stdio) (rest stdio) input 1))
                  (match
                    ((null? r) (do (Socket close fd) ()))
                    ((eq? (first r) (lit denied)) (Err raise 'value (Str8 append "Master refused stdio forwarding request: " (rest r)) ()))
                    ((eq? (first r) (lit failed)) (Err raise 'value (Str8 append "Stdio forwarding request failed: " (rest r)) ()))
                    (#t (do (ssh-mux-wait fd (rest r) (fn (_) ())) (Socket close fd) 0)))))))))))

; ControlPersist, as OpenSSH's control_persist_detach: the connection,
; authenticated and listening on lfd, goes on in a child of a session of
; its own, its standard descriptors on /dev/null -- standard error kept
; under -v -- and returns there.  This process closes its copy of the
; socket and is the master's passenger for the session or -W's forward,
; leaving with its exit status, or, under -N, with 0 at once.  Neither
; end of the connection is this process's to close.
(def %persist!
  (fn (_ s lfd command stdio)
    (def pid (Sys fork))
    (if (= pid 0)
      (do (Sys setsid)
          (def null (File open "/dev/null" (lit rdwr)))
          (unless (< null 0)
            (do (Sys dup2 null 0) (Sys dup2 null 1) (Sys dup2 null %stdin)
                (unless (List any? (fn (_ l) (str=? l (%get s (lit level)))) %debug-levels) (Sys dup2 null 2))
                (when (> null %stdin) (File close null)))))
      (do (Socket close lfd)
          (Sys exit
            (if (if (null? command) (null? stdio) #f) 0
              (guard (e (do (%log (Err text e)) 255))
                ((fn (_ status) (if (null? status) (do (%log "Failed to connect to new control master") 255) status))
                 (%passenger (pair (pair (lit control-master) "false") s) command stdio)))))))))

(def %connected
  (fn (_ s command stdio proxy spawned)
    (def level (%get s (lit level)))
    (def quiet (List any? (fn (_ l) (str=? l level)) (list "quiet" "fatal" "error")))
    (def tr (if (List any? (fn (_ l) (str=? l level)) %debug-levels)
              (fn (_ t) (%log-at (lit debug) (Str8 append "debug1: " (%ms) " ms " t)))
              ()))
    (def host (%get s (lit hostname)))
    (def port (%get s (lit port)))
    (def bind (%get s (lit bind)))
    ; the connection, (FD . ADDRESS), each of the host's addresses tried
    ; in turn from BindAddress's address when it names one; or the last
    ; one's failure in OpenSSH's words, each address's logged as OpenSSH
    ; logs it.  Through a proxy command there is no address of the host's
    ; own.
    (def attempt
      (fn (_ a)
        (unless (null? tr) (tr (Str8 append "Connecting to " host " [" a "] port " (%num port) ".")))
        (def from
          (if (null? bind) ()
            (guard (e (do (%log (Str8 append "getaddrinfo: " bind ": " (ssh-sys-after-op (Err text e)))) "failure"))
              (ssh-addr-like bind a))))
        (if (str? from) from
          (guard (e (do (def words (ssh-sys-after-op (Err text e)))
                        (if (eq? (Assoc get 'op (e data)) 'bind)
                          (do (%log (Str8 append "bind " bind ": " words)) "failure")
                          (do (unless (null? tr) (tr (Str8 append "connect to address " a " port " (%num port) ": " words))) words))))
            (pair (if (null? from) (Socket tcp-connect a port) (Socket tcp-connect a port (first from))) a)))))
    (def made
      (if (not (null? proxy)) (if (null? spawned) () (pair (rest spawned) ()))
        ((fn (self as)
           (def r (attempt (first as)))
           (if (if (pair? r) #t (null? (rest as))) r (self (rest as))))
         (guard (e (Err raise 'value (Str8 append "ssh: Could not resolve hostname " host ": " (ssh-sys-after-op (Err text e))) ()))
           (ssh-addr-destination host)))))
    (def fd (if (pair? made) (first made) ()))
    (def addr (if (pair? made) (rest made) ()))
    (match
      ((str? made)
        (do (%log (Str8 append "ssh: connect to host " host " port " (%num port) ": " made)) 255))
      ((null? fd) (do (%log "ssh: the proxy command could not be started") 255))
      (#t
      (guard (e (do (%log (match ((str=? (Err text e) "keepalive") (Str8 append "Timeout, server " host " not responding."))
                                 ((str=? (Err text e) "idle") (Str8 append "Connection to " host " closed: the channels were idle past ChannelTimeout."))
                                 (#t (Err text e))))
                    (guard (e2 ()) (Socket close fd))
                    255))
        (unless (null? tr)
          (unless (null? proxy) (tr (Str8 append "Executing proxy command: exec " proxy))))
        (def c (ssh-open fd tr))
        (ssh-engines! c)
        ; a proxy that ends before the versions are exchanged is a
        ; connection closed by a peer with no address, in OpenSSH's words
        (if (null? proxy) (ssh-exchange-versions! c)
          (guard (e (Err raise 'value "Connection closed by UNKNOWN port 65535\r" ()))
            (ssh-exchange-versions! c)))
        (ssh-algorithms! c (%get s (lit ciphers)) (%get s (lit macs)))
        (ssh-compression! c (if (%get s (lit compression)) (list ssh-zlib "none") (list "none")))
        (ssh-kex! c (%hostkey-order s))
        (if (not (%host-key-ok c s addr quiet tr))
          (do (Socket close fd) 255)
          (do (def ids (%identities s quiet tr))
              (def ok (%authenticate c s ids tr))
              (if (not (eq? ok #t))
                (do (%log (Str8 append (%get s (lit user)) "@" host ": Permission denied (" (Str8 join "," ok) ")."))
                    (Socket close fd)
                    255)
                (do (unless (null? tr)
                      (tr (Str8 append "Authenticated to " host (if (null? addr) " (via proxy)" (Str8 append " ([" addr "]:" (%num port) ")")) ".")))
                    ; ControlMaster: the socket others find the connection at;
                    ; under ControlPersist the connection then goes on in a
                    ; master of its own, without a session, this process its
                    ; passenger
                    (def path (%get s (lit control-path)))
                    (def lfd (if (if (%masters? s) (not (null? path)) #f) (ssh-session-control-listen path) ()))
                    (def persist (if (null? lfd) () (%get s (lit control-persist))))
                    (def persisting (if (null? persist) #f (if (str? persist) (not (str=? persist "no")) #t)))
                    (when persisting (%persist! s lfd command stdio))
                    (%carry c fd s command stdio host quiet tr lfd path persist persisting #f))))))))))

; The connection, authenticated -- or a master's, through its control
; socket in proxy mode (proxy?) -- carrying the command, or -W's
; forward, and the client's forwards: the exit status.  lfd is the
; control socket listened on for others, at path, or (); persist
; ControlPersist's setting, persisting whether it is on.  Through a
; master in proxy mode the keepalives are the master's, and its
; connection is not this process's to end.
(def %carry
  (fn (_ c fd s command stdio host quiet tr lfd path persist persisting proxy?)
    (def run-command (if persisting () command))
    (def run-stdio (if persisting () stdio))
    ; ForkAfterAuthentication: the connection goes on in a
    ; child of its own session, this process leaving with 0
    (when (if (%get s (lit fork)) (not persisting) #f)
      (do (def pid (Sys fork))
          (unless (= pid 0) (Sys exit 0))
          (Sys setsid)))
    (def local-tty (Sys isatty %stdin))
    (def tty? (if persisting #f (%tty? s command stdio quiet)))
    (def term ((fn (_ t) (if (null? t) "" t)) (Sys getenv "TERM")))
    ; the modes as they are before raw mode, for the server's terminal
    (def modes (if tty? (Term modes %stdin) ()))
    (def saved (if (if tty? local-tty #f) (Term raw! %stdin) ()))
    ; a user is in: another key exchange may be started from here on
    (ssh-rekey-limits! c (first (%get s (lit rekey))) (List ref 1 (%get s (lit rekey))))
    (def outcome
      (guard (e (pair (lit failed) (Err text e)))
        (pair (lit status)
          (ssh-session-run! c run-command
            (if (if (%get s (lit stdin-null)) #t (if (null? run-command) (null? run-stdio) #f)) () %stdin)
            (fn (_ buf start len) (File write 1 (ssh-copy buf start len) len))
            (fn (_ buf start len) (File write 2 (ssh-copy buf start len) len))
            (%local-forwards s)
            (%get s (lit remotes))
            run-stdio
            ((fn (_ l) (if proxy? (pair 0 (rest l)) l)) (%get s (lit limits)))
            (%environment s)
            (if tty? (list term (fn (_) (Term window %stdin)) modes (%get s (lit escape))) ())
            (%get s (lit forward-agent))
            (rest (%get s (lit remote-open)))
            (pair (%get s (lit bind-mask)) (%get s (lit bind-unlink)))
            (if (null? lfd) ()
              (list lfd path (List any? (fn (_ m) (str=? m (%master s))) (list "ask" "autoask")) host
                    (%get s (lit gateway)) (match ((not persisting) ()) ((str? persist) 0) (#t persist))))))))
    (unless (null? saved) (Term restore! %stdin saved))
    (unless proxy? (guard (e2 ()) (ssh-disconnect! c)))
    (Socket close fd)
    (def closed (Str8 append "Connection to " host " closed.\n"))
    (match
      ((eq? (first outcome) (lit status))
        (do (when (if tty? (not quiet) #f) (%say 2 closed))
            (def code (if (null? (rest outcome)) 0 (rest outcome)))
            (unless (null? tr) (tr (Str8 append "Exit status " (%num code))))
            code))
      ((str=? (rest outcome) "escape") (do (%say 2 closed) 255))
      ((str=? (rest outcome) "keepalive") (do (%log (Str8 append "Timeout, server " host " not responding.")) 255))
      ((str=? (rest outcome) "idle") (do (%log (Str8 append "Connection to " host " closed: the channels were idle past ChannelTimeout.")) 255))
      (#t (do (%log (rest outcome)) 255)))))

; The client's plan done: (HOST COMMAND OPTIONS CONFIG STDIO PRINT LOG
; SYSLOG CONTROL), CONTROL -O's command or ().  The log sent where -E and
; -y say; the configuration settled
; -- the options, the user's file (-F's, or ~/.ssh/config) and the
; system's, which -F leaves out -- and the connection made, or the
; settings printed, or -O's command asked of the master.  The exit
; status.
(def ssh-client-main
  (fn (_ plan)
    (def host (first plan))
    (def local (ssh-sys-me))
    (def logfile (List ref 6 plan))
    (def log-fd (if (null? logfile) ()
                  (guard (e (pair (lit failed) (ssh-sys-after-op (Err text e))))
                    (File open logfile (list (lit wronly) (lit creat) (lit append)) 384))))
    (if (if (null? log-fd) #f (if (pair? log-fd) #t (< log-fd 0)))
      (do (%say 2 (Str8 append "Couldn't open logfile " logfile (if (pair? log-fd) (Str8 append ": " (rest log-fd)) "") "\r\n")) 255)
      (do (obj-set! %log-to 1 log-fd)
          (obj-set! %log-to 2 (List ref 7 plan))
          (%settled host local plan)))))

(def %settled
  (fn (_ host local plan)
    (guard (e (do (%log (Err text e)) 255))
      (def opts (ssh-config-options (List ref 2 plan)))
      (def user (if (null? (ssh-config-first opts "user")) local (first (ssh-config-first opts "user"))))
      (def config (List ref 3 plan))
      (def read
        (fn (_ path dir must)
          (def text (guard (e ()) (File read-all path)))
          (when (if (null? text) must #f) (Err raise 'value (Str8 append "Can't open user config file " path ": No such file or directory") ()))
          (if (null? text) () (ssh-config-read text path host user local dir))))
      (def lines
        (List append opts
          (match
            ((null? config) (List append (read (ssh-config-tilde "~/.ssh/config") (ssh-config-tilde "~/.ssh") #f)
                                         (read "/etc/ssh/ssh_config" "/etc/ssh" #f)))
            ((str=? config "none") ())
            (#t (read config (ssh-config-tilde "~/.ssh") #t)))))
      (def faults (ssh-config-faults lines ssh-config-ssh-keywords %refused (ssh-config-first lines "ignoreunknown")))
      (if (not (null? faults))
        (do (List for-each %log faults)
            (%log (Str8 append "terminating, " (%num (List length faults)) " bad configuration options"))
            255)
        (do (def s (pair (pair (lit config-file) config) (ssh-client-settings lines host local)))
            (obj-set! %log-to 3 (Str8 ->sym (%get s (lit facility))))
            (ssh-addr-family! (%get s (lit family)))
            ; -W's host:port, the host in brackets when it holds colons
            (def stdio (if (null? (List ref 4 plan)) ()
                         ((fn (_ hp)
                            (def p (if (null? hp) () (if (null? (List ref 1 hp)) () (ssh-config-int-or-nil (List ref 1 hp)))))
                            (if (null? p) (Err raise 'value "stdio forward specification must be host:port" ())
                              (pair (first hp) p)))
                          (%host-port (List ref 4 plan)))))
            ; the command: none under SessionType none, the one given or
            ; RemoteCommand's -- under SessionType subsystem the name of the
            ; subsystem asked for -- or else the user's shell, unless -W
            ; carries the session's place
            (def command (match ((str=? (%get s (lit session)) "none") ())
                                ((str=? (%get s (lit session)) "subsystem")
                                  ((fn (_ name) (if (null? name) (Err raise 'value "ssh: a subsystem needs its name" ()) (pair (lit subsystem) name)))
                                   (if (null? (List ref 1 plan)) (%get s (lit command)) (List ref 1 plan))))
                                ((not (null? (List ref 1 plan))) (List ref 1 plan))
                                ((not (null? (%get s (lit command)))) (%get s (lit command)))
                                ((null? stdio) (lit shell))
                                (#t ())))
            (when (if (%get s (lit fork)) (eq? command (lit shell)) #f)
              (Err raise 'value "Cannot fork into background without a command to execute.\r" ()))
            (if (List ref 5 plan)
              (do (%say 1 (%print s)) 0)
              (if (null? (List ref 8 plan)) (%run s command stdio)
                (%control-command s (List ref 8 plan) command stdio))))))))

(provide ssh/client ssh-client-main ssh-client-settings ssh-client-jump ssh-client-dynamic ssh-client-escape ssh-client-query)
