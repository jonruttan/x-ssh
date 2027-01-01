; # x-ssh -- SSH on x-lang
;
; ## lib/ssh/addr.x -- addresses: a name's, in turn, and a listener's
;
; @author [Jon Ruttan](jonruttan@gmail.com)
; @copyright 2026 Jon Ruttan
; @license MIT No Attribution (MIT-0)
;
; What both programs do with an address, IPv4 or IPv6, as OpenSSH does
; it: a name stands for every address the resolver gives, each tried in
; the resolver's order until one connects; a listener is a socket an
; address, so "localhost" is two.  AddressFamily, -4 or -6, leaves a
; family out, for the process, as OpenSSH's IPv4or6 does.

(module ssh/addr)

(import x/sys/socket)
(import x/platform/syscall os-darwin?)
(import x/core/doors ffi-dlopen ffi-dlsym ptr-call ptr->str int->ptr obj-ref obj-set!)

(def %num (fn (_ n) ((prim-ref (lit convert) (lit to)) n (Type named STRING) 10)))

; The family in force: () for both, inet or inet6.
(def %family (Vector make 1 ()))

; AddressFamily's value taken: any, inet or inet6.
(def ssh-addr-family!
  (fn (_ v) (obj-set! %family 1 (match ((str=? v "inet") (lit inet)) ((str=? v "inet6") (lit inet6)) (#t ())))))

(def %served? (fn (_ family) (if (null? (obj-ref %family 1)) #t (eq? (obj-ref %family 1) family))))

(def ssh-addr-v6? (fn (_ a) (not (null? (Str8 index-of ":" a)))))

(def %family-of (fn (_ a) (if (ssh-addr-v6? a) (lit inet6) (lit inet))))

; Whether text is an address and no name: a colon in it, or four numbers.
(def %literal?
  (fn (_ a)
    (def digits? (fn (_ t) (def n (Str8 length t))
                   (if (= n 0) #f ((fn (self i) (if (= i n) #t (if (null? (Str8 index-of (Str8 sub i 1 t) "0123456789")) #f (self (+ i 1))))) 0))))
    (if (ssh-addr-v6? a) #t
      (do (def ps (Str8 split "." a)) (if (= (List length ps) 4) (List all? digits? ps) #f)))))

; HOST:PORT as OpenSSH writes the two together, an IPv6 host bracketed.
(def ssh-addr-text
  (fn (_ host port) (Str8 append (if (ssh-addr-v6? host) (Str8 append "[" host "]") host) ":" (%num port))))

; The resolver's words for its failure code.
(def %c-gai-strerror (ffi-dlsym (ffi-dlopen () 1) "gai_strerror"))
(def %gai-fail
  (fn (_ code) (Err raise 'io (Str8 append "getaddrinfo: " (ptr->str (int->ptr (ptr-call %c-gai-strerror code)))) code)))
; EAI_NONAME
(def %no-name (if os-darwin? 8 -2))

(def %resolve
  (fn (_ host family)
    (def r (guard (e (e data)) (if (null? family) (Socket resolve-all host) (Socket resolve-all host family))))
    (if (if (pair? r) (str? (first r)) #f) r (%gai-fail (if (number? r) r %no-name)))))

; A host's addresses, in the order to try them, or a label 'io Err whose
; message is `getaddrinfo: ` and the resolver's words, an address of a
; family AddressFamily leaves out among the failures.
(def ssh-addr-all
  (fn (_ host)
    (if (if (%literal? host) (not (%served? (%family-of host))) #f) (%gai-fail %no-name)
      (%resolve host (if (%literal? host) () (obj-ref %family 1))))))

; The same for the host the client is told to connect to, where an
; address is itself whatever AddressFamily says, as OpenSSH's has it.
(def ssh-addr-destination (fn (_ host) (if (%literal? host) (%resolve host ()) (ssh-addr-all host))))

; A host's addresses of the family of the address like, the same way.
(def ssh-addr-like
  (fn (_ host like)
    (if (if (%literal? host) (not (eq? (ssh-addr-v6? host) (ssh-addr-v6? like))) #f) (%gai-fail %no-name)
      (%resolve host (%family-of like)))))

; A connection to host and port, its addresses tried in turn: the
; descriptor, or the last one's Err.
(def ssh-addr-connect
  (fn (_ host port)
    ((fn (self as)
       (if (null? (rest as)) (Socket tcp-connect (first as) port)
         ((fn (_ fd) (if (null? fd) (self (rest as)) fd)) (guard (e ()) (Socket tcp-connect (first as) port)))))
     (ssh-addr-all host))))

(def %of-families (fn (_ as) (List filter (fn (_ a) (%served? (%family-of a))) as)))

; Every interface's address in each family, in the order the system's
; getaddrinfo gives them for no name: IPv6 first on Darwin, last on Linux.
(def ssh-addr-wild (fn (_) (%of-families (if os-darwin? (list "::" "0.0.0.0") (list "0.0.0.0" "::")))))

; The addresses a forward's bind stands for, as OpenSSH's
; channel_fwd_bind_addr has them: () every interface, "localhost" the
; loopback in each family, a name or address its own.
(def %bind-addresses
  (fn (_ bind)
    (match ((null? bind) (ssh-addr-wild))
           ((str=? bind "localhost") (%of-families (list "::1" "127.0.0.1")))
           (#t (ssh-addr-all bind)))))

; A forward listened for: a descriptor for each address bind stands for
; that can be had, all on one port, the first's when port is 0; () when
; none can.  say is called (TEXT ERROR?) with what OpenSSH logs of each
; that cannot, an error when no address is left to try and else said
; under -v alone, and of a bind that stands for nothing.
(def ssh-addr-listen
  (fn (_ bind port say)
    (def as (guard (e (do (say (Str8 append "channel_setup_fwd_listener_tcpip: getaddrinfo(" bind "): " (Str8 sub 13 (- (Str8 length (e msg)) 13) (e msg))) #t) ()))
              (%bind-addresses bind)))
    (def fds
      ((fn (self as p acc)
         (if (null? as) (List reverse acc)
           (do (def fd (guard (e (do (def m (e msg))
                                     (def bound? (str=? (Str8 sub 0 4 m) "bind"))
                                     (say (if bound? (Str8 append "bind [" (first as) "]:" (%num p) (Str8 sub 4 (- (Str8 length m) 4) m)) m)
                                          (if bound? (null? (rest as)) #f))
                                     ()))
                         (Socket tcp-listen-on (first as) p)))
               (if (null? fd) (self (rest as) p acc)
                 (self (rest as) (if (= p 0) (Socket local-port fd) p) (pair fd acc))))))
       as port ()))
    (when (if (null? fds) (not (null? as)) #f)
      (say (Str8 append "channel_setup_fwd_listener_tcpip: cannot listen to port: " (%num port)) #t))
    fds))

(provide ssh/addr ssh-addr-family! ssh-addr-text ssh-addr-all ssh-addr-destination ssh-addr-like ssh-addr-connect ssh-addr-wild ssh-addr-listen)
