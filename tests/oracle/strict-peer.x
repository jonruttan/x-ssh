; # x-ssh -- SSH on x-lang
;
; ## tests/oracle/strict-peer.x -- a peer that breaks a strict key exchange
;
; @author [Jon Ruttan](jonruttan@gmail.com)
; @copyright 2026 Jon Ruttan
; @license MIT No Attribution (MIT-0)
;
; For the server oracle and the client's: an end of a connection that
; offers a strict key exchange (OpenSSH's PROTOCOL 1.9) and then breaks
; it with an IGNORE, before its KEXINIT or after.  From the environment:
; STRICT_ROLE client, connecting to 127.0.0.1 STRICT_PORT, or server,
; listening there for one connection, saying "listening" once it is;
; STRICT_WHEN before or after.  It prints what the other end sent back,
; a packet type a line, and the text of its DISCONNECT, then the end of
; the connection.

(import x/sys/socket)
(import x/sys/file)
(import ssh/transport ssh-open ssh-exchange-versions! ssh-send-packet! ssh-recv-packet!
  ssh-msg-disconnect ssh-hostkey-names)
(import ssh/bytes ssh-out ssh-put-byte ssh-put-text ssh-out-run ssh-in ssh-get-uint32 ssh-get-text)
(import x/core/doors str-byte-ref char->int)

(def role (Sys getenv "STRICT_ROLE"))
(def port ((prim-ref (lit convert) (lit to)) (Sys getenv "STRICT_PORT") (Type named INTEGER) 10))
(def before (str=? (Sys getenv "STRICT_WHEN") "before"))
(def server (str=? role "server"))

(def fd
  (if server
    (do (def l (Socket tcp-listen-on "127.0.0.1" port))
        (File write 1 "listening\n" 10)
        (Socket accept l))
    (Socket tcp-connect "127.0.0.1" port)))
(def c (ssh-open fd ()))
(ssh-exchange-versions! c)

(def send-ignore!
  (fn (_)
    (def o (ssh-out))
    (ssh-put-byte o 2)
    (ssh-put-text o "")
    (def r (ssh-out-run o))
    (ssh-send-packet! c (first r) (rest r))))

(def kexinit ((eval (lit %kexinit) (module ssh/transport)) c (if server (list "ssh-ed25519") ssh-hostkey-names)
               (list (if server "kex-strict-s-v00@openssh.com" "kex-strict-c-v00@openssh.com"))))

(when before (send-ignore!))
(ssh-send-packet! c (first kexinit) (rest kexinit))
(unless before (send-ignore!))

(def num (fn (_ n) ((prim-ref (lit convert) (lit to)) n (Type named STRING) 10)))
(def say (fn (_ s) (File write 1 (Str8 append s "\n") (+ (Str8 length s) 1))))
; packets read until the other end closes or disconnects: a handful at
; most, a KEXINIT and a DISCONNECT
((fn (self)
   (def p (guard (e ()) (ssh-recv-packet! c)))
   (if (null? p) (say "closed")
     (do (def t (char->int (str-byte-ref (first p) 0)))
         (if (= t ssh-msg-disconnect)
           (do (def in (ssh-in (first p) 1 (- (rest p) 1)))
               (def code (ssh-get-uint32 in))
               (say (Str8 append "disconnect " (num code) ": " (ssh-get-text in))))
           (do (say (Str8 append "packet " (num t))) (self)))))))
