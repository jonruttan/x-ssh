# the agent's protocol
# @weight 4
# @timeout-scale 4

ssh/agent answers OpenSSH's agent protocol (draft-miller-ssh-agent):
each request a type byte and its fields, each answer the same.  These
ask an agent directly, the bytes a socket would carry, with keys made
here.

## the requests

### add, list, sign, lock, unlock, remove, remove all; an extension and a confirm constraint refused

```ssh
(import ssh/keygen ssh-identity-make)
(import ssh/bytes ssh-out ssh-put-byte ssh-put-uint32 ssh-put-string ssh-put-text ssh-out-run ssh-in ssh-in-buf ssh-get-byte ssh-get-uint32 ssh-get-string ssh-get-text)
(import ssh/pubkey ssh-pubkey-blob ssh-pubkey-verify?)
(def %ag (fn (_ s) (eval s (module ssh/agent))))
(def a ((%ag (lit %agent)) #f ()))
(def call
  (fn (_ type fill)
    (def o (ssh-out))
    (ssh-put-byte o type)
    (fill o)
    (def r (ssh-out-run o))
    (def reply (ssh-out-run ((%ag (lit %answer)) a (first r) (rest r))))
    (ssh-in (first reply) 0 (rest reply))))
(def code (fn (_ in) (ssh-get-byte in)))
(def none (fn (_ o) ()))
(def blob (fn (_ id) (fn (_ o) ((fn (_ b) (ssh-put-string o (first b) (List ref 1 b) (List ref 2 b))) (ssh-pubkey-blob (first id))))))
(def text (fn (_ t) (fn (_ o) (ssh-put-text o t))))
(def add (fn (_ id comment) (fn (_ o) ((%ag (lit %put-identity)) o id comment))))
(def listed
  (fn (_)
    (def in (call 11 none))
    (def t (ssh-get-byte in))
    (def n (ssh-get-uint32 in))
    (pair t ((fn (self k acc) (if (= k 0) (List reverse acc) (do (ssh-get-string in) (self (- k 1) (pair (ssh-get-text in) acc))))) n ()))))
(def id1 (ssh-identity-make "ed25519" 256))
(def id2 (ssh-identity-make "ecdsa" 256))
(def signed
  (fn (_ id)
    (def in (call 13 (fn (_ o) ((blob id) o) (ssh-put-text o "abc") (ssh-put-uint32 o 0))))
    (def t (ssh-get-byte in))
    (if (= t 14)
      (do (def s (ssh-get-string in))
          (def sig (list (ssh-in-buf in) (first s) (rest s)))
          (list t (ssh-pubkey-verify? (first id) sig (list "abd" 0 3)) (ssh-pubkey-verify? (first id) sig (list "abc" 0 3))))
      (list t))))
(write
  (list (code (call 17 (add id1 "one")))
        (code (call 25 (fn (_ o) ((add id2 "two") o) (ssh-put-byte o 1) (ssh-put-uint32 o 100))))
        (listed)
        (signed id1) (signed id2)
        (code (call 22 (text "pw")))
        (listed) (signed id1) (code (call 17 (add id1 "again")))
        (code (call 23 (text "no"))) (code (call 23 (text "pw")))
        (code (call 18 (blob id2))) (code (call 18 (blob id2)))
        (listed)
        (code (call 19 none)) (listed)
        (code (call 27 (text "session-bind@openssh.com")))
        (code (call 25 (fn (_ o) ((add id1 "one") o) (ssh-put-byte o 2))))
        (listed)))
```
---
    (6 6 (12 "one" "two") (14 #f #t) (14 #f #t) 6 (12) (5) 5 5 6 6 5 (12 "one") 6 (12) 5 5 (12))

### a key's lifetime passes: it is gone from the list

```ssh
(import ssh/keygen ssh-identity-make)
(import ssh/bytes ssh-out ssh-put-byte ssh-put-uint32 ssh-out-run ssh-in ssh-get-byte ssh-get-uint32)
(def %ag (fn (_ s) (eval s (module ssh/agent))))
(def a ((%ag (lit %agent)) #f 1))
(def call
  (fn (_ type fill)
    (def o (ssh-out)) (ssh-put-byte o type) (fill o)
    (def r (ssh-out-run o))
    (def reply (ssh-out-run ((%ag (lit %answer)) a (first r) (rest r))))
    (ssh-in (first reply) 0 (rest reply))))
(def count (fn (_) (def in (call 11 (fn (_ o) ()))) (ssh-get-byte in) (ssh-get-uint32 in)))
(def added (ssh-get-byte (call 17 (fn (_ o) ((%ag (lit %put-identity)) o (ssh-identity-make "ed25519" 256) "k")))))
(def before (count))
(Sys sleep 2)
(write (list added before (count)))
```
---
    (6 1 0)

### a certificate added with its key's private fields: listed, signing as its key; one of another key refused

```ssh
(import ssh/keygen ssh-identity-make)
(import ssh/bytes ssh-out ssh-put-byte ssh-put-uint32 ssh-put-string ssh-put-text ssh-put-bytes ssh-out-run ssh-in ssh-in-buf ssh-get-byte ssh-get-uint32 ssh-get-string ssh-get-text)
(import ssh/pubkey ssh-pubkey-blob ssh-pubkey-verify? ssh-pubkey-certify ssh-pubkey-type ssh-pubkey-of)
(def %ag (fn (_ s) (eval s (module ssh/agent))))
(def a ((%ag (lit %agent)) #f ()))
(def call
  (fn (_ type fill)
    (def o (ssh-out)) (ssh-put-byte o type) (fill o)
    (def r (ssh-out-run o))
    (def reply (ssh-out-run ((%ag (lit %answer)) a (first r) (rest r))))
    (ssh-in (first reply) 0 (rest reply))))
(def ca (ssh-identity-make "ed25519" 256))
(def nonce (Str8 append "0123456789abcdef" "0123456789abcdef"))
(def certify (fn (_ id) (ssh-pubkey-certify (first id) ca 1 1 "kid" (list "jon") 0 -1 () () nonce)))
(def k1 (ssh-identity-make "ed25519" 256))
(def k2 (ssh-identity-make "ecdsa" 256))
(def c1 (list (certify k1) (List ref 1 k1) ""))
(def c2 (list (certify k2) (List ref 1 k2) ""))
(def add (fn (_ id comment) (ssh-get-byte (call 17 (fn (_ o) ((%ag (lit %put-identity)) o id comment))))))
(def listed
  (fn (_)
    (def in (call 11 (fn (_ o) ())))
    (ssh-get-byte in)
    ((fn (self k acc)
       (if (= k 0) (List reverse acc)
         (do (def b (ssh-get-string in))
             (def key (ssh-pubkey-of (ssh-in-buf in) (first b) (rest b)))
             (self (- k 1) (pair (list (ssh-pubkey-type key) (ssh-get-text in)) acc)))))
     (ssh-get-uint32 in) ())))
(def signed
  (fn (_ id plain)
    (def in (call 13 (fn (_ o) ((fn (_ b) (ssh-put-string o (first b) (List ref 1 b) (List ref 2 b))) (ssh-pubkey-blob (first id)))
                               (ssh-put-text o "abc") (ssh-put-uint32 o 0))))
    (ssh-get-byte in)
    (def s (ssh-get-string in))
    (def sig (list (ssh-in-buf in) (first s) (rest s)))
    (list (ssh-get-text (ssh-in (ssh-in-buf in) (first s) (rest s))) (ssh-pubkey-verify? (first plain) sig (list "abc" 0 3)))))
; c1's certificate with another key's public key and secret: refused
(def k3 (ssh-identity-make "ed25519" 256))
(def wrong
  (guard (e 5)
    (ssh-get-byte
      (call 17 (fn (_ o)
                 (ssh-put-text o "ssh-ed25519-cert-v01@openssh.com")
                 ((fn (_ b) (ssh-put-string o (first b) (List ref 1 b) (List ref 2 b))) (ssh-pubkey-blob (first c1)))
                 (ssh-put-string o (List ref 2 (first k3)) 0 32)
                 (ssh-put-uint32 o 64) (ssh-put-bytes o (List ref 1 k3) 0 32) (ssh-put-bytes o (List ref 2 (first k3)) 0 32)
                 (ssh-put-text o "x"))))))
(write (list (add k1 "k1") (add c1 "c1") (add c2 "c2") (listed) (signed c1 k1) (signed c2 k2) wrong))
```
---
    (6 6 6 (("ssh-ed25519" "k1") ("ssh-ed25519-cert-v01@openssh.com" "c1") ("ecdsa-sha2-nistp256-cert-v01@openssh.com" "c2")) ("ssh-ed25519" #t) ("ecdsa-sha2-nistp256" #t) 5)

### a key added again keeps its place and takes the new comment; both RSA flags sign rsa-sha2-256

```ssh
(import ssh/keygen ssh-identity-make)
(import ssh/bytes ssh-out ssh-put-byte ssh-put-uint32 ssh-put-string ssh-put-text ssh-out-run ssh-in ssh-in-buf ssh-get-byte ssh-get-uint32 ssh-get-string ssh-get-text)
(import ssh/pubkey ssh-pubkey-blob)
(def %ag (fn (_ s) (eval s (module ssh/agent))))
(def a ((%ag (lit %agent)) #f ()))
(def call
  (fn (_ type fill)
    (def o (ssh-out)) (ssh-put-byte o type) (fill o)
    (def r (ssh-out-run o))
    (def reply (ssh-out-run ((%ag (lit %answer)) a (first r) (rest r))))
    (ssh-in (first reply) 0 (rest reply))))
(def add (fn (_ id comment) (ssh-get-byte (call 17 (fn (_ o) ((%ag (lit %put-identity)) o id comment))))))
(def listed
  (fn (_)
    (def in (call 11 (fn (_ o) ())))
    (ssh-get-byte in)
    ((fn (self k acc) (if (= k 0) (List reverse acc) (do (ssh-get-string in) (self (- k 1) (pair (ssh-get-text in) acc))))) (ssh-get-uint32 in) ())))
(def k1 (ssh-identity-make "ed25519" 256))
(def k2 (ssh-identity-make "rsa" 2048))
(def alg
  (fn (_ flags)
    (def in (call 13 (fn (_ o) ((fn (_ b) (ssh-put-string o (first b) (List ref 1 b) (List ref 2 b))) (ssh-pubkey-blob (first k2)))
                               (ssh-put-text o "abc") (ssh-put-uint32 o flags))))
    (if (= (ssh-get-byte in) 14)
      ((fn (_ s) (ssh-get-text (ssh-in (ssh-in-buf in) (first s) (rest s)))) (ssh-get-string in))
      ())))
(write (list (add k1 "one") (add k2 "two") (add k1 "again") (listed) (alg 2) (alg 4) (alg 6) (alg 0)))
```
---
    (6 6 6 ("again" "two") "rsa-sha2-256" "rsa-sha2-512" "rsa-sha2-256" ())
